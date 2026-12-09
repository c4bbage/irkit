package casestore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newCase(t *testing.T) (*Case, string) {
	t.Helper()
	cwd := t.TempDir()
	c, err := Create(filepath.Join(cwd, "cases"), "CASE-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPointer(cwd, c.Dir, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, cwd
}

func mode(t *testing.T, p string) os.FileMode {
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// covers: EVD-01 EVD-02 EVD-03 EVD-04 EVD-05 EVD-06 EVD-10 EVD-20
func TestEVD_RunLifecycle(t *testing.T) {
	c, _ := newCase(t)
	if mode(t, c.Dir) != 0o700 {
		t.Errorf("case dir mode %o", mode(t, c.Dir))
	}
	run, err := c.NewRun("artifacts", "host triage", "user@192.0.2.10:22", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("line1\n\x1b[31mraw bytes kept\x00\npassword=keepme\nlast-no-newline")
	f, err := run.Create("raw.out")
	if err != nil {
		t.Fatal(err)
	}
	f.Write(raw)
	f.Close()
	os.WriteFile(run.Path("script.sh"), []byte("echo hi\n"), 0o644)
	if _, err := run.Create("raw.out"); err == nil {
		t.Error("EVD-03: an existing evidence file was reopened for writing")
	}
	ev, err := run.Register("raw.out", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run.Register("script.sh", ""); err != nil {
		t.Fatal(err)
	}
	if ev.Ref != "e:"+run.RunID+"/raw.out" || ev.Lines != 4 || ev.Bytes != int64(len(raw)) || len(ev.SHA256) != 64 {
		t.Errorf("evidence %+v", ev)
	}
	if got, _ := os.ReadFile(run.Path("raw.out")); string(got) != string(raw) {
		t.Error("EVD-02: evidence bytes were altered")
	}
	if mode(t, run.Path("raw.out")) != 0o600 || mode(t, run.Path("script.sh")) != 0o600 || mode(t, run.AbsDir) != 0o700 {
		t.Error("EVD-01: evidence permissions are wider than 600/700")
	}
	run.Probe, run.ProbeVersion, run.ScriptSHA256, run.ExitCode, run.Bytes, run.Truncated, run.LandsFile = "triage", 1, "abc", 0, int64(len(raw)), true, true
	if err := run.Finish("partial"); err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	b, _ := os.ReadFile(run.Path("meta.json"))
	if err := json.Unmarshal(b, &meta); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"command", "target", "transport", "probe", "probe_version", "script_sha256", "started_at", "finished_at", "exit_code", "bytes", "truncated", "transport_lands_file_on_target", "evidence"} {
		if _, ok := meta[k]; !ok {
			t.Errorf("EVD-05: meta.json lacks %s", k)
		}
	}
	if !strings.HasSuffix(meta["started_at"].(string), "Z") {
		t.Error("EVD-05: times must be UTC")
	}
	man, _ := os.ReadFile(filepath.Join(c.Dir, "MANIFEST.sha256"))
	lines := strings.Split(strings.TrimSpace(string(man)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], ev.SHA256+"  artifacts/") || !strings.HasSuffix(lines[0], "/raw.out") {
		t.Errorf("EVD-04: manifest %q", man)
	}
	// second run appends, never rewrites
	run2, _ := c.NewRun("artifacts", "host triage", "local", "local")
	os.WriteFile(run2.Path("raw.out"), []byte("x\n"), 0o600)
	run2.Register("raw.out", "")
	run2.Finish("ok")
	man2, _ := os.ReadFile(filepath.Join(c.Dir, "MANIFEST.sha256"))
	if !strings.HasPrefix(string(man2), string(man)) {
		t.Error("EVD-04: manifest was rewritten instead of appended")
	}
	s, _ := c.Status()
	if s.Runs != 2 || s.Evidence != 3 || s.Hosts != 2 {
		t.Errorf("EVD-20: status %+v", s)
	}
}

// covers: EVD-01
func TestEVD01_RefusesWideDirectory(t *testing.T) {
	c, _ := newCase(t)
	dir := c.Dir
	c.Close()
	os.Chmod(dir, 0o755)
	if _, err := Open(dir); !errors.Is(err, ErrRefused) {
		t.Errorf("want ErrRefused for a group/world-accessible case directory, got %v", err)
	}
}

// covers: EVD-10 EVD-11
func TestEVD11_LookupOnlyInsideCase(t *testing.T) {
	c, cwd := newCase(t)
	run, _ := c.NewRun("artifacts", "x", "local", "local")
	os.WriteFile(run.Path("raw.out"), []byte("a\n"), 0o600)
	ev, _ := run.Register("raw.out", "")
	run.Finish("ok")
	if _, err := c.Lookup(ev.Ref); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(cwd, "secret.txt")
	os.WriteFile(outside, []byte("s"), 0o600)
	for _, bad := range []string{outside, "/etc/passwd", "../../etc/passwd", "e:" + run.RunID + "/../../../etc/passwd", "e:" + run.RunID + "/missing", "e:20000101T000000Z-0000/raw.out", "raw.out", ""} {
		if _, err := c.Lookup(bad); !errors.Is(err, ErrUsage) {
			t.Errorf("Lookup(%q) = %v, want ErrUsage", bad, err)
		}
	}
}

// Pinned external files: show must fail loudly when the file changed (ENV-13).
// covers: ENV-13 EVD-13
func TestPinnedExternalIsReverified(t *testing.T) {
	c, cwd := newCase(t)
	p := filepath.Join(cwd, "access.log")
	os.WriteFile(p, []byte("one\ntwo\n"), 0o600)
	run, _ := c.NewRun("artifacts", "analyze accesslog", "local-file", "none")
	ev, err := run.RegisterExternal("input", p)
	if err != nil {
		t.Fatal(err)
	}
	run.Finish("ok")
	if info, err := c.Lookup(ev.Ref); err != nil || info.Path != p {
		t.Fatalf("lookup: %v", err)
	}
	os.WriteFile(p, []byte("one\nTWO\n"), 0o600)
	if _, err := c.Lookup(ev.Ref); !errors.Is(err, ErrRefused) {
		t.Errorf("a changed pinned file must be refused, got %v", err)
	}
}

// covers: EVD-22
func TestEVD22_ReindexFromMeta(t *testing.T) {
	c, _ := newCase(t)
	run, _ := c.NewRun("pulled", "pull", "local", "local")
	os.WriteFile(run.Path("a.log"), []byte("a\nb\n"), 0o600)
	ev, _ := run.Register("a.log", "/var/log/a.log")
	run.Finish("ok")
	dir := c.Dir
	c.Close()
	os.Remove(filepath.Join(dir, "case.db"))
	c2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.Lookup(ev.Ref); err == nil {
		t.Fatal("expected an empty index after deleting case.db")
	}
	n, err := c2.Reindex()
	if err != nil || n != 1 {
		t.Fatalf("reindex n=%d err=%v", n, err)
	}
	info, err := c2.Lookup(ev.Ref)
	if err != nil || info.SHA256 != ev.SHA256 || info.Lines != 2 {
		t.Errorf("evidence not restored: %+v %v", info, err)
	}
}

// covers: TRN-04
func TestTRN04_TargetLock(t *testing.T) {
	c, _ := newCase(t)
	unlock, err := c.Lock("192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Lock("192.0.2.10"); !errors.Is(err, ErrRefused) {
		t.Errorf("second lock: %v, want ErrRefused", err)
	}
	if u2, err := c.Lock("192.0.2.11"); err != nil {
		t.Errorf("a different target must not be blocked: %v", err)
	} else {
		u2()
	}
	unlock()
	u3, err := c.Lock("192.0.2.10")
	if err != nil {
		t.Fatalf("lock after unlock: %v", err)
	}
	u3()
	// a lock left by a dead process is replaced
	os.WriteFile(filepath.Join(c.Dir, "locks", "192.0.2.10.lock"), []byte("999999999\n"), 0o600)
	u4, err := c.Lock("192.0.2.10")
	if err != nil {
		t.Fatalf("stale lock not replaced: %v", err)
	}
	u4()
}

// covers: CLI-02
func TestCLI02_Resolve(t *testing.T) {
	c, cwd := newCase(t)
	t.Setenv("IRKIT_CASE", "")
	t.Setenv("IRKIT_ROOT", "")
	if d, _, err := Resolve("", "", cwd); err != nil || d != c.Dir {
		t.Errorf("pointer file: %q %v", d, err)
	}
	other := t.TempDir()
	if _, _, err := Resolve("", "", other); !errors.Is(err, ErrUsage) {
		t.Errorf("no case selected must be a usage error, got %v", err)
	}
	t.Setenv("IRKIT_CASE", c.Dir)
	if d, _, _ := Resolve("", "", other); d != c.Dir {
		t.Errorf("env: %q", d)
	}
	t.Setenv("IRKIT_ROOT", filepath.Dir(c.Dir))
	if d, _, _ := Resolve("CASE-1", "", other); d != c.Dir {
		t.Errorf("flag id under root: %q", d)
	}
	if _, _, err := Resolve("../x y", "", other); err == nil {
		// a path form is allowed; Open decides whether it exists
		_ = err
	}
	if _, _, err := Resolve("bad id!", "", other); !errors.Is(err, ErrUsage) {
		t.Errorf("invalid id: %v", err)
	}
}

func TestIOC(t *testing.T) { // covers: CLI-18
	c, _ := newCase(t)
	ok := [][2]string{{"ip", "203.0.113.9"}, {"ip", "2001:db8::1"}, {"domain", "c2.example.org"}, {"sha256", strings.Repeat("ab", 32)}, {"path", "/tmp/.x y"}, {"url", "http://example.org/a?b=c d"}}
	for _, kv := range ok {
		if err := c.AddIOC(kv[0], kv[1], "note \x1b[31m"); err != nil {
			t.Errorf("%v: %v", kv, err)
		}
	}
	for _, kv := range [][2]string{{"ip", "not an ip"}, {"domain", "a b.example"}, {"sha256", "abc"}, {"email", "a@example.org"}, {"ip", ""}} {
		if err := c.AddIOC(kv[0], kv[1], ""); !errors.Is(err, ErrUsage) {
			t.Errorf("%v accepted", kv)
		}
	}
	rows, _ := c.IOCs()
	if len(rows) != len(ok) {
		t.Fatalf("rows=%d", len(rows))
	}
	if _, has := rows[4]["value"]; has || rows[4]["untrusted_text"] == "" {
		t.Error("free-text IOC values must be carried as untrusted_text")
	}
}

// covers: CLI-02 CLI-24
func TestCLI02_ResolveByNameLooksNextToPointer(t *testing.T) {
	t.Setenv("IRKIT_ROOT", "")
	t.Setenv("IRKIT_CASE", "")
	cwd := t.TempDir()
	custom := filepath.Join(t.TempDir(), "elsewhere")
	c, err := Create(custom, "X")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := SetPointer(cwd, c.Dir, false); err != nil {
		t.Fatal(err)
	}
	// The field bug: "case init X --root D" then "--case X" without --root.
	dir, src, err := Resolve("X", "", cwd)
	if err != nil || dir != c.Dir || src != SourceFlag {
		t.Fatalf("got %q %q %v", dir, src, err)
	}
	// A sibling of the pointed-to case resolves too; the default root is the fallback.
	def, _ := Create(filepath.Join(cwd, "irkit-cases"), "Y")
	def.Close()
	if dir, _, err := Resolve("Y", "", cwd); err != nil || dir != def.Dir {
		t.Fatalf("default root fallback: %q %v", dir, err)
	}
	// Nowhere: usage error naming where it looked, without echoing the pointer's content.
	_, _, err = Resolve("NOPE", "", cwd)
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), filepath.Join(cwd, "irkit-cases", "NOPE")) || !strings.Contains(err.Error(), "--root") {
		t.Fatalf("error: %v", err)
	}
	if strings.Contains(err.Error(), custom) {
		t.Errorf("error echoes the pointer content: %v", err)
	}
	// An explicit root is the only place looked at.
	if dir, _, _ := Resolve("X", filepath.Join(cwd, "other"), cwd); dir != filepath.Join(cwd, "other", "X") {
		t.Errorf("explicit --root must not fall back: %q", dir)
	}
	t.Setenv("IRKIT_ROOT", filepath.Join(cwd, "envroot"))
	if dir, _, _ := Resolve("X", "", cwd); dir != filepath.Join(cwd, "envroot", "X") {
		t.Errorf("IRKIT_ROOT must not fall back: %q", dir)
	}
	t.Setenv("IRKIT_ROOT", "")
	// Sources.
	if _, src, _ := Resolve("", "", cwd); src != SourcePointer {
		t.Errorf("pointer source: %q", src)
	}
	t.Setenv("IRKIT_CASE", "Y")
	if dir, src, _ := Resolve("", "", cwd); src != SourceEnv || dir != def.Dir {
		t.Errorf("env beats pointer: %q %q", dir, src)
	}
}

// covers: CLI-10
func TestCLI10_SetPointerDoesNotReplaceUnlessAsked(t *testing.T) {
	cwd := t.TempDir()
	if err := SetPointer(cwd, "/a", false); err != nil {
		t.Fatal(err)
	}
	if err := SetPointer(cwd, "/b", false); !errors.Is(err, ErrPointerTaken) {
		t.Fatalf("second create: %v", err)
	}
	if p, _ := Pointer(cwd); p != "/a" {
		t.Fatalf("pointer changed to %q", p)
	}
	if err := SetPointer(cwd, "/b", true); err != nil {
		t.Fatal(err)
	}
	if p, _ := Pointer(cwd); p != "/b" {
		t.Fatalf("replace: %q", p)
	}
	if m, _ := filepath.Glob(filepath.Join(cwd, ".irkit-case.*")); len(m) != 0 {
		t.Errorf("temp files left: %v", m)
	}
}
