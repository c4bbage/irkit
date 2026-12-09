//go:build !windows

package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func isolate(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("IRKIT_PLUGIN_DIR", filepath.Join(home, "plugins"))
	os.MkdirAll(filepath.Join(home, "plugins"), 0o700)
	return home
}

func script(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// covers: CLI-30
func TestCLI30_TargetValidation(t *testing.T) {
	for _, ok := range []string{"local", "192.0.2.10", "root@192.0.2.10", "ops@host.example.org:2222", "[2001:db8::1]:22", "user@[2001:db8::1]"} {
		if !ValidTarget(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"", "-oProxyCommand=id", "--help", "a b", "host;id", "host$(id)", "host\nx", "host/..", "`id`", strings.Repeat("a", 300)} {
		if ValidTarget(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bad := range []string{"relative/path", "-rf", "/a\nb", "/a\x00b", ""} {
		if ValidRemotePath(bad) {
			t.Errorf("remote path accepted %q", bad)
		}
	}
}

// covers: TRN-01 TRN-02 TRN-10 TRN-12 PRB-10
func TestTRN10_LocalExec(t *testing.T) {
	home := isolate(t)
	hist := filepath.Join(home, ".bash_history")
	os.WriteFile(hist, []byte("old\n"), 0o600)
	var out, errb bytes.Buffer
	// Capture the process's real stderr: remote stderr must go to errOut only (TRN-02).
	realErr := os.Stderr
	pr, pw, _ := os.Pipe()
	os.Stderr = pw
	res, err := localT{}.Exec(context.Background(), "local", []byte("echo \"lc=$LC_ALL hist=$HISTFILE\"; echo oops >&2; exit 3\n"), &out, &errb, ExecOptions{})
	pw.Close()
	os.Stderr = realErr
	leaked, _ := io.ReadAll(pr)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaked) != 0 {
		t.Errorf("TRN-02: remote stderr reached the process stderr: %q", leaked)
	}
	if out.String() != "lc=C hist=/dev/null\n" {
		t.Errorf("PRB-10: stdout %q", out.String())
	}
	if errb.String() != "oops\n" || res.ExitCode != 3 {
		t.Errorf("TRN-02: stderr %q exit %d", errb.String(), res.ExitCode)
	}
	if b, _ := os.ReadFile(hist); string(b) != "old\n" {
		t.Error("history file changed")
	}
	entries, _ := os.ReadDir(home)
	if len(entries) != 2 { // .bash_history and plugins/
		t.Errorf("TRN-12: files appeared in HOME: %v", entries)
	}
	if _, err := (localT{}).Exec(context.Background(), "192.0.2.1", nil, &out, &errb, ExecOptions{}); !errors.Is(err, ErrUsage) {
		t.Errorf("local transport accepted a remote target: %v", err)
	}
}

// covers: TRN-03 PRB-11
func TestTRN03_Limits(t *testing.T) {
	isolate(t)
	var out, errb bytes.Buffer
	res, err := localT{}.Exec(context.Background(), "local", []byte("while true; do echo 0123456789012345678901234567890123456789; done\n"), &out, &errb, ExecOptions{MaxBytes: 5000, Timeout: 20 * time.Second})
	if err != nil || !res.Truncated || out.Len() != 5000 {
		t.Errorf("byte cap: err=%v truncated=%v len=%d", err, res.Truncated, out.Len())
	}
	out.Reset()
	start := time.Now()
	res, err = localT{}.Exec(context.Background(), "local", []byte("echo before; sleep 30; echo after\n"), &out, &errb, ExecOptions{Timeout: 700 * time.Millisecond})
	if err != nil || !res.TimedOut || time.Since(start) > 10*time.Second {
		t.Errorf("timeout: err=%v timedOut=%v elapsed=%v", err, res.TimedOut, time.Since(start))
	}
	if out.String() != "before\n" {
		t.Errorf("output before the timeout must be kept, got %q", out.String())
	}
	if DefaultTimeout != 120*time.Second || DefaultMaxBytes != 4<<20 {
		t.Error("PRB-11: defaults changed")
	}
}

// covers: TRN-05 TRN-11
func TestTRN11_SSHInvocation(t *testing.T) {
	home := isolate(t)
	log := filepath.Join(home, "argv")
	fake := filepath.Join(home, "fakessh")
	script(t, fake, `printf '%s\n' "$@" > "`+log+`"; env > "`+log+`.env"; cat >/dev/null; echo remote-out; exit ${FAKE_EXIT:-0}`+"\n")
	t.Setenv("IRKIT_SSH", fake)
	t.Setenv("IRKIT_SFTP", fake)
	var out, errb bytes.Buffer
	if _, err := (sshT{}).Exec(context.Background(), "ops@192.0.2.10:2222", []byte("echo x\n"), &out, &errb, ExecOptions{}); err != nil {
		t.Fatal(err)
	}
	argv, _ := os.ReadFile(log)
	want := "-o\nBatchMode=yes\n-T\n-p\n2222\n--\nops@192.0.2.10\n" + RemoteShell + "\n"
	if string(argv) != want {
		t.Errorf("ssh argv:\n%s\nwant:\n%s", argv, want)
	}
	if out.String() != "remote-out\n" {
		t.Errorf("stdout %q", out.String())
	}
	// pull, IPv6
	if err := (sshT{}).Pull(context.Background(), "ops@[2001:db8::1]:22", "/var/log/a b.log", filepath.Join(home, "dst"), &errb); err != nil {
		t.Fatal(err)
	}
	argv, _ = os.ReadFile(log)
	want = "-q\n-o\nBatchMode=yes\n-P\n22\n--\nops@[2001:db8::1]:/var/log/a b.log\n" + filepath.Join(home, "dst") + "\n"
	if string(argv) != want {
		t.Errorf("sftp argv:\n%s\nwant:\n%s", argv, want)
	}
	// failures
	t.Setenv("FAKE_EXIT", "255")
	script(t, fake, `cat >/dev/null; echo "Permission denied (publickey)." >&2; exit 255`+"\n")
	if _, err := (sshT{}).Exec(context.Background(), "192.0.2.10", []byte("x"), &out, &errb, ExecOptions{}); !errors.Is(err, ErrDoNotRetry) {
		t.Errorf("auth failure: %v, want ErrDoNotRetry", err)
	}
	script(t, fake, `cat >/dev/null; echo "ssh: connect to host: Connection refused" >&2; exit 255`+"\n")
	if _, err := (sshT{}).Exec(context.Background(), "192.0.2.10", []byte("x"), &out, &errb, ExecOptions{}); !errors.Is(err, ErrTransport) {
		t.Errorf("connect failure: %v, want ErrTransport", err)
	}
	for _, bad := range []string{"user@-oProxyCommand=id", "host:notaport", "[2001:db8::1"} {
		if _, err := (sshT{}).Exec(context.Background(), bad, nil, &out, &errb, ExecOptions{}); !errors.Is(err, ErrUsage) {
			t.Errorf("target %q: %v, want ErrUsage", bad, err)
		}
	}
}

const fakePlugin = `case "$1" in
capabilities) if [ -n "$FAKE_CAPS" ]; then echo "$FAKE_CAPS"; else echo '{"protocol":1,"exec":true,"pull":true,"max_script_bytes":0,"lands_file_on_target":false}'; fi ;;
exec) printf '%s\n' "$@" > "$FAKE_LOG"; cat > "$FAKE_LOG.stdin"; echo plugin-out; echo plugin-err >&2; exit ${FAKE_EXIT:-0} ;;
pull) printf '%s\n' "$@" > "$FAKE_LOG"; [ "${FAKE_EXIT:-0}" = 0 ] && echo data > "$7"; exit ${FAKE_EXIT:-0} ;;
esac
`

// covers: TRN-20 TRN-21 TRN-22 TRN-30 TRN-33 CLI-31
func TestTRN20_Plugin(t *testing.T) {
	home := isolate(t)
	script(t, filepath.Join(home, "plugins", "irkit-transport-fake"), fakePlugin)
	t.Setenv("FAKE_LOG", filepath.Join(home, "log"))
	tr, err := Get("fake")
	if err != nil {
		t.Fatal(err)
	}
	if tr.LandsFile() || tr.MaxScript() != 0 || tr.Name() != "fake" {
		t.Errorf("capabilities not read: %+v", tr)
	}
	var out, errb bytes.Buffer
	if _, err := tr.Exec(context.Background(), "host-a", []byte("SCRIPT"), &out, &errb, ExecOptions{Timeout: 30 * time.Second, MaxBytes: 1000}); err != nil {
		t.Fatal(err)
	}
	argv, _ := os.ReadFile(filepath.Join(home, "log"))
	if string(argv) != "exec\n--target\nhost-a\n--timeout\n30\n--max-bytes\n1000\n" {
		t.Errorf("TRN-21 argv: %q", argv)
	}
	if in, _ := os.ReadFile(filepath.Join(home, "log.stdin")); string(in) != "SCRIPT" {
		t.Errorf("script not passed on stdin: %q", in)
	}
	if out.String() != "plugin-out\n" || errb.String() != "plugin-err\n" {
		t.Errorf("streams: %q / %q", out.String(), errb.String())
	}
	dst := filepath.Join(home, "dst")
	if err := tr.Pull(context.Background(), "host-a", "/var/log/x", dst, &errb); err != nil {
		t.Fatal(err)
	}
	argv, _ = os.ReadFile(filepath.Join(home, "log"))
	if string(argv) != "pull\n--target\nhost-a\n--remote\n/var/log/x\n--local\n"+dst+"\n" {
		t.Errorf("TRN-22 argv: %q", argv)
	}
	for code, want := range map[string]error{"6": ErrDoNotRetry, "3": ErrTransport, "1": ErrTransport, "42": ErrTransport} {
		t.Setenv("FAKE_EXIT", code)
		if _, err := tr.Exec(context.Background(), "host-a", nil, &out, &errb, ExecOptions{}); !errors.Is(err, want) {
			t.Errorf("TRN-30: plugin exit %s -> %v, want %v", code, err, want)
		}
		if err := tr.Pull(context.Background(), "host-a", "/x", filepath.Join(home, "d"+code), &errb); !errors.Is(err, want) {
			t.Errorf("TRN-30: plugin pull exit %s -> %v, want %v", code, err, want)
		}
	}
	t.Setenv("FAKE_CAPS", `{"protocol":1,"exec":true,"pull":false,"max_script_bytes":512,"lands_file_on_target":true}`)
	tr2, _ := Get("fake")
	if !tr2.LandsFile() || tr2.MaxScript() != 512 {
		t.Error("capabilities flags not honoured")
	}
	t.Setenv("FAKE_CAPS", `{"protocol":2}`)
	if _, err := Get("fake"); !errors.Is(err, ErrTransport) {
		t.Errorf("unsupported protocol: %v", err)
	}
	for _, bad := range []string{"../x", "Fake", "a b", "-x", ""} {
		if _, err := Get(bad); !errors.Is(err, ErrUsage) {
			t.Errorf("CLI-31: transport name %q: %v", bad, err)
		}
	}
	if _, err := Get("missing"); !errors.Is(err, ErrUsage) {
		t.Errorf("missing plugin: %v", err)
	}
}
