package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func known(n string) bool { return n == "triage" || n == "web" }

func good() *Bundle {
	raw := []byte("=== SEC:identity ===\nhostname=h\n=== END rc=0 ===\n")
	return &Bundle{
		Manifest: Manifest{Schema: Schema, IrkitVersion: "0.1.0-dev", CollectedAt: "2026-12-09T03:15:00Z", CollectorPID: 4242, CollectorExe: "/dev/shm/irkit",
			Probes: []Probe{{Name: "triage", Version: 1, ScriptSHA256: strings.Repeat("a", 64), RawSHA256: Sum(raw), Bytes: int64(len(raw)), StartedAt: "2026-12-09T03:15:00Z"}}},
		Files: map[string]*Files{"triage": {Raw: raw, Stderr: []byte("e\n"), Script: []byte("echo\n")}},
	}
}

// pack builds an archive from raw tar headers, so that hostile layouts can be expressed.
func pack(t *testing.T, entries ...tar.Header) func(bodies ...string) []byte {
	return func(bodies ...string) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for i, h := range entries {
			h := h
			if h.Typeflag == 0 {
				h.Typeflag = tar.TypeReg
			}
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(bodies[i]))
			}
			h.Mode = 0o600
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if h.Typeflag == tar.TypeReg {
				tw.Write([]byte(bodies[i]))
			}
		}
		tw.Close()
		zw.Close()
		return buf.Bytes()
	}
}

// covers: EVD-15
func TestEVD15_RoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, good()); err != nil {
		t.Fatal(err)
	}
	b, err := Read(buf.Bytes(), known)
	if err != nil {
		t.Fatal(err)
	}
	if b.Manifest.CollectorPID != 4242 || string(b.Files["triage"].Stderr) != "e\n" || !strings.Contains(string(b.Files["triage"].Raw), "hostname=h") {
		t.Errorf("round trip lost data: %+v", b.Manifest)
	}
}

// covers: EVD-15
func TestEVD15_HostileBundlesAreRejected(t *testing.T) {
	g := good()
	man := func(edit func(*Manifest)) string {
		m := g.Manifest
		m.Probes = append([]Probe{}, m.Probes...)
		if edit != nil {
			edit(&m)
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	raw := string(g.Files["triage"].Raw)
	mh, rh := tar.Header{Name: "manifest.json"}, tar.Header{Name: "triage/raw.out"}
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"not gzip", []byte("plain text"), ErrFormat},
		{"gzip but not tar", func() []byte {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			z.Write([]byte("hello"))
			z.Close()
			return b.Bytes()
		}(), ErrFormat},
		{"no manifest", pack(t, rh)(raw), ErrFormat},
		{"manifest not JSON", pack(t, mh, rh)("{", raw), ErrFormat},
		{"unknown schema", pack(t, mh, rh)(man(func(m *Manifest) { m.Schema = "irkit.bundle/9" }), raw), ErrFormat},
		{"unknown manifest field", pack(t, mh, rh)(strings.Replace(man(nil), `{"schema"`, `{"extra":1,"schema"`, 1), raw), ErrFormat},
		{"traversal name", pack(t, mh, rh, tar.Header{Name: "../../etc/cron.d/x"})(man(nil), raw, "x"), ErrRefused},
		{"absolute name", pack(t, mh, rh, tar.Header{Name: "/etc/passwd"})(man(nil), raw, "x"), ErrRefused},
		{"nested traversal", pack(t, mh, rh, tar.Header{Name: "triage/../../x"})(man(nil), raw, "x"), ErrRefused},
		{"unexpected file", pack(t, mh, rh, tar.Header{Name: "triage/extra.bin"})(man(nil), raw, "x"), ErrRefused},
		{"symlink", pack(t, mh, rh, tar.Header{Name: "triage/stderr.txt", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"})(man(nil), raw, ""), ErrRefused},
		{"hard link", pack(t, mh, rh, tar.Header{Name: "triage/script.sh", Typeflag: tar.TypeLink, Linkname: "manifest.json"})(man(nil), raw, ""), ErrRefused},
		{"directory", pack(t, mh, rh, tar.Header{Name: "triage/", Typeflag: tar.TypeDir})(man(nil), raw, ""), ErrRefused},
		{"duplicate entry", pack(t, mh, rh, rh)(man(nil), raw, raw), ErrRefused},
		{"unknown probe files", pack(t, mh, rh, tar.Header{Name: "nope/raw.out"})(man(nil), raw, "x"), ErrRefused},
		{"unlisted probe files", pack(t, mh, rh, tar.Header{Name: "web/raw.out"})(man(nil), raw, "x"), ErrRefused},
		{"unknown probe in manifest", pack(t, mh, rh)(man(func(m *Manifest) { m.Probes[0].Name = "nope" }), raw), ErrRefused},
		{"output altered", pack(t, mh, rh)(man(nil), raw+"extra\n"), ErrRefused},
		{"output missing", pack(t, mh, tar.Header{Name: "triage/stderr.txt"})(man(nil), "x"), ErrRefused},
		{"bad hash field", pack(t, mh, rh)(man(func(m *Manifest) { m.Probes[0].ScriptSHA256 = "zz" }), raw), ErrRefused},
		{"bad time field", pack(t, mh, rh)(man(func(m *Manifest) { m.CollectedAt = "now\x1b[31m" }), raw), ErrRefused},
		{"bad version field", pack(t, mh, rh)(man(func(m *Manifest) { m.IrkitVersion = "1; rm -rf /" }), raw), ErrRefused},
		{"negative pid", pack(t, mh, rh)(man(func(m *Manifest) { m.CollectorPID = -5 }), raw), ErrRefused},
		{"no probes", pack(t, mh)(man(func(m *Manifest) { m.Probes = nil })), ErrRefused},
	}
	for _, c := range cases {
		if _, err := Read(c.data, known); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	// too many entries
	hs := []tar.Header{mh}
	bodies := []string{man(nil)}
	for i := 0; i < MaxEntries+2; i++ {
		hs = append(hs, tar.Header{Name: "triage/raw.out"})
		bodies = append(bodies, raw)
	}
	if _, err := Read(pack(t, hs...)(bodies...), known); !errors.Is(err, ErrRefused) {
		t.Errorf("entry flood: %v", err)
	}
}

// A highly compressible entry must hit the size cap, not exhaust memory.
// covers: EVD-15
func TestEVD15_SizeCap(t *testing.T) {
	if testing.Short() {
		t.Skip("large input")
	}
	g := good()
	m, _ := json.Marshal(g.Manifest)
	big := strings.Repeat("\x00", MaxEntry+10)
	data := pack(t, tar.Header{Name: "manifest.json"}, tar.Header{Name: "triage/raw.out"})(string(m), big)
	if len(data) > 1<<20 {
		t.Fatalf("test input should compress well, got %d bytes", len(data))
	}
	if _, err := Read(data, known); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversize entry: %v", err)
	}
}
