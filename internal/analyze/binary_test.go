package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"

	"github.com/c4bbage/irkit/internal/envelope"
)

// fakeELF returns a 64-byte ELF64 x86-64 header with no sections and no
// program headers, followed by extra. debug/elf accepts it, so it exercises
// the parsed path without shipping a real executable.
func fakeELF(extra []byte) []byte {
	h := make([]byte, 64)
	copy(h, "\x7fELF")
	h[4] = 2 // 64-bit
	h[5] = 1 // little endian
	h[6] = 1 // version
	h[16] = 2
	h[18] = 0x3e // EM_X86_64
	h[20] = 1
	h[52] = 64 // e_ehsize
	h[54] = 56 // e_phentsize
	h[58] = 64 // e_shentsize
	return append(h, extra...)
}

// covers: ANL-13 SHA-256, file type, architecture, static and stripped flags
func TestANL13_BinaryInfo(t *testing.T) {
	body := append(fakeELF(nil), []byte("\x00http://example.com/tool\x00192.0.2.10\x00/tmp/.x\x00")...)
	path := writeTemp(t, "tool", body)
	out := run(t, "binary", path, Options{})

	info := one(t, out, "binary.info")
	sum := sha256.Sum256(body)
	if info.Fields["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 = %v", info.Fields["sha256"])
	}
	if info.Fields["type"] != "elf" || info.Fields["arch"] != "x86_64" {
		t.Fatalf("type/arch = %v / %v", info.Fields["type"], info.Fields["arch"])
	}
	if info.Fields["static"] != true || info.Fields["stripped"] != true {
		t.Fatalf("static/stripped = %v / %v", info.Fields["static"], info.Fields["stripped"])
	}
	if info.Fields["strings_reliable"] != true || info.Fields["packer"] != "none" {
		t.Fatalf("packer fields = %v", info.Fields)
	}
	if out.Coverage.Lines != 1 {
		t.Fatalf("binary coverage lines = %d, want 1", out.Coverage.Lines)
	}
}

// covers: ANL-13 notable strings are listed with their kind, one per string
func TestANL13_BinaryStrings(t *testing.T) {
	body := append(fakeELF(nil), []byte("\x00http://example.com/tool\x00192.0.2.10\x00/tmp/.x\x00")...)
	out := run(t, "binary", writeTemp(t, "tool", body), Options{})
	strs := find(out, "binary.strings")
	if len(strs) != 3 {
		t.Fatalf("want 3 string findings, got %d", len(strs))
	}
	kinds := map[string]string{}
	for _, s := range strs {
		kinds[s.Fields["kind"].(string)] = s.UntrustedText
		if s.Severity != envelope.Info || lines(s) != "1" {
			t.Fatalf("string finding %+v", s)
		}
	}
	if kinds["url"] != "http://example.com/tool" || kinds["ipv4"] != "192.0.2.10" || kinds["tmp_path"] != "/tmp/.x" {
		t.Fatalf("kinds = %v", kinds)
	}
}

// covers: ANL-20 a UPX-packed file reports packer upx, strings_reliable false,
// and produces no string findings at all
func TestANL20_PackedNoStrings(t *testing.T) {
	body := append(fakeELF(nil), []byte("UPX!\x00http://example.com/x\x00/tmp/y\x00")...)
	out := run(t, "binary", writeTemp(t, "packed", body), Options{})
	info := one(t, out, "binary.info")
	if info.Fields["packer"] != "upx" || info.Fields["strings_reliable"] != false {
		t.Fatalf("info = %v", info.Fields)
	}
	p := one(t, out, "binary.packed")
	if p.Severity != envelope.High || p.Fields["strings_reliable"] != false {
		t.Fatalf("packed finding = %+v", p)
	}
	if len(find(out, "binary.strings")) != 0 {
		t.Fatal("a packed file must not produce binary.strings (ANL-20)")
	}
}

// covers: ANL-20 high entropy in an executable is treated as packed, with no
// string findings
func TestANL20_HighEntropyPackedNoStrings(t *testing.T) {
	// A linear congruential generator gives close to uniform bytes.
	noise := make([]byte, 64<<10)
	var x uint32 = 2463534242
	for i := range noise {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		noise[i] = byte(x >> 24)
	}
	body := append(fakeELF(nil), noise...)
	body = append(body, []byte("http://example.com/z")...)
	out := run(t, "binary", writeTemp(t, "blob", body), Options{})
	info := one(t, out, "binary.info")
	if info.Fields["packer"] != "unknown-high-entropy" {
		t.Fatalf("packer = %v, entropy = %v", info.Fields["packer"], info.Fields["entropy"])
	}
	if len(find(out, "binary.strings")) != 0 {
		t.Fatal("high-entropy executable must not produce binary.strings")
	}
}

// covers: ANL-13 a non-executable text file is typed as text, not packed
func TestANL13_TextFileNotPacked(t *testing.T) {
	out := run(t, "binary", writeTemp(t, "notes.txt", []byte("plain text with 192.0.2.99 inside\n")), Options{})
	info := one(t, out, "binary.info")
	if info.Fields["type"] != "text" || info.Fields["packer"] != "none" {
		t.Fatalf("info = %v", info.Fields)
	}
}

// covers: ANL-13 a file that is not regular (a symlink) is refused rather
// than followed
func TestANL13_SymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	target := writeTemp(t, "real", fakeELF(nil))
	link := dir + "/link"
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink not available: %v", err)
	}
	fn, _ := Get("binary")
	_, err := fn(link, Options{})
	mustErr(t, err, "")
}
