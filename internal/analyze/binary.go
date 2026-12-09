package analyze

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/c4bbage/irkit/internal/envelope"
)

// ANL-13, ANL-20: one file. Hash, identify, detect packing, then list
// notable strings. A packed file gets no string findings at all, because
// "string not found" means nothing for a packed file.

func init() { Register("binary", analyzeBinary) }

const (
	maxBinaryBytes   = 256 << 20
	entropyPacked    = 7.2
	maxStringFinding = 25
	minStringLen     = 6
)

var (
	ipv4Re       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Re       = regexp.MustCompile(`[0-9A-Fa-f:]*::[0-9A-Fa-f:]*`)
	urlRe        = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>]+`)
	downloaderRe = regexp.MustCompile(`(?i)\b(?:wget|curl|tftp)\s+\S`)
)

// literalKinds are fixed strings whose containing printable run is reported.
var literalKinds = []struct{ sub, kind string }{
	{"/tmp/", "tmp_path"},
	{"/dev/shm/", "shm_path"},
	{"/dev/tcp/", "dev_tcp"},
	{"/etc/shadow", "shadow_file"},
	{"LD_PRELOAD", "ld_preload"},
	{"stratum+tcp", "miner_pool"},
}

type binInfo struct {
	kind   string // elf, pe, macho, script, text, data
	arch   string
	upx    bool // UPX section names found
	parsed bool // the format parser accepted the file
	static bool
	strip  bool
	isExec bool
}

func analyzeBinary(path string, opt Options) (*Output, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: binary needs a regular file (symlinks are not followed)", ErrUsage)
	}
	if st.Size() > maxBinaryBytes {
		return nil, fmt.Errorf("%w: file larger than %d MiB", ErrUsage, maxBinaryBytes>>20)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	info := identify(data)
	entropy := shannon(data)

	packer := "none"
	switch {
	case info.isExec && info.upx:
		packer = "upx"
	case info.isExec && entropy >= entropyPacked:
		packer = "unknown-high-entropy"
	}
	reliable := packer == "none"

	out := &Output{}
	if !opt.From.IsZero() || !opt.To.IsZero() {
		out.Notes = append(out.Notes, "binary has no event time; --from and --to do not apply")
	}
	out.Coverage = &envelope.Coverage{Lines: 1, SourceTZ: ""}

	f := map[string]any{
		"sha256":           hex.EncodeToString(sum[:]),
		"size":             int64(len(data)),
		"type":             info.kind,
		"arch":             info.arch,
		"entropy":          math.Round(entropy*100) / 100,
		"packer":           packer,
		"strings_reliable": reliable,
	}
	if info.kind == "elf" && info.parsed {
		f["static"] = info.static
		f["stripped"] = info.strip
	}
	out.Findings = append(out.Findings, finding("binary.info", envelope.Info, f, "", "1"))

	if !reliable {
		out.Findings = append(out.Findings, finding("binary.packed", envelope.High, map[string]any{
			"packer":           packer,
			"strings_reliable": false,
		}, "", "1"))
		return out, nil
	}

	strs, dropped, capped := stringFindings(data)
	out.Findings = append(out.Findings, strs...)
	if dropped > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("binary.strings: %d further notable strings not shown", dropped))
	}
	if capped {
		out.Notes = append(out.Notes, capNote("binary.strings"))
	}
	return out, nil
}

// identify classifies the file by its magic bytes first; a parser failure
// is recorded but is not an error (a damaged or truncated header still
// counts as its magic type).
func identify(data []byte) binInfo {
	bi := binInfo{kind: "data", arch: "none"}
	switch {
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		bi.kind, bi.isExec, bi.arch = "elf", true, "unknown"
		bi.upx = bytes.Contains(data, []byte("UPX!"))
		if f, err := elf.NewFile(bytes.NewReader(data)); err == nil {
			bi.parsed = true
			bi.arch = elfArch(f.Machine)
			bi.static = true
			for _, p := range f.Progs {
				if p.Type == elf.PT_INTERP {
					bi.static = false
				}
			}
			bi.strip = f.Section(".symtab") == nil
			for _, s := range f.Sections {
				if s.Name == "UPX0" || s.Name == "UPX1" {
					bi.upx = true
				}
			}
		}
	case bytes.HasPrefix(data, []byte("MZ")) && peAt(data):
		bi.kind, bi.isExec, bi.arch = "pe", true, "unknown"
		bi.upx = bytes.Contains(data, []byte("UPX!"))
		if f, err := pe.NewFile(bytes.NewReader(data)); err == nil {
			bi.parsed = true
			bi.arch = peArch(f.FileHeader.Machine)
			for _, s := range f.Sections {
				if s.Name == "UPX0" || s.Name == "UPX1" {
					bi.upx = true
				}
			}
		}
	case isMachoMagic(data):
		bi.kind, bi.isExec, bi.arch = "macho", true, "unknown"
		bi.upx = bytes.Contains(data, []byte("UPX!"))
		if f, err := macho.NewFile(bytes.NewReader(data)); err == nil {
			bi.parsed = true
			bi.arch = machoArch(f.Cpu)
		}
	case bytes.HasPrefix(data, []byte("#!")):
		bi.kind = "script"
	case isText(data):
		bi.kind = "text"
	}
	return bi
}

func peAt(data []byte) bool {
	if len(data) < 0x40 {
		return false
	}
	off := int(uint32(data[0x3c]) | uint32(data[0x3d])<<8 | uint32(data[0x3e])<<16 | uint32(data[0x3f])<<24)
	return off > 0 && off+4 <= len(data) && bytes.Equal(data[off:off+4], []byte("PE\x00\x00"))
}

// isMachoMagic accepts the 32- and 64-bit Mach-O magics in either byte order.
func isMachoMagic(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	be := binary.BigEndian.Uint32(data)
	le := binary.LittleEndian.Uint32(data)
	return be == 0xfeedface || be == 0xfeedfacf || le == 0xfeedface || le == 0xfeedfacf
}

func elfArch(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "x86_64"
	case elf.EM_AARCH64:
		return "aarch64"
	case elf.EM_386:
		return "i386"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_MIPS:
		return "mips"
	case elf.EM_PPC64:
		return "ppc64"
	case elf.EM_RISCV:
		return "riscv"
	}
	return "other"
}

func peArch(m uint16) string {
	switch m {
	case 0x8664:
		return "x86_64"
	case 0x14c:
		return "i386"
	case 0xaa64:
		return "aarch64"
	case 0x1c4:
		return "arm"
	}
	return "other"
}

func machoArch(c macho.Cpu) string {
	switch c {
	case macho.CpuAmd64:
		return "x86_64"
	case macho.CpuArm64:
		return "aarch64"
	case macho.Cpu386:
		return "i386"
	case macho.CpuArm:
		return "arm"
	}
	return "other"
}

func isText(data []byte) bool {
	for _, b := range data {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return false
		}
	}
	return true
}

// shannon returns the Shannon entropy of data in bits per byte.
func shannon(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	var h float64
	n := float64(len(data))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// stringFindings extracts printable runs and reports the notable ones, at
// most maxStringFinding in total.
func stringFindings(data []byte) (out []envelope.Finding, dropped int, capped bool) {
	seen := map[string]bool{}
	emit := func(kind, text string) {
		key := kind + "\x00" + text
		if seen[key] {
			return
		}
		if len(seen) >= MaxKeys {
			capped = true
			return
		}
		seen[key] = true
		if len(out) >= maxStringFinding {
			dropped++
			return
		}
		out = append(out, finding("binary.strings", envelope.Info,
			map[string]any{"kind": kind}, text, "1"))
	}
	for _, run := range printableRuns(data, minStringLen) {
		for _, m := range ipv4Re.FindAllString(run, -1) {
			if a, err := netip.ParseAddr(m); err == nil && a.Is4() {
				emit("ipv4", m)
			}
		}
		for _, m := range ipv6Re.FindAllString(run, -1) {
			if a, err := netip.ParseAddr(m); err == nil && a.Is6() {
				emit("ipv6", m)
			}
		}
		for _, m := range urlRe.FindAllString(run, -1) {
			emit("url", m)
		}
		for _, m := range downloaderRe.FindAllString(run, -1) {
			emit("downloader", m)
		}
		for _, lk := range literalKinds {
			if strings.Contains(run, lk.sub) {
				emit(lk.kind, run)
			}
		}
	}
	return out, dropped, capped
}

// printableRuns returns runs of printable ASCII at least min bytes long.
// Runs are cut at MaxLine so that one huge run cannot make matching slow.
func printableRuns(data []byte, min int) []string {
	var runs []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= min {
			r := data[start:end]
			if len(r) > MaxLine {
				r = r[:MaxLine]
			}
			runs = append(runs, string(r))
		}
		start = -1
	}
	for i, b := range data {
		if b >= 0x20 && b < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(data))
	return runs
}
