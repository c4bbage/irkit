// Package analyze holds the local analyzers (docs/contracts/analyzers.md).
// An analyzer reads a local file, never contacts a host, and returns
// findings that point at line numbers of its evidence.
package analyze

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"

	"github.com/c4bbage/irkit/internal/envelope"
)

// ErrUsage marks invalid or missing analyzer parameters (exit code 2).
var ErrUsage = errors.New("usage")

// Options are the analyzer parameters from the command line.
type Options struct {
	From, To   time.Time      // zero means unbounded (ANL-05)
	SourceTZ   *time.Location // nil means not given (ANL-04)
	Year       int            // for logs whose timestamps carry no year; 0 means not given
	Encoding   string         // fallback encoding name when a line is not UTF-8 (ANL-03)
	TimeFormat string         // textlog
	Contains   []string       // textlog, fixed strings, all must match
	CountBy    string         // textlog, "<separator>:<field index>"
	Top        int            // textlog
}

// Output is what an analyzer returns.
//
// Findings must reference evidence by line number only: set
// Evidence.Lines and leave Evidence.Ref empty; the caller fills the ref.
// Text taken from the input goes into UntrustedText, never into Fields,
// unless it has been parsed into a validated value (an IP address, a number).
type Output struct {
	Findings []envelope.Finding
	Coverage *envelope.Coverage
	Notes    []string
	// Report, when non-nil, is stored as the evidence file "report.txt" and
	// the findings' line numbers refer to it instead of the input. The
	// webshell analyzer uses it because its input is a directory or archive.
	Report []byte
}

// Func analyses the file or directory at path.
type Func func(path string, opt Options) (*Output, error)

var registry = map[string]Func{}

// Register adds an analyzer; called from init functions in this package.
func Register(name string, f Func) { registry[name] = f }

// Get returns the analyzer for name.
func Get(name string) (Func, error) {
	if f, ok := registry[name]; ok {
		return f, nil
	}
	return nil, fmt.Errorf("%w: unknown analyzer; available: %s", ErrUsage, strings.Join(Names(), ", "))
}

// Names lists the registered analyzers, sorted.
func Names() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MaxLine is the per-line cap. Longer lines are cut and counted as unparsed;
// they never end the scan early.
const MaxLine = 64 << 10

// MaxKeys bounds every aggregation keyed by input content.
const MaxKeys = 50000

// LineReader iterates over the lines of a text file, transparently reading
// gzip, with a hard per-line cap and an encoding fallback.
type LineReader struct {
	f         *os.File
	gz        *gzip.Reader
	br        *bufio.Reader
	dec       *encoding.Decoder
	N         int64 // number of the line last returned, 1-based
	Overlong  int64 // lines cut at MaxLine
	Undecoded int64 // lines that were neither UTF-8 nor decodable with the fallback
}

// OpenLines opens path for line iteration. enc may be empty.
func OpenLines(path, enc string) (*LineReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	lr := &LineReader{f: f}
	var r io.Reader = f
	var magic [2]byte
	if n, _ := io.ReadFull(f, magic[:]); n == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		f.Seek(0, io.SeekStart)
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("gzip: %w", err)
		}
		lr.gz, r = gz, gz
	} else {
		f.Seek(0, io.SeekStart)
	}
	if enc != "" {
		e, err := htmlindex.Get(enc)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("%w: unknown encoding %q", ErrUsage, enc)
		}
		lr.dec = e.NewDecoder()
	}
	lr.br = bufio.NewReaderSize(r, 256<<10)
	return lr, nil
}

func (lr *LineReader) Close() {
	if lr.gz != nil {
		lr.gz.Close()
	}
	lr.f.Close()
}

// Next returns the next line without its terminator. ok is false at the end
// of input. A read error other than EOF is returned so that a damaged file
// is never mistaken for a short one.
func (lr *LineReader) Next() (line string, ok bool, err error) {
	var buf []byte
	over, got := false, false
	for {
		chunk, rerr := lr.br.ReadSlice('\n')
		if len(chunk) > 0 {
			got = true
		}
		if room := MaxLine - len(buf); len(chunk) > room {
			if room > 0 {
				buf = append(buf, chunk[:room]...)
			}
			over = true
		} else {
			buf = append(buf, chunk...)
		}
		if rerr == bufio.ErrBufferFull {
			continue
		}
		if rerr != nil && rerr != io.EOF {
			return "", false, rerr
		}
		if !got {
			return "", false, nil
		}
		break
	}
	lr.N++
	if over {
		lr.Overlong++
	}
	s := strings.TrimRight(string(buf), "\r\n")
	if !utf8.ValidString(s) {
		decoded := false
		if lr.dec != nil {
			if d, derr := lr.dec.String(s); derr == nil && utf8.ValidString(d) && !strings.ContainsRune(d, utf8.RuneError) {
				s, decoded = d, true
			}
		}
		if !decoded {
			lr.Undecoded++
			s = strings.ToValidUTF8(s, "�")
		}
	}
	return s, true, nil
}
