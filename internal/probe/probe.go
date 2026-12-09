// Package probe loads the built-in probes, builds the script sent to a
// target and parses the sectioned output (docs/contracts/probe.md).
package probe

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/c4bbage/irkit/internal/guard"
	"github.com/c4bbage/irkit/probes"
)

// MaxSize is the size cap for one built probe (PRB-06).
const MaxSize = 16 << 10

var ErrUsage = errors.New("usage")

type Arg struct {
	Name    string
	Type    string // "int" or "path"
	Default string // empty means required
}

type Probe struct {
	Name     string
	Version  int
	Args     []Arg
	Sections []string
}

var (
	intRe = regexp.MustCompile(`^[0-9]{1,9}$`)
	// ArgValueRe is CLI-32.
	ArgValueRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,256}$`)
)

func read(name string) (string, error) {
	b, err := probes.FS.ReadFile("linux/" + name)
	return string(b), err
}

// List returns all built-in probes in manifest order.
func List() ([]Probe, error) {
	src, err := read("probes.txt")
	if err != nil {
		return nil, err
	}
	var out []Probe
	for _, line := range strings.Split(src, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 4 {
			return nil, fmt.Errorf("probes.txt: bad line %q", line)
		}
		v, err := strconv.Atoi(f[1])
		if err != nil || !guard.SafeName(f[0]) {
			return nil, fmt.Errorf("probes.txt: bad line %q", line)
		}
		p := Probe{Name: f[0], Version: v, Sections: f[3:]}
		if f[2] != "-" {
			for _, a := range strings.Split(f[2], ",") {
				parts := strings.Split(a, ":")
				if len(parts) < 2 || !guard.SafeName(parts[0]) || parts[1] != "int" && parts[1] != "path" {
					return nil, fmt.Errorf("probes.txt: bad arg %q", a)
				}
				arg := Arg{Name: parts[0], Type: parts[1]}
				if len(parts) > 2 {
					arg.Default = parts[2]
				}
				p.Args = append(p.Args, arg)
			}
		}
		for _, s := range p.Sections {
			if !guard.SafeName(s) {
				return nil, fmt.Errorf("probes.txt: bad section %q", s)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// Get returns one probe by name.
func Get(name string) (*Probe, error) {
	all, err := List()
	if err != nil {
		return nil, err
	}
	names := []string{}
	for i := range all {
		if all[i].Name == name {
			return &all[i], nil
		}
		names = append(names, all[i].Name)
	}
	sort.Strings(names)
	return nil, fmt.Errorf("%w: unknown probe; available: %s", ErrUsage, strings.Join(names, ", "))
}

// ArgsText renders the argument spec for the header and for `irkit probes`.
func (p *Probe) ArgsText() string {
	var a []string
	for _, x := range p.Args {
		s := x.Name
		if x.Default != "" {
			s += ":default:" + x.Default // only characters that pass the output's value check
		}
		a = append(a, s)
	}
	return strings.Join(a, "+")
}

// Build validates the arguments and returns the script to send (PRB-01, PRB-12).
// Values are inserted only as single-quoted assignments after validation.
func (p *Probe) Build(given map[string]string) ([]byte, error) {
	known := map[string]bool{}
	var b strings.Builder
	fmt.Fprintf(&b, "# irkit-probe: name=%s version=%d args=%s\n", p.Name, p.Version, p.ArgsText())
	for _, a := range p.Args {
		known[a.Name] = true
		v, ok := given[a.Name]
		if !ok {
			v = a.Default
		}
		if v == "" {
			return nil, fmt.Errorf("%w: probe %s needs --arg %s=<value>", ErrUsage, p.Name, a.Name)
		}
		if !ArgValueRe.MatchString(v) || a.Type == "int" && !intRe.MatchString(v) || a.Type == "path" && !strings.HasPrefix(v, "/") {
			return nil, fmt.Errorf("%w: invalid value for --arg %s (expected %s)", ErrUsage, a.Name, a.Type)
		}
		fmt.Fprintf(&b, "ARG_%s='%s'\n", a.Name, v)
	}
	for k := range given {
		if !known[k] {
			return nil, fmt.Errorf("%w: probe %s has no argument %q", ErrUsage, p.Name, k)
		}
	}
	lib, err := read("lib.sh")
	if err != nil {
		return nil, err
	}
	b.WriteString(lib)
	for _, s := range p.Sections {
		part, err := read("parts/" + s + ".sh")
		if err != nil {
			return nil, fmt.Errorf("probe %s: missing part %s", p.Name, s)
		}
		fmt.Fprintf(&b, "echo '=== SEC:%s ==='\n%s", s, part)
		if !strings.HasSuffix(part, "\n") {
			b.WriteByte('\n')
		}
	}
	b.WriteString("echo '=== END rc=0 ==='\n")
	return []byte(b.String()), nil
}

type Section struct {
	Name  string
	Start int64 // line number of the first content line (1-based, in the raw file)
	Lines []string
}

// Line returns the raw-file line number of the i-th content line.
func (s *Section) Line(i int) int64 { return s.Start + int64(i) }

type Parsed struct {
	Sections []Section
	EndSeen  bool
	RC       int
	Skipped  [][2]string // section name, reason (untrusted)
	Overlong int64       // lines cut at the per-line cap
}

func (p *Parsed) Section(name string) *Section {
	for i := range p.Sections {
		if p.Sections[i].Name == name {
			return &p.Sections[i]
		}
	}
	return nil
}

var (
	secRe = regexp.MustCompile(`^=== SEC:([a-z0-9_]{1,48}) ===$`)
	endRe = regexp.MustCompile(`^=== END rc=(-?[0-9]{1,5}) ===$`)
)

const maxLine = 8192

// Parse reads probe output. Lines longer than the cap are cut and counted,
// never silently dropped (a bufio.Scanner would stop at such a line).
func Parse(r io.Reader) (*Parsed, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	p := &Parsed{}
	var cur *Section
	var n int64
	for {
		line, over, err := readLine(br)
		if err == io.EOF && line == "" && !over {
			break
		}
		if err != nil && err != io.EOF {
			return p, err
		}
		n++
		if over {
			p.Overlong++
		}
		p.EndSeen = false
		if m := secRe.FindStringSubmatch(line); m != nil {
			p.Sections = append(p.Sections, Section{Name: m[1], Start: n + 1})
			cur = &p.Sections[len(p.Sections)-1]
		} else if m := endRe.FindStringSubmatch(line); m != nil {
			p.EndSeen = true
			p.RC, _ = strconv.Atoi(m[1])
			cur = nil
		} else if cur != nil {
			if len(cur.Lines) == 0 && strings.HasPrefix(line, "SKIP ") {
				p.Skipped = append(p.Skipped, [2]string{cur.Name, strings.TrimPrefix(line, "SKIP ")})
			}
			cur.Lines = append(cur.Lines, line)
		}
		if err == io.EOF {
			break
		}
	}
	return p, nil
}

// readLine returns one line without its terminator, cut at maxLine bytes.
func readLine(br *bufio.Reader) (string, bool, error) {
	var buf []byte
	over := false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(buf) < maxLine {
			room := maxLine - len(buf)
			if len(chunk) > room {
				buf = append(buf, chunk[:room]...)
				over = true
			} else {
				buf = append(buf, chunk...)
			}
		} else if len(chunk) > 0 && !(len(chunk) == 1 && chunk[0] == '\n') {
			over = true
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		s := strings.TrimRight(string(buf), "\r\n")
		return s, over, err
	}
}
