package cli

import (
	"fmt"
	"strings"
)

// Flags that take a value; the ones in multiFlags may repeat.
var valueFlags = set("case format budget lang tz root via probe arg analyze lines grep note from to source-tz year encoding time-format contains count-by top timeout max-bytes target probes out sha256")
var multiFlags = set("arg contains")
var boolFlags = set("help select no-select")

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

type parsed struct {
	pos   []string
	flags map[string][]string
}

func (p *parsed) get(name string) string {
	if v := p.flags[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

func (p *parsed) has(name string) bool { _, ok := p.flags[name]; return ok }

// parseArgs accepts flags anywhere on the line (--name value or --name=value).
// "--" ends flag parsing. Unknown flags are errors.
func parseArgs(args []string) (*parsed, error) {
	p := &parsed{flags: map[string][]string{}}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			p.pos = append(p.pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "--") {
			if strings.HasPrefix(a, "-") && a != "-" {
				return nil, fmt.Errorf("unknown option %q (options use two dashes)", clip(a))
			}
			p.pos = append(p.pos, a)
			continue
		}
		name, val, hasVal := strings.Cut(a[2:], "=")
		switch {
		case boolFlags[name]:
			p.flags[name] = []string{"true"}
		case valueFlags[name]:
			if !hasVal {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("option --%s needs a value", name)
				}
				i++
				val = args[i]
			}
			if len(p.flags[name]) > 0 && !multiFlags[name] {
				return nil, fmt.Errorf("option --%s given more than once", name)
			}
			p.flags[name] = append(p.flags[name], val)
		default:
			return nil, fmt.Errorf("unknown option %q", clip(a))
		}
	}
	return p, nil
}

// clip keeps user-supplied text in error messages short and printable.
func clip(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i >= 40 {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r == 0x7f {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
