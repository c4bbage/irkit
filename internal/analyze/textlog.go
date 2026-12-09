package analyze

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
)

// ANL-14, ANL-21: a generic, non-judging locator. It reports where lines
// matching fixed strings occur and how often each key occurs. It never
// interprets a line.

func init() { Register("textlog", analyzeTextlog) }

// tsFormat is a compiled strftime-style timestamp pattern. Each capture
// group of re corresponds to one entry of specs.
type tsFormat struct {
	re      *regexp.Regexp
	specs   []byte
	hasZone bool
	hasYear bool
	epoch   bool
}

var tsAliases = map[string]string{
	"rfc3339": "%Y-%m-%dT%H:%M:%S%O%z",
	"syslog":  "%b %e %H:%M:%S",
	"clf":     "%d/%b/%Y:%H:%M:%S %z",
	"epoch":   "%s",
}

var tsPieces = map[byte]string{
	'Y': `(\d{4})`,
	'm': `(\d{1,2})`,
	'd': `(\d{1,2})`,
	'e': ` ?(\d{1,2})`,
	'H': `(\d{1,2})`,
	'M': `(\d{1,2})`,
	'S': `(\d{1,2})`,
	'f': `(\d{1,9})`,
	'O': `(?:\.(\d{1,9}))?`,
	'b': `([A-Za-z]{3})`,
	'z': `(Z|[+-]\d{2}:?\d{2})`,
	's': `(\d{1,11})`,
}

var monthNames = map[string]time.Month{
	"jan": time.January, "feb": time.February, "mar": time.March, "apr": time.April,
	"may": time.May, "jun": time.June, "jul": time.July, "aug": time.August,
	"sep": time.September, "oct": time.October, "nov": time.November, "dec": time.December,
}

// compileTimeFormat turns a strftime pattern or alias into a regexp that
// finds the timestamp anywhere in a line.
func compileTimeFormat(f string) (*tsFormat, error) {
	if alias, ok := tsAliases[f]; ok {
		f = alias
	}
	tf := &tsFormat{}
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		c := f[i]
		if c != '%' {
			b.WriteString(regexp.QuoteMeta(string(c)))
			continue
		}
		if i+1 >= len(f) {
			return nil, fmt.Errorf("%w: time format ends with %%", ErrUsage)
		}
		i++
		c = f[i]
		if c == '%' {
			b.WriteString("%")
			continue
		}
		piece, ok := tsPieces[c]
		if !ok {
			return nil, fmt.Errorf("%w: unsupported time format verb %%%c", ErrUsage, c)
		}
		b.WriteString(piece)
		switch c {
		case 'O':
			tf.specs = append(tf.specs, 'f')
		default:
			tf.specs = append(tf.specs, c)
		}
		switch c {
		case 'z':
			tf.hasZone = true
		case 'Y':
			tf.hasYear = true
		case 's':
			tf.epoch = true
		}
	}
	if len(tf.specs) == 0 {
		return nil, fmt.Errorf("%w: time format has no fields", ErrUsage)
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, fmt.Errorf("%w: time format: %v", ErrUsage, err)
	}
	tf.re = re
	return tf, nil
}

// parse finds the first timestamp in line. Times without a zone use
// opt.SourceTZ; times without a year use opt.Year.
func (tf *tsFormat) parse(line string, opt Options) (time.Time, bool) {
	m := tf.re.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	v := map[byte]string{}
	for i, c := range tf.specs {
		v[c] = m[i+1]
	}
	if tf.epoch {
		sec, err := strconv.ParseInt(v['s'], 10, 64)
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(sec, 0).UTC(), true
	}
	// val returns the numeric field c, or 0 when the format lacks it.
	val := func(c byte) int {
		s, ok := v[c]
		if !ok {
			return 0
		}
		n, _ := strconv.Atoi(strings.TrimSpace(s)) // digits only, cannot fail
		return n
	}
	year := opt.Year
	if _, ok := v['Y']; ok {
		year = val('Y')
	}
	month := val('m')
	if name, has := v['b']; has {
		mo, known := monthNames[strings.ToLower(name)]
		if !known {
			return time.Time{}, false
		}
		month = int(mo)
	}
	day := val('d')
	if _, ok := v['e']; ok {
		day = val('e')
	}
	hour, minute, sec := val('H'), val('M'), val('S')
	ns := 0
	if f := v['f']; f != "" {
		for len(f) < 9 {
			f += "0"
		}
		ns, _ = strconv.Atoi(f[:9])
	}
	loc := opt.SourceTZ
	if z := v['z']; z != "" {
		switch z {
		case "Z":
			loc = time.UTC
		default:
			d := strings.ReplaceAll(z, ":", "")
			hh, _ := strconv.Atoi(d[1:3])
			mm, _ := strconv.Atoi(d[3:5])
			off := hh*3600 + mm*60
			if d[0] == '-' {
				off = -off
			}
			loc = time.FixedZone("", off)
		}
	}
	if loc == nil || month < 1 || month > 12 {
		return time.Time{}, false
	}
	t := time.Date(year, time.Month(month), day, hour, minute, sec, ns, loc)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day ||
		t.Hour() != hour || t.Minute() != minute || t.Second() != sec {
		return time.Time{}, false
	}
	return t, true
}

// countBy is a parsed --count-by value.
type countBy struct {
	ws    bool
	sep   string
	index int
}

func parseCountBy(v string) (countBy, error) {
	i := strings.LastIndex(v, ":")
	if i < 0 {
		return countBy{}, fmt.Errorf("%w: --count-by wants <separator>:<field index>", ErrUsage)
	}
	idx, err := strconv.Atoi(v[i+1:])
	if err != nil || idx < 1 {
		return countBy{}, fmt.Errorf("%w: --count-by field index must be 1 or more", ErrUsage)
	}
	cb := countBy{index: idx}
	switch sep := v[:i]; sep {
	case "space":
		cb.ws = true
	case "tab":
		cb.sep = "\t"
	case "comma":
		cb.sep = ","
	case "pipe":
		cb.sep = "|"
	case "":
		return countBy{}, fmt.Errorf("%w: --count-by separator is empty", ErrUsage)
	default:
		cb.sep = sep
	}
	return cb, nil
}

func (cb countBy) key(line string) string {
	var parts []string
	if cb.ws {
		parts = strings.Fields(line)
	} else {
		parts = strings.Split(line, cb.sep)
	}
	if cb.index > len(parts) {
		return ""
	}
	return strings.TrimSpace(parts[cb.index-1])
}

type keyStat struct {
	count int64
	first int64
}

func analyzeTextlog(path string, opt Options) (*Output, error) {
	if len(opt.Contains) == 0 && opt.TimeFormat == "" && opt.CountBy == "" {
		return nil, fmt.Errorf("%w: textlog needs --contains, --time-format or --count-by", ErrUsage)
	}
	windowSet := !opt.From.IsZero() || !opt.To.IsZero()
	if windowSet && opt.TimeFormat == "" {
		return nil, fmt.Errorf("%w: --from and --to need --time-format", ErrUsage)
	}
	var tf *tsFormat
	if opt.TimeFormat != "" {
		var err error
		if tf, err = compileTimeFormat(opt.TimeFormat); err != nil {
			return nil, err
		}
		if !tf.hasZone && !tf.epoch && opt.SourceTZ == nil {
			return nil, fmt.Errorf("%w: --source-tz is required: the time format carries no zone", ErrUsage)
		}
		if !tf.hasYear && !tf.epoch && opt.Year == 0 {
			return nil, fmt.Errorf("%w: --year is required: the time format carries no year", ErrUsage)
		}
	}
	var cb *countBy
	if opt.CountBy != "" {
		c, err := parseCountBy(opt.CountBy)
		if err != nil {
			return nil, err
		}
		cb = &c
	}
	top := opt.Top
	if top < 1 {
		top = 10
	}
	if top > 50 {
		top = 50
	}

	lr, err := OpenLines(path, opt.Encoding)
	if err != nil {
		return nil, err
	}
	defer lr.Close()

	var (
		stats   lineStats
		sp      span
		rng     = ranges{limit: 20}
		matches int64
		first   int64
		last    int64
		keys    = newCapMap[keyStat](MaxKeys)
		usedTS  bool
	)
	for {
		line, ok, flagged, err := next(lr)
		if err != nil {
			return nil, fmt.Errorf("read at line %d: %w", lr.N+1, err)
		}
		if !ok {
			break
		}
		inside := true
		if tf != nil {
			t, parsed := tf.parse(line, opt)
			if !parsed {
				stats.fail(flagged)
				inside = !windowSet
			} else {
				usedTS = true
				inside = inWindow(t, opt)
				if inside {
					sp.add(t)
				}
			}
		}
		if !inside {
			continue
		}
		for _, c := range opt.Contains {
			if !strings.Contains(line, c) {
				inside = false
				break
			}
		}
		if !inside {
			continue
		}
		matches++
		if matches == 1 {
			first = lr.N
		}
		last = lr.N
		rng.add(lr.N)
		if cb != nil {
			if k := cb.key(line); k != "" {
				if ks := keys.get(capKey(k)); ks != nil {
					if ks.count == 0 {
						ks.first = lr.N
					}
					ks.count++
				}
			}
		}
	}

	out := &Output{}
	fs, ls := sp.strings()
	out.Coverage = &envelope.Coverage{First: fs, Last: ls, Lines: lr.N, UnparsedLines: stats.unparsed(lr)}
	switch {
	case tf == nil:
	case tf.epoch:
		out.Coverage.SourceTZ = "UTC"
	case tf.hasZone:
		out.Coverage.SourceTZ = "from-log"
	default:
		out.Coverage.SourceTZ = opt.SourceTZ.String()
	}
	if tf != nil && !tf.hasYear && !tf.epoch && usedTS {
		out.Coverage.Year = opt.Year
	}
	if windowSet && tf != nil && !usedTS {
		out.Notes = append(out.Notes, "no line carried a parseable timestamp; window filter excluded every line")
	}

	mf := map[string]any{"count": matches, "first_line": first, "last_line": last}
	var mlines string
	if matches > 0 {
		mlines = lineSpec(first, last)
	}
	for i := range rng.list {
		mf[fmt.Sprintf("range_%d", i+1)] = rng.str(i)
	}
	if rng.dropped > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d further line ranges not shown", rng.dropped))
	}
	out.Findings = append(out.Findings, finding("textlog.matches", envelope.Info, mf, "", mlines))

	if cb != nil {
		items := make([]kv, 0, len(keys.m))
		for k, v := range keys.m {
			items = append(items, kv{key: k, count: v.count, first: v.first})
		}
		for _, it := range sortTop(items, top) {
			out.Findings = append(out.Findings, finding("textlog.counts", envelope.Info,
				map[string]any{"count": it.count}, it.key, fmt.Sprint(it.first)))
		}
		if keys.capped {
			out.Notes = append(out.Notes, capNote("textlog.counts"))
		}
	}
	return out, nil
}
