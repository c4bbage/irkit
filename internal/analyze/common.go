package analyze

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
)

// rfc formats t as RFC 3339 in UTC (ENV-14).
func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// inWindow reports whether t lies in [opt.From, opt.To]. Zero bounds are
// unbounded. Both bounds are inclusive (ANL-05).
func inWindow(t time.Time, opt Options) bool {
	if !opt.From.IsZero() && t.Before(opt.From) {
		return false
	}
	if !opt.To.IsZero() && t.After(opt.To) {
		return false
	}
	return true
}

// span tracks the earliest and latest timestamp seen inside the window.
type span struct {
	first, last time.Time
	seen        bool
}

func (s *span) add(t time.Time) {
	if !s.seen || t.Before(s.first) {
		s.first = t
	}
	if !s.seen || t.After(s.last) {
		s.last = t
	}
	s.seen = true
}

func (s *span) strings() (string, string) {
	if !s.seen {
		return "", ""
	}
	return rfc(s.first), rfc(s.last)
}

// lineStats counts lines that could not be parsed. Lines the LineReader has
// already counted (overlong or undecoded) are not counted twice (ANL-03).
type lineStats struct {
	parseFailed int64
}

// next reads one line and reports whether the reader flagged it itself.
func next(lr *LineReader) (line string, ok bool, flagged bool, err error) {
	pre := lr.Overlong + lr.Undecoded
	line, ok, err = lr.Next()
	if err != nil || !ok {
		return line, ok, false, err
	}
	return line, true, lr.Overlong+lr.Undecoded > pre, nil
}

// fail records a line that did not parse, unless the reader already counted it.
func (s *lineStats) fail(flagged bool) {
	if !flagged {
		s.parseFailed++
	}
}

func (s *lineStats) unparsed(lr *LineReader) int64 {
	return s.parseFailed + lr.Overlong + lr.Undecoded
}

// capMap is a map keyed by input content that refuses new keys once it
// holds limit entries (the MaxKeys rule). It records that it hit the cap.
type capMap[V any] struct {
	m      map[string]*V
	limit  int
	capped bool
}

func newCapMap[V any](limit int) *capMap[V] {
	return &capMap[V]{m: map[string]*V{}, limit: limit}
}

// get returns the entry for key, creating it when there is room. It returns
// nil when the key is new and the map is full.
func (c *capMap[V]) get(key string) *V {
	if v, ok := c.m[key]; ok {
		return v
	}
	if len(c.m) >= c.limit {
		c.capped = true
		return nil
	}
	v := new(V)
	c.m[key] = v
	return v
}

// capKey shortens an input-derived key so that a single entry stays small.
func capKey(s string) string {
	const max = 256
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

// capNote is the note added when a MaxKeys cap was hit.
func capNote(what string) string {
	return fmt.Sprintf("%s: distinct-key limit reached; counts are lower bounds", what)
}

// lineSpec renders a first/last pair as an evidence line reference.
func lineSpec(first, last int64) string {
	if first == last {
		return fmt.Sprint(first)
	}
	return fmt.Sprintf("%d-%d", first, last)
}

// parseIP parses an IPv4 or IPv6 literal (ANL-06). An IPv6 zone is dropped.
// The returned string is the canonical form, safe for Fields.
func parseIP(s string) (string, bool) {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}

// finding builds a finding with evidence lines and no reference; the caller
// (cli.runAnalyzer) fills the reference.
func finding(code, sev string, fields map[string]any, untrusted string, lines string) envelope.Finding {
	f := envelope.Finding{Code: code, Severity: sev, Fields: fields, UntrustedText: untrusted}
	if lines != "" {
		f.Evidence = &envelope.EvRef{Lines: lines}
	}
	return f
}

// topN returns the n largest entries by count (ties broken by first line
// then key), so that output is deterministic.
type kv struct {
	key   string
	count int64
	first int64
	last  int64
}

func sortTop(items []kv, n int) []kv {
	sort.Slice(items, func(i, j int) bool {
		if items[i].count != items[j].count {
			return items[i].count > items[j].count
		}
		if items[i].first != items[j].first {
			return items[i].first < items[j].first
		}
		return items[i].key < items[j].key
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}

// ranges compresses a strictly increasing sequence of line numbers into
// "a-b" strings (for example "120-155"), keeping at most limit ranges.
type ranges struct {
	list    [][2]int64
	limit   int
	dropped int
}

func (r *ranges) add(n int64) {
	if k := len(r.list); k > 0 && r.list[k-1][1]+1 == n {
		r.list[k-1][1] = n
		return
	}
	if len(r.list) >= r.limit {
		r.dropped++
		return
	}
	r.list = append(r.list, [2]int64{n, n})
}

func (r *ranges) str(i int) string { return lineSpec(r.list[i][0], r.list[i][1]) }
