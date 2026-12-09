// Package envelope defines the single output shape of every irkit command
// (docs/contracts/envelope.md) and renders it under a hard byte budget.
package envelope

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/guard"
	"github.com/c4bbage/irkit/internal/i18n"
)

const (
	Schema        = "irkit.result/0.1"
	DefaultBudget = 8000
	MinBudget     = 1024
	MaxBudget     = 1 << 20
)

// Statuses and their exit codes (docs/contracts/cli.md).
const (
	StatusOK         = "ok"
	StatusUsage      = "usage"
	StatusTransport  = "transport_error"
	StatusPartial    = "partial"
	StatusRefused    = "refused"
	StatusDoNotRetry = "do_not_retry"
	StatusInternal   = "internal_error"
)

// ExitCode maps a status to the process exit code.
func ExitCode(status string) int {
	switch status {
	case StatusOK:
		return 0
	case StatusUsage:
		return 2
	case StatusTransport:
		return 3
	case StatusPartial:
		return 4
	case StatusRefused:
		return 5
	case StatusDoNotRetry:
		return 6
	}
	return 1
}

const (
	High   = "high"
	Medium = "medium"
	Info   = "info"
)

func sevRank(s string) int {
	switch s {
	case High:
		return 0
	case Medium:
		return 1
	}
	return 2
}

type Skipped struct {
	Name          string `json:"name"`
	UntrustedText string `json:"untrusted_text"`
}

type Coverage struct {
	First         string `json:"first"`
	Last          string `json:"last"`
	Lines         int64  `json:"lines"`
	UnparsedLines int64  `json:"unparsed_lines"`
	SourceTZ      string `json:"source_tz"`
	Year          int    `json:"assumed_year,omitempty"`
}

type DataQuality struct {
	Complete         bool      `json:"complete"`
	Truncated        bool      `json:"truncated"`
	SectionsExpected int       `json:"sections_expected"`
	SectionsSeen     int       `json:"sections_seen"`
	SectionsSkipped  []Skipped `json:"sections_skipped"`
	Coverage         *Coverage `json:"coverage"`
	Notes            []string  `json:"notes"`
}

type EvRef struct {
	Ref   string `json:"ref"`
	Lines string `json:"lines,omitempty"`
}

type Finding struct {
	Code          string         `json:"code"`
	Severity      string         `json:"severity"`
	Summary       string         `json:"summary"`
	Fields        map[string]any `json:"fields,omitempty"`
	UntrustedText string         `json:"untrusted_text,omitempty"`
	Evidence      *EvRef         `json:"evidence,omitempty"`
	// Set only on a finding merged from several runs (ENV-22).
	SeenIn       []string `json:"seen_in,omitempty"`
	MoreEvidence []EvRef  `json:"more_evidence,omitempty"`
}

// Merge folds findings that say the same thing into one (ENV-22): same code,
// same untrusted text and same pid. sources[i] names the probe finding i came
// from. The merged finding keeps the higher severity and every evidence
// reference. Order is that of first appearance.
func Merge(fs []Finding, sources []string) []Finding {
	type key struct {
		code, text string
		pid        any
	}
	idx := map[key]int{}
	var out []Finding
	for i, f := range fs {
		k := key{f.Code, f.UntrustedText, f.Fields["pid"]}
		j, ok := idx[k]
		if !ok || f.UntrustedText == "" {
			idx[k] = len(out)
			out = append(out, f)
			if i < len(sources) {
				out[len(out)-1].SeenIn = []string{sources[i]}
			}
			continue
		}
		m := &out[j]
		if sevRank(f.Severity) < sevRank(m.Severity) {
			m.Severity = f.Severity
		}
		if f.Evidence != nil {
			m.MoreEvidence = append(m.MoreEvidence, *f.Evidence)
		}
		if i < len(sources) && !slices.Contains(m.SeenIn, sources[i]) {
			m.SeenIn = append(m.SeenIn, sources[i])
		}
	}
	for i := range out {
		if len(out[i].SeenIn) < 2 && len(out[i].MoreEvidence) == 0 {
			out[i].SeenIn = nil // only worth the bytes when something was merged
		}
	}
	return out
}

type Evidence struct {
	Ref    string `json:"ref"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Lines  int64  `json:"lines"`
}

type Line struct {
	N             int64  `json:"n"`
	UntrustedText string `json:"untrusted_text"`
}

type Counts struct {
	Findings   int            `json:"findings"`
	BySeverity map[string]int `json:"by_severity"`
}

type Omitted struct {
	Findings int `json:"findings"`
	Rows     int `json:"rows,omitempty"`
	Lines    int `json:"lines,omitempty"`
}

// Result is the envelope. Text that originated on a target may only be
// placed in the UntrustedText fields.
type Result struct {
	Schema      string           `json:"schema"`
	Command     string           `json:"command"`
	Status      string           `json:"status"`
	Case        string           `json:"case,omitempty"`
	CaseSource  string           `json:"case_source,omitempty"` // flag, env or pointer (CLI-24)
	RunID       string           `json:"run_id,omitempty"`
	Target      string           `json:"target,omitempty"`
	StartedAt   string           `json:"started_at,omitempty"`
	DurationMS  int64            `json:"duration_ms"`
	DataQuality DataQuality      `json:"data_quality"`
	Counts      Counts           `json:"counts"`
	Findings    []Finding        `json:"findings"`
	Omitted     Omitted          `json:"omitted"`
	Evidence    []Evidence       `json:"evidence"`
	Rows        []map[string]any `json:"rows,omitempty"`
	Lines       []Line           `json:"lines,omitempty"`
	Next        []string         `json:"next"`
}

// New returns an envelope for command with status ok and complete data.
func New(command string) *Result {
	return &Result{Schema: Schema, Command: command, Status: StatusOK,
		DataQuality: DataQuality{Complete: true}}
}

// Fail marks the result with a non-ok status and a note (ENV-15).
func (r *Result) Fail(status, note string) *Result {
	r.Status = status
	r.DataQuality.Complete = false
	if note != "" {
		r.DataQuality.Notes = append(r.DataQuality.Notes, note)
	}
	return r
}

// Note appends an irkit-generated note.
func (r *Result) Note(format string, a ...any) {
	r.DataQuality.Notes = append(r.DataQuality.Notes, fmt.Sprintf(format, a...))
}

// Options control rendering.
type Options struct {
	Format string // "md" or "json"
	Budget int
	Lang   string
	TZ     *time.Location
}

// normalise enforces the trust rules on the envelope regardless of how the
// caller built it, sorts findings and fills counts and summaries.
func (r *Result) normalise(lang string) {
	if r.Schema == "" {
		r.Schema = Schema
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		return sevRank(r.Findings[i].Severity) < sevRank(r.Findings[j].Severity)
	})
	// Counts are the true totals: once findings have been dropped to fit the
	// budget, the breakdown computed before dropping is kept.
	recount := r.Omitted.Findings == 0 || r.Counts.BySeverity == nil
	if recount {
		r.Counts = Counts{BySeverity: map[string]int{High: 0, Medium: 0, Info: 0}}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		if sevRank(f.Severity) == 2 {
			f.Severity = Info
		}
		f.UntrustedText = guard.Untrusted(f.UntrustedText)
		for k, v := range f.Fields {
			if s, ok := v.(string); ok && !guard.SafeValue(s) {
				f.Fields[k] = "[unsafe-value]"
			}
		}
		f.Summary = i18n.T(lang, f.Code, nil)
		if recount {
			r.Counts.BySeverity[f.Severity]++
		}
	}
	r.Counts.Findings = len(r.Findings) + r.Omitted.Findings
	for i := range r.Lines {
		r.Lines[i].UntrustedText = guard.Untrusted(r.Lines[i].UntrustedText)
	}
	for i := range r.DataQuality.SectionsSkipped {
		s := &r.DataQuality.SectionsSkipped[i]
		if !guard.SafeName(s.Name) {
			s.Name = "invalid_name"
		}
		s.UntrustedText = guard.Untrusted(s.UntrustedText)
	}
	for _, row := range r.Rows {
		for k, v := range row {
			if s, ok := v.(string); ok && k != "untrusted_text" && !guard.SafeValue(s) {
				row[k] = "[unsafe-value]"
			} else if ok && k == "untrusted_text" {
				row[k] = guard.Untrusted(s)
			}
		}
	}
	kept := r.Next[:0]
	for _, n := range r.Next {
		if nextRe(n) {
			kept = append(kept, n)
		}
	}
	r.Next = kept
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Evidence == nil {
		r.Evidence = []Evidence{}
	}
	if r.Next == nil {
		r.Next = []string{}
	}
	if r.DataQuality.SectionsSkipped == nil {
		r.DataQuality.SectionsSkipped = []Skipped{}
	}
	if r.DataQuality.Notes == nil {
		r.DataQuality.Notes = []string{}
	}
}

var nextTokenRe = regexp.MustCompile(`^[A-Za-z0-9._:@/+\[\]=-]{1,200}$`)

// nextRe accepts only commands made of safe words (SAF-04): "irkit" followed
// by tokens from a restricted charset. Anything else is dropped.
func nextRe(s string) bool {
	parts := strings.Fields(s)
	if len(parts) < 2 || parts[0] != "irkit" || len(s) > 300 || s != strings.Join(parts, " ") {
		return false
	}
	for _, p := range parts {
		if !nextTokenRe.MatchString(p) {
			return false
		}
	}
	return true
}

// shrink removes the least important content. It returns false when nothing
// more can be removed (ENV-03).
func (r *Result) shrink() bool {
	drop := func(n int) int {
		d := n / 8
		if d < 1 {
			d = 1
		}
		return d
	}
	switch {
	case len(r.Lines) > 0:
		d := drop(len(r.Lines))
		r.Lines = r.Lines[:len(r.Lines)-d]
		r.Omitted.Lines += d
	case len(r.Rows) > 0:
		d := drop(len(r.Rows))
		r.Rows = r.Rows[:len(r.Rows)-d]
		r.Omitted.Rows += d
	case len(r.Findings) > 0:
		d := drop(len(r.Findings))
		r.Findings = r.Findings[:len(r.Findings)-d]
		r.Omitted.Findings += d
	case len(r.Next) > 0:
		r.Next = r.Next[:len(r.Next)-1]
	case len(r.DataQuality.SectionsSkipped) > 0:
		n := len(r.DataQuality.SectionsSkipped)
		r.DataQuality.SectionsSkipped = []Skipped{}
		r.DataQuality.Notes = append(r.DataQuality.Notes, fmt.Sprintf("%d skipped sections not listed", n))
	case len(r.DataQuality.Notes) > 2:
		r.DataQuality.Notes = r.DataQuality.Notes[:2]
	case len(r.Evidence) > 1:
		r.Evidence = r.Evidence[:1]
		r.DataQuality.Notes = append(r.DataQuality.Notes, "evidence list shortened")
	default:
		return false
	}
	return true
}

// Render produces the output bytes, never longer than opt.Budget (ENV-01).
func Render(r *Result, opt Options) []byte {
	if opt.Budget == 0 {
		opt.Budget = DefaultBudget
	}
	if opt.Budget < MinBudget {
		opt.Budget = MinBudget
	}
	if !i18n.Valid(opt.Lang) {
		opt.Lang = i18n.EN
	}
	if opt.TZ == nil {
		opt.TZ = time.UTC
	}
	// Bound the work before the fitting loop.
	const hardCap = 400
	if r.Omitted.Findings == 0 {
		// True totals, taken before anything is dropped.
		r.Counts = Counts{BySeverity: map[string]int{High: 0, Medium: 0, Info: 0}}
		for _, f := range r.Findings {
			sev := f.Severity
			if sevRank(sev) == 2 {
				sev = Info
			}
			r.Counts.BySeverity[sev]++
		}
	}
	if n := len(r.Findings); n > hardCap {
		sort.SliceStable(r.Findings, func(i, j int) bool { return sevRank(r.Findings[i].Severity) < sevRank(r.Findings[j].Severity) })
		r.Findings, r.Omitted.Findings = r.Findings[:hardCap], r.Omitted.Findings+n-hardCap
	}
	if n := len(r.Lines); n > hardCap {
		r.Lines, r.Omitted.Lines = r.Lines[:hardCap], r.Omitted.Lines+n-hardCap
	}
	if n := len(r.Rows); n > hardCap {
		r.Rows, r.Omitted.Rows = r.Rows[:hardCap], r.Omitted.Rows+n-hardCap
	}
	for {
		r.normalise(opt.Lang)
		var out []byte
		if opt.Format == "json" {
			out = renderJSON(r)
		} else {
			out = renderMD(r, opt)
		}
		if len(out) <= opt.Budget {
			return out
		}
		if !r.shrink() {
			min := &Result{Schema: Schema, Command: r.Command, Status: StatusInternal, Case: r.Case, CaseSource: r.CaseSource, RunID: r.RunID}
			min.normalise(opt.Lang)
			min.DataQuality.Notes = []string{"output did not fit the budget; raise --budget"}
			// The caller's result carries the same status, so the exit code
			// agrees with what was printed.
			r.Status = StatusInternal
			r.DataQuality.Notes = min.DataQuality.Notes
			if opt.Format == "json" {
				return renderJSON(min)
			}
			return renderMD(min, opt)
		}
	}
}

func renderJSON(r *Result) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return []byte(`{"schema":"` + Schema + `","status":"internal_error"}` + "\n")
	}
	return buf.Bytes()
}
