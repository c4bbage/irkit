package envelope

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/i18n"
)

// fence wraps untrusted text in a labelled code block (ENV-31). The text has
// already been sanitised; backticks are neutralised so it cannot close the block.
func fence(b *strings.Builder, indent, text string) {
	text = strings.ReplaceAll(text, "`", "'")
	fmt.Fprintf(b, "%s```untrusted\n%s%s\n%s```\n", indent, indent, text, indent)
}

func localTime(s string, tz *time.Location) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.In(tz).Format("2006-01-02 15:04:05 -0700")
}

func fieldsText(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, m[k]))
	}
	return " (" + strings.Join(parts, " ") + ")"
}

func renderMD(r *Result, opt Options) []byte {
	var b strings.Builder
	L := func(k string) string { return i18n.T(opt.Lang, k, nil) }
	dq := r.DataQuality

	// First line: status, and for an empty result the coverage (ENV-21).
	fmt.Fprintf(&b, "# irkit %s: %s\n", r.Command, r.Status)
	if r.Status == StatusOK && r.Counts.Findings == 0 && len(r.Rows) == 0 && len(r.Lines) == 0 {
		switch {
		case dq.Coverage != nil:
			b.WriteString(i18n.T(opt.Lang, "label.nofindings", map[string]any{
				"lines": dq.Coverage.Lines, "first": localTime(dq.Coverage.First, opt.TZ), "last": localTime(dq.Coverage.Last, opt.TZ)}))
			b.WriteString("\n")
		case dq.SectionsExpected > 0:
			b.WriteString(i18n.T(opt.Lang, "label.nofindings.probe", map[string]any{"seen": dq.SectionsSeen, "expected": dq.SectionsExpected}))
			b.WriteString("\n")
		}
	}
	if r.Case != "" {
		fmt.Fprintf(&b, "case=%s", r.Case)
		if r.CaseSource != "" {
			fmt.Fprintf(&b, " case_source=%s", r.CaseSource)
		}
		if r.RunID != "" {
			fmt.Fprintf(&b, " run=%s", r.RunID)
		}
		if r.Target != "" {
			fmt.Fprintf(&b, " target=%s", r.Target)
		}
		if r.StartedAt != "" {
			fmt.Fprintf(&b, " started=%s", localTime(r.StartedAt, opt.TZ))
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "\n## %s\ncomplete=%v truncated=%v", L("label.quality"), dq.Complete, dq.Truncated)
	if dq.SectionsExpected > 0 {
		fmt.Fprintf(&b, " sections=%d/%d", dq.SectionsSeen, dq.SectionsExpected)
	}
	b.WriteString("\n")
	if c := dq.Coverage; c != nil {
		fmt.Fprintf(&b, "coverage: %s .. %s, lines=%d unparsed=%d source_tz=%s", localTime(c.First, opt.TZ), localTime(c.Last, opt.TZ), c.Lines, c.UnparsedLines, c.SourceTZ)
		if c.Year != 0 {
			fmt.Fprintf(&b, " assumed_year=%d", c.Year)
		}
		b.WriteString("\n")
	}
	for _, s := range dq.SectionsSkipped {
		fmt.Fprintf(&b, "- skipped %s\n", s.Name)
		fence(&b, "  ", s.UntrustedText)
	}
	for _, n := range dq.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}

	if r.Counts.Findings > 0 {
		fmt.Fprintf(&b, "\n## %s (%d: high=%d medium=%d info=%d)\n", L("label.findings"), r.Counts.Findings,
			r.Counts.BySeverity[High], r.Counts.BySeverity[Medium], r.Counts.BySeverity[Info])
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- [%s] %s: %s%s", f.Severity, f.Code, f.Summary, fieldsText(f.Fields))
			if f.Evidence != nil {
				fmt.Fprintf(&b, " -> %s", f.Evidence.Ref)
				if f.Evidence.Lines != "" {
					fmt.Fprintf(&b, " lines %s", f.Evidence.Lines)
				}
			}
			for _, e := range f.MoreEvidence {
				fmt.Fprintf(&b, " + %s", e.Ref)
				if e.Lines != "" {
					fmt.Fprintf(&b, " lines %s", e.Lines)
				}
			}
			if len(f.SeenIn) > 1 {
				fmt.Fprintf(&b, " (seen in %s)", strings.Join(f.SeenIn, ", "))
			}
			b.WriteString("\n")
			if f.UntrustedText != "" {
				fence(&b, "  ", f.UntrustedText)
			}
		}
		if r.Omitted.Findings > 0 {
			fmt.Fprintf(&b, "- (%d %s)\n", r.Omitted.Findings, L("label.omitted"))
		}
	}

	if len(r.Rows) > 0 || r.Omitted.Rows > 0 {
		fmt.Fprintf(&b, "\n## %s\n", L("label.rows"))
		for _, row := range r.Rows {
			ut, _ := row["untrusted_text"].(string)
			rest := map[string]any{}
			for k, v := range row {
				if k != "untrusted_text" {
					rest[k] = v
				}
			}
			fmt.Fprintf(&b, "-%s\n", strings.TrimSuffix(strings.TrimPrefix(fieldsText(rest), " ("), ")"))
			if ut != "" {
				fence(&b, "  ", ut)
			}
		}
		if r.Omitted.Rows > 0 {
			fmt.Fprintf(&b, "- (%d %s)\n", r.Omitted.Rows, L("label.omitted"))
		}
	}

	if len(r.Lines) > 0 || r.Omitted.Lines > 0 {
		fmt.Fprintf(&b, "\n## %s (%s)\n```untrusted\n", L("label.lines"), L("label.untrusted"))
		for _, l := range r.Lines {
			fmt.Fprintf(&b, "%d: %s\n", l.N, strings.ReplaceAll(l.UntrustedText, "`", "'"))
		}
		b.WriteString("```\n")
		if r.Omitted.Lines > 0 {
			fmt.Fprintf(&b, "(%d %s)\n", r.Omitted.Lines, L("label.omitted"))
		}
	}

	if len(r.Evidence) > 0 {
		fmt.Fprintf(&b, "\n## %s\n", L("label.evidence"))
		for _, e := range r.Evidence {
			fmt.Fprintf(&b, "- %s sha256=%s bytes=%d lines=%d\n", e.Ref, e.SHA256, e.Bytes, e.Lines)
		}
	}
	if len(r.Next) > 0 {
		fmt.Fprintf(&b, "\n## %s\n", L("label.next"))
		for _, n := range r.Next {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	return []byte(b.String())
}
