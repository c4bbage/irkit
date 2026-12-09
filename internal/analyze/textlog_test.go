package analyze

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
)

// covers: ANL-14 exact match counts, line ranges and count-by keys
func TestANL14_TextlogExactCounts(t *testing.T) {
	out := run(t, "textlog", testDataPath(t, "textlog/app.log"), Options{
		Contains:   []string{"job started"},
		TimeFormat: "rfc3339",
	})
	m := one(t, out, "textlog.matches")
	if m.Fields["count"] != int64(4) || m.Fields["first_line"] != int64(1) || m.Fields["last_line"] != int64(7) {
		t.Fatalf("matches fields = %v", m.Fields)
	}
	if got := []any{m.Fields["range_1"], m.Fields["range_2"], m.Fields["range_3"]}; got[0] != "1" || got[1] != "4" || got[2] != "6-7" {
		t.Fatalf("ranges = %v, want [1 4 6-7]", got)
	}
	if lines(m) != "1-7" {
		t.Fatalf("evidence lines = %q, want 1-7", lines(m))
	}
	if out.Coverage.Lines != 7 || out.Coverage.UnparsedLines != 1 {
		t.Fatalf("coverage lines=%d unparsed=%d, want 7 and 1", out.Coverage.Lines, out.Coverage.UnparsedLines)
	}
	// Line 3 is 10:00:10+08:00, which is 02:00:10Z and so the earliest.
	if out.Coverage.First != "2026-12-09T02:00:10Z" || out.Coverage.Last != "2026-12-09T10:01:00Z" {
		t.Fatalf("coverage span %s..%s", out.Coverage.First, out.Coverage.Last)
	}
	if out.Coverage.SourceTZ != "from-log" {
		t.Fatalf("source_tz = %q, want from-log", out.Coverage.SourceTZ)
	}
}

// covers: ANL-14 count-by with a top limit and deterministic ordering
func TestANL14_TextlogCountBy(t *testing.T) {
	out := run(t, "textlog", testDataPath(t, "textlog/app.log"), Options{
		TimeFormat: "rfc3339",
		CountBy:    "space:2",
		Top:        3,
	})
	counts := find(out, "textlog.counts")
	if len(counts) != 3 {
		t.Fatalf("want 3 count findings, got %d", len(counts))
	}
	want := []struct {
		key   string
		count int64
		line  string
	}{{"INFO", 4, "1"}, {"WARN", 1, "2"}, {"ERROR", 1, "3"}}
	for i, w := range want {
		if counts[i].UntrustedText != w.key || counts[i].Fields["count"] != w.count || lines(counts[i]) != w.line {
			t.Fatalf("count %d = %q %v %q, want %q %d %q", i, counts[i].UntrustedText, counts[i].Fields["count"], lines(counts[i]), w.key, w.count, w.line)
		}
	}
	if counts[0].Severity != envelope.Info {
		t.Fatalf("textlog severity must be info, got %s", counts[0].Severity)
	}
}

// covers: ANL-05 from/to window (inclusive) filters by event time and keeps
// out-of-window lines in the line count
func TestANL05_TextlogWindow(t *testing.T) {
	from, _ := time.Parse(time.RFC3339, "2026-12-09T10:00:10Z")
	to, _ := time.Parse(time.RFC3339, "2026-12-09T10:00:15Z")
	out := run(t, "textlog", testDataPath(t, "textlog/app.log"), Options{
		TimeFormat: "rfc3339",
		From:       from,
		To:         to,
	})
	if out.Coverage.Lines != 7 {
		t.Fatalf("lines = %d, want 7 (out-of-window lines still counted)", out.Coverage.Lines)
	}
	m := one(t, out, "textlog.matches")
	// Only line 4 falls inside the window; line 3 is 02:00:10Z, earlier in UTC.
	if m.Fields["count"] != int64(1) || m.Fields["first_line"] != int64(4) {
		t.Fatalf("with no --contains the window keeps line 4 only, got %v", m.Fields)
	}
	if out.Coverage.First != "2026-12-09T10:00:15Z" || out.Coverage.Last != "2026-12-09T10:00:15Z" {
		t.Fatalf("coverage inside window = %s..%s", out.Coverage.First, out.Coverage.Last)
	}
}

// covers: ANL-05 window with a line that matches but sits outside produces no finding
func TestANL05_TextlogWindowExcludesMatches(t *testing.T) {
	from, _ := time.Parse(time.RFC3339, "2026-12-09T10:00:10Z")
	out := run(t, "textlog", testDataPath(t, "textlog/app.log"), Options{
		Contains:   []string{"job started"},
		TimeFormat: "rfc3339",
		From:       from,
	})
	m := one(t, out, "textlog.matches")
	if m.Fields["count"] != int64(3) || m.Fields["first_line"] != int64(4) {
		t.Fatalf("matches = %v, want 3 starting at line 4", m.Fields)
	}
}

// covers: ANL-04 textlog timestamps without a zone need --source-tz
func TestANL04_TextlogNeedsSourceTZ(t *testing.T) {
	path := writeTemp(t, "x.log", []byte("2026-12-09 10:00:00 hello\n"))
	_, err := analyzeTextlog(path, Options{TimeFormat: "%Y-%m-%d %H:%M:%S", Contains: []string{"hello"}, Year: 2026})
	mustErr(t, err, "--source-tz")
}

// covers: ANL-04 syslog-style timestamps without a year need --year
func TestANL04_TextlogNeedsYear(t *testing.T) {
	path := writeTemp(t, "x.log", []byte("Dec  9 10:00:00 hello\n"))
	_, err := analyzeTextlog(path, Options{TimeFormat: "syslog", Contains: []string{"hello"}, SourceTZ: testUTCFix})
	mustErr(t, err, "--year")
}

// covers: ANL-05 a window without a time format is a usage error
func TestANL05_WindowNeedsTimeFormat(t *testing.T) {
	path := writeTemp(t, "x.log", []byte("a\n"))
	_, err := analyzeTextlog(path, Options{Contains: []string{"a"}, From: time.Now()})
	mustErr(t, err, "--time-format")
}

// covers: ANL-21 textlog reports location only: info severity, no interpretation codes
func TestANL21_TextlogLocatesOnly(t *testing.T) {
	out := run(t, "textlog", testDataPath(t, "textlog/app.log"), Options{
		Contains:   []string{"ERROR", "disk"},
		TimeFormat: "rfc3339",
		CountBy:    "space:2",
	})
	for _, f := range out.Findings {
		if !strings.HasPrefix(f.Code, "textlog.") {
			t.Fatalf("unexpected code %s", f.Code)
		}
		if f.Severity != envelope.Info {
			t.Fatalf("%s severity %s, want info", f.Code, f.Severity)
		}
	}
	m := one(t, out, "textlog.matches")
	if m.Fields["count"] != int64(1) || lines(m) != "3" {
		t.Fatalf("both fixed strings must be present in one line: %v %q", m.Fields, lines(m))
	}
}

// covers: ANL-03 a GBK line is decoded with --encoding gbk and counted as
// unparsed without it, but is never dropped
func TestANL03_EncodingFallback(t *testing.T) {
	// "中文" in GBK is D6 D0 CE C4.
	content := []byte("2026-12-09T10:00:00Z plain line\n2026-12-09T10:00:01Z \xd6\xd0\xce\xc4 gbk line\n2026-12-09T10:00:02Z plain again\n")
	path := writeTemp(t, "gbk.log", content)

	with := run(t, "textlog", path, Options{Contains: []string{"中文"}, TimeFormat: "rfc3339", Encoding: "gbk"})
	if m := one(t, with, "textlog.matches"); m.Fields["count"] != int64(1) || lines(m) != "2" {
		t.Fatalf("with gbk: %v %q", m.Fields, lines(m))
	}
	if with.Coverage.UnparsedLines != 0 {
		t.Fatalf("with gbk unparsed = %d, want 0", with.Coverage.UnparsedLines)
	}

	without := run(t, "textlog", path, Options{Contains: []string{"gbk line"}, TimeFormat: "rfc3339"})
	if m := one(t, without, "textlog.matches"); m.Fields["count"] != int64(1) || lines(m) != "2" {
		t.Fatalf("without gbk, the line must still be present and matched by its ASCII part: %v %q", m.Fields, lines(m))
	}
	if without.Coverage.UnparsedLines != 1 || without.Coverage.Lines != 3 {
		t.Fatalf("without gbk unparsed=%d lines=%d, want 1 and 3", without.Coverage.UnparsedLines, without.Coverage.Lines)
	}
}

// covers: ANL-14 time formats: strftime fields, literals and a Unix epoch alias
func TestANL14_TextlogEpochAndStrftime(t *testing.T) {
	epoch := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC).Unix()
	content := []byte(fmt.Sprintf("%d ok\nno digits group ok\n", epoch))
	path := writeTemp(t, "t.log", content)
	out := run(t, "textlog", path, Options{Contains: []string{"ok"}, TimeFormat: "epoch"})
	if out.Coverage.SourceTZ != "UTC" {
		t.Fatalf("epoch source_tz = %q", out.Coverage.SourceTZ)
	}
	m := one(t, out, "textlog.matches")
	if m.Fields["count"] != int64(2) {
		t.Fatalf("count = %v, want both lines (an unparsed line is still matched)", m.Fields["count"])
	}
	if out.Coverage.UnparsedLines != 1 {
		t.Fatalf("unparsed = %d, want 1", out.Coverage.UnparsedLines)
	}
	if out.Coverage.First != "2026-12-09T02:00:00Z" {
		t.Fatalf("first = %s", out.Coverage.First)
	}
}

// covers: ANL-14 strftime fields with %b, %e, %z and a literal percent sign
func TestANL14_TextlogStrftimeFields(t *testing.T) {
	path := writeTemp(t, "s.log", []byte("Dec  9 10:00:00 +0800 done 100%\n"))
	out := run(t, "textlog", path, Options{Contains: []string{"done"}, TimeFormat: "%b %e %H:%M:%S %z", Year: 2026})
	if out.Coverage.First != "2026-12-09T02:00:00Z" || out.Coverage.Year != 2026 {
		t.Fatalf("coverage = %+v", out.Coverage)
	}
}
