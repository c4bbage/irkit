package analyze

import (
	"strings"
	"testing"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
)

func accessFixture(t *testing.T) string {
	t.Helper()
	return testDataPath(t, "accesslog/access.log")
}

// covers: ANL-10 status flip: a script path that answered 200 and later 404,
// with exact evidence lines and event times
func TestANL10_StatusFlip(t *testing.T) {
	out := run(t, "accesslog", accessFixture(t), Options{})
	f := one(t, out, "web.status_flip")
	if f.Severity != envelope.High {
		t.Fatalf("severity %s, want high", f.Severity)
	}
	if f.UntrustedText != "/upload/a.php" {
		t.Fatalf("path = %q", f.UntrustedText)
	}
	if lines(f) != "2-5" {
		t.Fatalf("lines = %q, want 2-5 (the 200 on line 2, the 404 on line 5)", lines(f))
	}
	if f.Fields["first_200_time"] != "2026-12-09T10:01:00Z" || f.Fields["first_404_after_time"] != "2026-12-09T10:05:00Z" {
		t.Fatalf("times = %v", f.Fields)
	}
	if f.Fields["count_200"] != int64(1) || f.Fields["count_404_after"] != int64(1) {
		t.Fatalf("counts = %v", f.Fields)
	}
}

// covers: ANL-10 POST with 2xx to a script path from at most three sources
func TestANL10_ScriptPostRare(t *testing.T) {
	out := run(t, "accesslog", accessFixture(t), Options{})
	f := one(t, out, "web.script_post_rare")
	if f.UntrustedText != "/api/save.php" || lines(f) != "3-4" {
		t.Fatalf("got path %q lines %q", f.UntrustedText, lines(f))
	}
	if f.Fields["count"] != int64(2) || f.Fields["distinct_sources"] != int64(1) {
		t.Fatalf("fields = %v", f.Fields)
	}
	if f.Fields["first_time"] != "2026-12-09T10:02:00Z" || f.Fields["last_time"] != "2026-12-09T10:02:30Z" {
		t.Fatalf("times = %v", f.Fields)
	}
}

// covers: ANL-10 traversal and sensitive-file requests matched on the full target
func TestANL10_Traversal(t *testing.T) {
	out := run(t, "accesslog", accessFixture(t), Options{})
	trav := find(out, "web.traversal")
	if len(trav) != 2 {
		t.Fatalf("want 2 traversal findings (dot-dot and /etc/passwd), got %d", len(trav))
	}
	for _, f := range trav {
		if lines(f) != "6" {
			t.Fatalf("traversal %v on lines %q, want 6", f.Fields["pattern"], lines(f))
		}
	}
}

// covers: ANL-10 known exploit patterns aggregated per pattern with line ranges
func TestANL10_ExploitPattern(t *testing.T) {
	out := run(t, "accesslog", accessFixture(t), Options{})
	byPattern := map[any]envelope.Finding{}
	for _, f := range find(out, "web.exploit_pattern") {
		byPattern[f.Fields["pattern"]] = f
	}
	jndi, ok := byPattern["log4j_jndi"]
	if !ok || lines(jndi) != "7" || jndi.Fields["count"] != int64(1) {
		t.Fatalf("log4j finding = %+v", jndi)
	}
	env, ok := byPattern["dotenv_probe"]
	if !ok || lines(env) != "12" {
		t.Fatalf("dotenv finding = %+v", env)
	}
}

// covers: ANL-10 top sources and volume by UTC hour, with IPv6 sources
func TestANL10_TopSourcesAndVolume(t *testing.T) {
	out := run(t, "accesslog", accessFixture(t), Options{})
	top := one(t, out, "web.top_sources")
	if top.Fields["ip_1"] != "192.0.2.10" || top.Fields["count_1"] != int64(5) {
		t.Fatalf("top 1 = %v", top.Fields)
	}
	if top.Fields["ip_2"] != "198.51.100.7" || top.Fields["ip_3"] != "203.0.113.5" {
		t.Fatalf("top 2/3 = %v", top.Fields)
	}
	if top.Fields["ip_4"] != "2001:db8::1" {
		t.Fatalf("IPv6 source did not parse as expected: %v", top.Fields)
	}
	vol := one(t, out, "web.volume")
	if vol.Fields["hour_1"] != "2026-12-09T10:00:00Z" || vol.Fields["count_1"] != int64(13) {
		t.Fatalf("volume = %v", vol.Fields)
	}
}

// covers: ANL-01 coverage carries first, last, lines, unparsed and zone
func TestANL01_AccesslogCoverage(t *testing.T) {
	out := run(t, "accesslog", accessFixture(t), Options{})
	c := out.Coverage
	if c.First != "2026-12-09T10:00:01Z" || c.Last != "2026-12-09T10:09:00Z" {
		t.Fatalf("span %s..%s", c.First, c.Last)
	}
	if c.Lines != 14 || c.UnparsedLines != 1 || c.SourceTZ != "from-log" {
		t.Fatalf("coverage = %+v", c)
	}
}

// covers: ANL-05 the window uses event time and keeps out-of-window lines
// counted but silent
func TestANL05_AccesslogWindow(t *testing.T) {
	from, _ := time.Parse(time.RFC3339, "2026-12-09T10:05:00Z")
	to, _ := time.Parse(time.RFC3339, "2026-12-09T10:07:00Z")
	out := run(t, "accesslog", accessFixture(t), Options{From: from, To: to})
	if len(find(out, "web.status_flip")) != 0 {
		t.Fatal("the 200 on line 2 is outside the window, so no flip may be reported")
	}
	trav := find(out, "web.traversal")
	if len(trav) == 0 || lines(trav[0]) != "6" {
		t.Fatalf("traversal in window = %+v", trav)
	}
	if out.Coverage.Lines != 14 {
		t.Fatalf("lines = %d, want 14 (out-of-window lines still counted)", out.Coverage.Lines)
	}
	if out.Coverage.First != "2026-12-09T10:05:00Z" {
		t.Fatalf("first inside window = %s", out.Coverage.First)
	}
}

// covers: ANL-06 IPv4 and IPv6 literals are parsed and canonicalised; zones are dropped
func TestANL06_IPv4AndIPv6Parse(t *testing.T) {
	cases := map[string]string{
		"192.0.2.10":        "192.0.2.10",
		"2001:db8::1":       "2001:db8::1",
		"2001:DB8::0001":    "2001:db8::1",
		"2001:db8::1%eth0":  "2001:db8::1",
		"::ffff:192.0.2.10": "192.0.2.10",
	}
	for in, want := range cases {
		got, ok := parseIP(in)
		if !ok || got != want {
			t.Errorf("parseIP(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := parseIP("192.0.2.300"); ok {
		t.Error("an invalid IPv4 literal must not parse")
	}
}

// covers: ANL-10 a request with no parseable target still counts toward
// coverage but yields no pattern finding
func TestANL10_NoTargetNoPatternFinding(t *testing.T) {
	path := writeTemp(t, "a.log", []byte(`192.0.2.10 - - [09/Dec/2026:10:00:00 +0000] "-" 400 0`+"\n"))
	out := run(t, "accesslog", path, Options{})
	if len(out.Findings) != 2 {
		t.Fatalf("want only top_sources and volume, got %d findings", len(out.Findings))
	}
}

// covers: ANL-10 a script path that answered 200 and never 404 yields no flip
func TestANL10_NoFlipWithoutLater404(t *testing.T) {
	path := writeTemp(t, "a.log", []byte(strings.Join([]string{
		`192.0.2.10 - - [09/Dec/2026:10:00:00 +0000] "GET /a.php HTTP/1.1" 200 1 "-" "x"`,
		`192.0.2.10 - - [09/Dec/2026:10:00:01 +0000] "GET /a.php HTTP/1.1" 200 1 "-" "x"`,
	}, "\n")+"\n"))
	out := run(t, "accesslog", path, Options{})
	if len(find(out, "web.status_flip")) != 0 {
		t.Fatal("no 404 after the 200, so no flip")
	}
}
