package probe

import (
	"errors"
	"strings"
	"testing"
)

// covers: PRB-30 PRB-31 PRB-32 PRB-33 PRB-34 PRB-35 PRB-36 PRB-05
func TestPRB30_Manifest(t *testing.T) {
	want := map[string]int{"identity": 1, "triage": 16, "integrity": 2, "process": 6, "persistence": 8, "web": 4, "container": 3}
	all, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range all {
		if n, ok := want[p.Name]; !ok || n != len(p.Sections) {
			t.Errorf("probe %s has %d sections, want %d", p.Name, len(p.Sections), n)
		}
		delete(want, p.Name)
		src, err := p.Build(nil)
		if p.Name == "process" {
			if !errors.Is(err, ErrUsage) {
				t.Errorf("process without pid: %v", err)
			}
			src, _ = p.Build(map[string]string{"pid": "1"})
		}
		for _, banned := range []string{"python", "perl ", "ruby"} { // PRB-05: no interpreter needed on the target
			for _, line := range strings.Split(string(src), "\n") {
				if strings.Contains(line, banned) && !strings.Contains(line, "grep") {
					t.Errorf("%s depends on %q: %s", p.Name, banned, line)
				}
			}
		}
		if !strings.HasSuffix(string(src), "echo '=== END rc=0 ==='\n") {
			t.Errorf("%s: no end marker", p.Name)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing probes: %v", want)
	}
	tri, _ := Get("triage")
	got := strings.Join(tri.Sections, " ")
	if got != "identity uptime_time logins processes proc_anomalies listeners connections cron systemd_units startup_files authorized_keys tmp_dirs recent_files log_coverage hidden_check sys_context" {
		t.Errorf("PRB-31 sections: %s", got)
	}
	src, _ := tri.Build(nil)
	if !strings.Contains(string(src), "/var/log/secure") || !strings.Contains(string(src), ".bash_history") {
		t.Error("PRB-36: log_coverage does not report auth log and shell history")
	}
}

// covers: PRB-12 CLI-32
func TestPRB12_ArgsAreValidatedNotInterpolated(t *testing.T) {
	web, _ := Get("web")
	src, err := web.Build(nil)
	if err != nil || !strings.Contains(string(src), "ARG_days='7'\n") {
		t.Fatalf("default not applied: %v", err)
	}
	for _, bad := range []string{"7; rm -rf /", "$(id)", "7'", "-1", "abc", "", "7 7", "99999999999"} {
		if _, err := web.Build(map[string]string{"days": bad}); !errors.Is(err, ErrUsage) {
			t.Errorf("days=%q accepted", bad)
		}
	}
	if _, err := web.Build(map[string]string{"nope": "1"}); !errors.Is(err, ErrUsage) {
		t.Error("unknown argument accepted")
	}
	if _, err := Get("no-such"); !errors.Is(err, ErrUsage) {
		t.Error("unknown probe accepted")
	}
}

// covers: PRB-02 PRB-03 PRB-04
func TestPRB03_Parse(t *testing.T) {
	out := "# header\n=== SEC:identity ===\nhostname=h\n=== SEC:listeners ===\nSKIP neither ss nor netstat found\n=== SEC:Bad Name ===\nstill listeners\n=== SEC:cron ===\n" +
		strings.Repeat("y", 300000) + "\nafter-long\n=== END rc=0 ===\n"
	p, err := Parse(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sections) != 3 || !p.EndSeen || p.RC != 0 {
		t.Fatalf("sections=%d end=%v", len(p.Sections), p.EndSeen)
	}
	if s := p.Section("identity"); s.Start != 3 || s.Lines[0] != "hostname=h" {
		t.Errorf("identity %+v", s)
	}
	if len(p.Skipped) != 1 || p.Skipped[0][0] != "listeners" {
		t.Errorf("PRB-04 skipped: %v", p.Skipped)
	}
	if got := p.Section("listeners").Lines; len(got) != 3 {
		t.Errorf("PRB-02: an invalid section header must be treated as content, got %d lines", len(got))
	}
	c := p.Section("cron")
	if p.Overlong != 1 || len(c.Lines) != 2 || c.Lines[1] != "after-long" || c.Line(1) != 10 {
		t.Errorf("long line handling: overlong=%d lines=%d", p.Overlong, len(c.Lines))
	}
	for _, cut := range []string{"=== SEC:identity ===\nhostname=h\n", "=== SEC:a ===\nx\n=== END rc=0 ===\ntrailing garbage\n", "=== SEC:a ===\nx\n=== END rc=0 ==", ""} {
		p, _ := Parse(strings.NewReader(cut))
		if p.EndSeen {
			t.Errorf("PRB-03: end marker accepted for truncated output %q", cut)
		}
	}
}
