package analyze

import (
	"fmt"
	"strings"
	"testing"

	"github.com/c4bbage/irkit/internal/envelope"
)

// classicSecure builds a classic syslog sshd log whose line numbers are
// fixed by construction (see the comments on each block).
func classicSecure() string {
	var b []string
	add := func(format string, a ...any) { b = append(b, fmt.Sprintf(format, a...)) }
	// 1-5: five failures from 198.51.100.9
	for i := 1; i <= 5; i++ {
		add("Dec  9 10:00:0%d h sshd[10]: Failed password for root from 198.51.100.9 port 400%d ssh2", i, i)
	}
	// 6: success after five failures
	add("Dec  9 10:00:10 h sshd[11]: Accepted password for bob from 198.51.100.9 port 4002 ssh2")
	// 7-26: twenty failures from 203.0.113.99, never a success
	for i := 0; i < 20; i++ {
		add("Dec  9 10:01:%02d h sshd[20]: Failed password for invalid user admin from 203.0.113.99 port 5000 ssh2", i)
	}
	// 27: first event is a success, no failures from this source
	add("Dec  9 10:02:00 h sshd[12]: Accepted publickey for carol from 192.0.2.20 port 4003 ssh2")
	// 28-31: four failures, then success; below the threshold of five
	for i := 0; i < 4; i++ {
		add("Dec  9 10:02:1%d h sshd[30]: Failed password for dave from 192.0.2.77 port 600%d ssh2", i, i)
	}
	// 32
	add("Dec  9 10:02:20 h sshd[31]: Accepted password for bob from 192.0.2.77 port 6010 ssh2")
	// 33: not sshd, ignored
	add("Dec  9 10:03:00 h cron[99]: pam_unix(cron:session): session opened for user root")
	// 34: pam line, not counted toward failures
	add("Dec  9 10:03:01 h sshd[13]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.50  user=erin")
	// 35: not a log line at all
	add("this line has no syslog prefix")
	// 36: a username that is not a plain account name
	add("Dec  9 10:03:05 h sshd[14]: Accepted password for Ev!l$user from 192.0.2.30 port 7000 ssh2")
	return strings.Join(b, "\n") + "\n"
}

func writeSecure(t *testing.T) string {
	return writeTemp(t, "secure", []byte(classicSecure()))
}

func classicOpt() Options {
	return Options{SourceTZ: testUTCFix, Year: 2026}
}

// covers: ANL-11 a success that follows five or more failures from one source
func TestANL11_SuccessAfterFailures(t *testing.T) {
	out := run(t, "authlog", writeSecure(t), classicOpt())
	f := one(t, out, "auth.success_after_failures")
	if f.Severity != envelope.High {
		t.Fatalf("severity %s", f.Severity)
	}
	if f.Fields["ip"] != "198.51.100.9" || f.Fields["failures_before"] != int64(5) || f.Fields["method"] != "password" {
		t.Fatalf("fields = %v", f.Fields)
	}
	if f.Fields["success_time"] != "2026-12-09T02:00:10Z" {
		t.Fatalf("success_time = %v (the log is +08:00)", f.Fields["success_time"])
	}
	if f.Fields["user"] != "bob" {
		t.Fatalf("plain account name should be a field, got %v", f.Fields["user"])
	}
	if lines(f) != "6" {
		t.Fatalf("lines = %q, want 6", lines(f))
	}
}

// covers: ANL-11 a source with at least 20 failures and no success
func TestANL11_Bruteforce(t *testing.T) {
	out := run(t, "authlog", writeSecure(t), classicOpt())
	f := one(t, out, "auth.bruteforce")
	if f.Fields["ip"] != "203.0.113.99" || f.Fields["failures"] != int64(20) {
		t.Fatalf("fields = %v", f.Fields)
	}
	if lines(f) != "7-26" {
		t.Fatalf("lines = %q, want 7-26", lines(f))
	}
	if f.Fields["first_time"] != "2026-12-09T02:01:00Z" || f.Fields["last_time"] != "2026-12-09T02:01:19Z" {
		t.Fatalf("times = %v", f.Fields)
	}
}

// covers: ANL-11 a first login with zero failures in the whole file
func TestANL11_FirstLoginNoFailures(t *testing.T) {
	out := run(t, "authlog", writeSecure(t), classicOpt())
	fs := find(out, "auth.first_login_no_failures")
	if len(fs) != 2 {
		t.Fatalf("want 2 first-login findings (192.0.2.20 and 192.0.2.30), got %d", len(fs))
	}
	if fs[0].Fields["ip"] != "192.0.2.20" || lines(fs[0]) != "27" {
		t.Fatalf("first = %v lines %q", fs[0].Fields, lines(fs[0]))
	}
	if fs[1].Fields["ip"] != "192.0.2.30" || lines(fs[1]) != "36" {
		t.Fatalf("second = %v lines %q", fs[1].Fields, lines(fs[1]))
	}
}

// covers: ANL-11 successful logins aggregated per user, source and method;
// usernames outside the plain-name pattern go to untrusted text only
func TestANL11_SuccessAggregation(t *testing.T) {
	out := run(t, "authlog", writeSecure(t), classicOpt())
	fs := find(out, "auth.success")
	if len(fs) != 4 {
		t.Fatalf("want 4 success groups, got %d", len(fs))
	}
	var odd envelope.Finding
	for _, f := range fs {
		if _, ok := f.Fields["user"]; !ok {
			odd = f
		}
	}
	if odd.UntrustedText != "Ev!l$user" {
		t.Fatalf("odd username should be untrusted text, got %+v", odd)
	}
	if lines(odd) != "36" {
		t.Fatalf("odd username lines = %q", lines(odd))
	}
}

// covers: ANL-11 coverage counts every line, reports the zone and the assumed year
func TestANL11_Coverage(t *testing.T) {
	out := run(t, "authlog", writeSecure(t), classicOpt())
	c := out.Coverage
	if c.Lines != 36 || c.UnparsedLines != 1 {
		t.Fatalf("lines=%d unparsed=%d, want 36 and 1", c.Lines, c.UnparsedLines)
	}
	if c.SourceTZ != "+0800" || c.Year != 2026 {
		t.Fatalf("source_tz=%q year=%d", c.SourceTZ, c.Year)
	}
	if c.First != "2026-12-09T02:00:01Z" || c.Last != "2026-12-09T02:03:05Z" {
		t.Fatalf("span %s..%s", c.First, c.Last)
	}
	if !containsNote(out, "pam authentication-failure lines seen") {
		t.Fatalf("pam count note missing: %v", out.Notes)
	}
}

// covers: ANL-04 classic syslog timestamps without --source-tz are a usage error
func TestANL04_SyslogNeedsSourceTZ(t *testing.T) {
	fn, _ := Get("authlog")
	_, err := fn(writeSecure(t), Options{Year: 2026})
	mustErr(t, err, "--source-tz")
}

// covers: ANL-04 classic syslog timestamps without --year are a usage error
func TestANL04_SyslogNeedsYear(t *testing.T) {
	fn, _ := Get("authlog")
	_, err := fn(writeSecure(t), Options{SourceTZ: testUTCFix})
	mustErr(t, err, "--year")
}

// covers: ANL-04 RFC 3339 timestamps carry their own zone and need no flags
func TestANL04_RFC3339NeedsNoFlags(t *testing.T) {
	content := "2026-12-09T10:00:00.123456+08:00 h sshd[21]: Accepted keyboard-interactive/pam for dave from 2001:db8::5 port 22 ssh2\n"
	out := run(t, "authlog", writeTemp(t, "auth.log", []byte(content)), Options{})
	if out.Coverage.SourceTZ != "from-log" || out.Coverage.Year != 0 {
		t.Fatalf("coverage = %+v", out.Coverage)
	}
	s := one(t, out, "auth.success")
	if s.Fields["ip"] != "2001:db8::5" || s.Fields["method"] != "keyboard-interactive/pam" || s.Fields["user"] != "dave" {
		t.Fatalf("success fields = %v", s.Fields)
	}
}

// covers: ANL-06 IPv6 sources parse for sshd lines, and a failure from an
// IPv6 source is counted for its source
func TestANL06_AuthlogIPv6(t *testing.T) {
	var b []string
	for i := 0; i < 5; i++ {
		b = append(b, fmt.Sprintf("2026-12-09T10:00:0%dZ h sshd[1]: Failed password for root from 2001:db8::9 port 1 ssh2", i))
	}
	b = append(b, "2026-12-09T10:00:09Z h sshd[2]: Accepted password for root from 2001:db8::9 port 2 ssh2")
	out := run(t, "authlog", writeTemp(t, "auth.log", []byte(strings.Join(b, "\n")+"\n")), Options{})
	f := one(t, out, "auth.success_after_failures")
	if f.Fields["ip"] != "2001:db8::9" || f.Fields["failures_before"] != int64(5) {
		t.Fatalf("fields = %v", f.Fields)
	}
}

// covers: ANL-05 the window applies to sshd events by event time
func TestANL05_AuthlogWindow(t *testing.T) {
	opt := classicOpt()
	opt.From = mustTime(t, "2026-12-09T02:02:00Z")
	out := run(t, "authlog", writeSecure(t), opt)
	if len(find(out, "auth.success_after_failures")) != 0 {
		t.Fatal("the failures and success of 198.51.100.9 are before the window")
	}
	if len(find(out, "auth.bruteforce")) != 0 {
		t.Fatal("the bruteforce lines start at 02:01:00Z, before the window")
	}
	if out.Coverage.Lines != 36 {
		t.Fatalf("lines = %d, want 36", out.Coverage.Lines)
	}
}

func containsNote(out *Output, sub string) bool {
	for _, n := range out.Notes {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}
