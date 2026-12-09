package analyze

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
)

// ANL-11: sshd lines from secure / auth.log. Classic syslog timestamps carry
// no year and no zone, so they need --year and --source-tz (ANL-04).

func init() { Register("authlog", analyzeAuthlog) }

var (
	// classicRe: "Jan  2 15:04:05 host sshd[123]: message"
	classicRe = regexp.MustCompile(`^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) (\S+?)(?:\[\d+\])?: (.*)$`)
	// rfcRe: "2026-12-09T03:15:00.123+08:00 host sshd[123]: message"
	rfcRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\S+) (\S+) (\S+?)(?:\[\d+\])?: (.*)$`)

	acceptedRe = regexp.MustCompile(`^Accepted (password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port \d+`)
	failedRe   = regexp.MustCompile(`^Failed (password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+) port`)
	invalidRe  = regexp.MustCompile(`^Invalid user (\S+) from (\S+)`)
	closedRe   = regexp.MustCompile(`^Connection closed by authenticating user (\S+) (\S+) port`)
	pamRe      = regexp.MustCompile(`authentication failure;.* rhost=(\S*)`)

	userNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// sshdProcs are the process names OpenSSH logs under (sshd-session and
// sshd-auth appear in newer releases).
var sshdProcs = map[string]bool{"sshd": true, "sshd-session": true, "sshd-auth": true}

var authMethods = map[string]bool{"password": true, "publickey": true, "keyboard-interactive/pam": true}

var monthAbbr = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March, "Apr": time.April,
	"May": time.May, "Jun": time.June, "Jul": time.July, "Aug": time.August,
	"Sep": time.September, "Oct": time.October, "Nov": time.November, "Dec": time.December,
}

// ipState is what is known about one source address.
type ipState struct {
	fails      int64
	failFirst  hit
	failLast   hit
	hasFail    bool
	firstKind  byte // 'S' success, 'F' failure, 'O' other, 0 none yet
	firstLine  int64
	succ       bool
	succHit    hit
	succMethod string
	succUser   string
	// failsBefore is the number of failures earlier in the file than the
	// first success (file order equals time order for a chronological log).
	failsBefore int64
}

// succStat aggregates successful logins per (user, source, method).
type succStat struct {
	user, ip, method string
	count            int64
	first, last      hit
	firstLine        int64
	lastLine         int64
}

func analyzeAuthlog(path string, opt Options) (*Output, error) {
	lr, err := OpenLines(path, opt.Encoding)
	if err != nil {
		return nil, err
	}
	defer lr.Close()

	var (
		stats      lineStats
		sp         span
		ips        = newCapMap[ipState](MaxKeys)
		succs      = newCapMap[succStat](MaxKeys)
		usedClass  bool
		usedRFC    bool
		pamLines   int64
		succCapped bool
	)

	for {
		line, ok, flagged, err := next(lr)
		if err != nil {
			return nil, fmt.Errorf("read at line %d: %w", lr.N+1, err)
		}
		if !ok {
			break
		}

		var (
			t    time.Time
			proc string
			msg  string
			good bool
		)
		if m := classicRe.FindStringSubmatch(line); m != nil {
			// ANL-04: never guess the year or the zone of a classic timestamp.
			if opt.SourceTZ == nil {
				return nil, fmt.Errorf("%w: --source-tz is required: classic syslog timestamps carry no zone", ErrUsage)
			}
			if opt.Year == 0 {
				return nil, fmt.Errorf("%w: --year is required: classic syslog timestamps carry no year", ErrUsage)
			}
			usedClass = true
			mon, known := monthAbbr[m[1]]
			day, dOK := parseSmallInt(m[2])
			hms := strings.Split(m[3], ":")
			h, m1, s1 := atoiOr(hms[0]), atoiOr(hms[1]), atoiOr(hms[2])
			if known && dOK {
				tt := time.Date(opt.Year, mon, day, h, m1, s1, 0, opt.SourceTZ)
				if tt.Day() == day && tt.Month() == mon {
					t, good = tt, true
				}
			}
			proc, msg = m[5], m[6]
		} else if m := rfcRe.FindStringSubmatch(line); m != nil {
			usedRFC = true
			if tt, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
				t, good = tt, true
			}
			proc, msg = m[3], m[4]
		} else {
			stats.fail(flagged)
			continue
		}
		if !good {
			stats.fail(flagged)
			continue
		}
		if !sshdProcs[proc] {
			continue
		}
		if !inWindow(t, opt) {
			continue
		}
		sp.add(t)
		n := lr.N
		h := hit{t: t, line: n}

		switch {
		case acceptedRe.MatchString(msg):
			g := acceptedRe.FindStringSubmatch(msg)
			ip, ok := parseIP(g[3])
			if !ok {
				stats.fail(flagged)
				continue
			}
			st := ips.get(ip)
			if st == nil {
				succCapped = true
				continue
			}
			if st.firstKind == 0 {
				st.firstKind, st.firstLine = 'S', n
			}
			if !st.succ {
				st.succ, st.succHit, st.succMethod, st.succUser = true, h, g[1], g[2]
				st.failsBefore = st.fails
			}
			key := g[2] + "\x00" + ip + "\x00" + g[1]
			ss := succs.get(capKey(key))
			if ss == nil {
				succCapped = true
				continue
			}
			if ss.count == 0 {
				ss.user, ss.ip, ss.method = g[2], ip, g[1]
				ss.first, ss.firstLine = h, n
			}
			ss.count++
			ss.last, ss.lastLine = h, n

		case failedRe.MatchString(msg):
			g := failedRe.FindStringSubmatch(msg)
			ip, ok := parseIP(g[3])
			if !ok {
				stats.fail(flagged)
				continue
			}
			st := ips.get(ip)
			if st == nil {
				succCapped = true
				continue
			}
			if st.firstKind == 0 {
				st.firstKind, st.firstLine = 'F', n
			}
			if !st.hasFail {
				st.hasFail, st.failFirst = true, h
			}
			st.failLast = h
			st.fails++

		case invalidRe.MatchString(msg):
			g := invalidRe.FindStringSubmatch(msg)
			if ip, ok := parseIP(g[2]); ok {
				if st := ips.get(ip); st != nil && st.firstKind == 0 {
					st.firstKind, st.firstLine = 'O', n
				}
			}

		case closedRe.MatchString(msg):
			g := closedRe.FindStringSubmatch(msg)
			if ip, ok := parseIP(g[2]); ok {
				if st := ips.get(ip); st != nil && st.firstKind == 0 {
					st.firstKind, st.firstLine = 'O', n
				}
			}

		case pamRe.MatchString(msg):
			// Not counted as failures: pam lines usually describe the same
			// attempt as a "Failed password" line (see the note below).
			pamLines++
		}
	}

	out := &Output{}
	fs, ls := sp.strings()
	out.Coverage = &envelope.Coverage{First: fs, Last: ls, Lines: lr.N, UnparsedLines: stats.unparsed(lr)}
	switch {
	case usedClass:
		out.Coverage.SourceTZ = opt.SourceTZ.String()
		out.Coverage.Year = opt.Year
		if usedRFC {
			out.Notes = append(out.Notes, "log mixes classic syslog and RFC 3339 timestamps; classic lines used --source-tz and --year")
		}
	case usedRFC:
		out.Coverage.SourceTZ = "from-log"
	}
	out.Notes = append(out.Notes,
		"failures are counted from 'Failed <method>' lines; pam authentication-failure lines are not added to those counts",
		fmt.Sprintf("%d pam authentication-failure lines seen", pamLines))

	// Per-source views.
	var (
		success  []*ipState
		srcs     []string
		noFail   []string
		brute    []string
		bruteMap = map[string]*ipState{}
	)
	for k, st := range ips.m {
		if st.succ && st.failsBefore >= 5 {
			success = append(success, st)
			srcs = append(srcs, k)
		}
		if !st.succ && st.fails >= 20 {
			brute = append(brute, k)
			bruteMap[k] = st
		}
		if st.firstKind == 'S' && st.fails == 0 {
			noFail = append(noFail, k)
		}
	}
	// success_after_failures
	idx := make([]int, len(success))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool {
		x, y := success[idx[a]], success[idx[b]]
		if x.failsBefore != y.failsBefore {
			return x.failsBefore > y.failsBefore
		}
		return x.succHit.line < y.succHit.line
	})
	for i, j := range idx {
		if i == maxFindingsEach {
			out.Notes = append(out.Notes, fmt.Sprintf("auth.success_after_failures: %d further sources not shown", len(idx)-i))
			break
		}
		st := success[j]
		f := map[string]any{
			"ip":              srcs[j],
			"failures_before": st.failsBefore,
			"success_time":    rfc(st.succHit.t),
			"method":          st.succMethod,
		}
		addUser(f, st.succUser)
		out.Findings = append(out.Findings, finding("auth.success_after_failures", envelope.High, f, untrustedUser(st.succUser), fmt.Sprint(st.succHit.line)))
	}

	// bruteforce: top 10 by failure count.
	bitems := make([]kv, 0, len(brute))
	for _, k := range brute {
		st := bruteMap[k]
		bitems = append(bitems, kv{key: k, count: st.fails, first: st.failFirst.line, last: st.failLast.line})
	}
	for _, it := range sortTop(bitems, 10) {
		st := bruteMap[it.key]
		out.Findings = append(out.Findings, finding("auth.bruteforce", envelope.Medium, map[string]any{
			"ip":         it.key,
			"failures":   st.fails,
			"first_time": rfc(st.failFirst.t),
			"last_time":  rfc(st.failLast.t),
		}, "", lineSpec(it.first, it.last)))
	}

	// first login with no failures.
	sort.Slice(noFail, func(a, b int) bool { return ips.m[noFail[a]].firstLine < ips.m[noFail[b]].firstLine })
	for i, k := range noFail {
		if i == 20 {
			out.Notes = append(out.Notes, fmt.Sprintf("auth.first_login_no_failures: %d further sources not shown", len(noFail)-i))
			break
		}
		st := ips.m[k]
		out.Findings = append(out.Findings, finding("auth.first_login_no_failures", envelope.Info, map[string]any{
			"ip":         k,
			"first_time": rfc(st.succHit.t),
			"method":     st.succMethod,
		}, "", fmt.Sprint(st.firstLine)))
	}

	// successful logins, top 20 by count.
	sl := make([]*succStat, 0, len(succs.m))
	for _, v := range succs.m {
		sl = append(sl, v)
	}
	sort.Slice(sl, func(a, b int) bool {
		if sl[a].count != sl[b].count {
			return sl[a].count > sl[b].count
		}
		if sl[a].firstLine != sl[b].firstLine {
			return sl[a].firstLine < sl[b].firstLine
		}
		return sl[a].ip < sl[b].ip
	})
	for i, s := range sl {
		if i == 20 {
			break
		}
		f := map[string]any{
			"ip":         s.ip,
			"method":     s.method,
			"count":      s.count,
			"first_time": rfc(s.first.t),
			"last_time":  rfc(s.last.t),
		}
		addUser(f, s.user)
		out.Findings = append(out.Findings, finding("auth.success", envelope.Info, f, untrustedUser(s.user), lineSpec(s.firstLine, s.lastLine)))
	}

	if ips.capped || succs.capped || succCapped {
		out.Notes = append(out.Notes, capNote("authlog"))
	}
	return out, nil
}

// addUser puts a username into Fields when it is a plain account name, and
// otherwise leaves it for UntrustedText.
func addUser(f map[string]any, user string) {
	if userNameRe.MatchString(user) {
		f["user"] = user
	}
}

func untrustedUser(user string) string {
	if userNameRe.MatchString(user) {
		return ""
	}
	return user
}

func parseSmallInt(s string) (int, bool) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, len(s) > 0
}

func atoiOr(s string) int {
	n, _ := parseSmallInt(s)
	return n
}
