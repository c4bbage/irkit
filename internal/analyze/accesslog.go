package analyze

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
)

// ANL-10: Nginx and Apache access logs (common and combined formats).

func init() { Register("accesslog", analyzeAccesslog) }

const (
	clfLayout       = "02/Jan/2006:15:04:05 -0700"
	maxFlipHits     = 10000 // 404 times kept per script path
	maxFindingsEach = 40
)

// clfRe matches the common log format prefix; anything after the status and
// size (referer, user agent) is ignored.
var clfRe = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}|-) (\S+)`)

var httpMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true,
	"OPTIONS": true, "PATCH": true, "CONNECT": true, "TRACE": true,
}

var scriptSuffixes = []string{".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".sh", ".py", ".pl"}

// traversalPats are matched against the lower-cased full request target.
var traversalPats = []struct{ label, sub string }{
	{"dot_dot_slash", "../"},
	{"encoded_dot_dot", "%2e%2e"},
	{"dot_dot_encoded_slash", "..%2f"},
	{"double_encoded_dot", "%252e"},
	{"etc_passwd", "/etc/passwd"},
	{"proc_self", "/proc/self/"},
	{"web_inf_config", "web-inf/web.xml"},
}

// exploitRule matches when every string in all is present and, if any is
// non-empty, at least one string in any is present. Lower-cased target.
type exploitRule struct {
	label string
	all   []string
	any   []string
}

var exploitRules = []exploitRule{
	{"log4j_jndi", nil, []string{"${jndi:", "%24{jndi:", "%24%7bjndi:"}},
	{"phpunit_eval_stdin", []string{"phpunit", "eval-stdin"}, nil},
	{"dotenv_probe", nil, []string{"/.env"}},
	{"git_config_probe", nil, []string{"/.git/config"}},
	{"sqli_union_select", nil, []string{"union select", "union+select", "union%20select"}},
	{"base64_decode_call", nil, []string{"base64_decode(", "base64_decode%28"}},
	{"bin_sh", nil, []string{"/bin/sh"}},
	{"cmd_param_shell", []string{"cmd="}, []string{";", "|", "&", "`", "$(", "%3b", "%7c", "%26", "%60"}},
	{"download_cmd", nil, []string{"wget%20", "curl%20"}},
}

func (r exploitRule) matches(target string) bool {
	for _, s := range r.all {
		if !strings.Contains(target, s) {
			return false
		}
	}
	if len(r.any) == 0 {
		return true
	}
	for _, s := range r.any {
		if strings.Contains(target, s) {
			return true
		}
	}
	return false
}

// hit is one occurrence: its event time and its line.
type hit struct {
	t    time.Time
	line int64
}

// pathStat is kept for each request path ending in a script suffix.
type pathStat struct {
	ok200               *hit
	n200                int64
	h404                []hit
	capped404           bool
	post                int64
	postFirst, postLast hit
	postSrc             map[string]struct{}
}

// labelStat aggregates one pattern.
type labelStat struct {
	count     int64
	src       map[string]struct{}
	firstLine int64
	lastLine  int64
	firstT    time.Time
	lastT     time.Time
}

type srcStat struct {
	count int64
	first int64
}

type hourStat struct {
	count int64
	first int64
}

func analyzeAccesslog(path string, opt Options) (*Output, error) {
	lr, err := OpenLines(path, opt.Encoding)
	if err != nil {
		return nil, err
	}
	defer lr.Close()

	var (
		stats     lineStats
		sp        span
		paths     = newCapMap[pathStat](MaxKeys)
		labels    = map[string]*labelStat{}
		srcs      = newCapMap[srcStat](MaxKeys)
		hours     = newCapMap[hourStat](MaxKeys)
		labelCap  bool
		total     int64
		hit404Cap bool
	)
	addLabel := func(label, src string, t time.Time, line int64) {
		ls := labels[label]
		if ls == nil {
			ls = &labelStat{src: map[string]struct{}{}, firstLine: line, firstT: t}
			labels[label] = ls
		}
		ls.count++
		if line < ls.firstLine {
			ls.firstLine, ls.firstT = line, t
		}
		if line > ls.lastLine {
			ls.lastLine, ls.lastT = line, t
		}
		if _, seen := ls.src[src]; !seen {
			if len(ls.src) < MaxKeys {
				ls.src[src] = struct{}{}
			} else {
				labelCap = true
			}
		}
	}

	for {
		line, ok, flagged, err := next(lr)
		if err != nil {
			return nil, fmt.Errorf("read at line %d: %w", lr.N+1, err)
		}
		if !ok {
			break
		}
		m := clfRe.FindStringSubmatch(line)
		if m == nil {
			stats.fail(flagged)
			continue
		}
		ip, ipOK := parseIP(m[1])
		t, tErr := time.Parse(clfLayout, m[2])
		if !ipOK || tErr != nil {
			stats.fail(flagged)
			continue
		}
		if !inWindow(t, opt) {
			continue
		}
		n := lr.N
		sp.add(t)
		total++

		if v := srcs.get(ip); v != nil {
			if v.count == 0 {
				v.first = n
			}
			v.count++
		}
		if hv := hours.get(rfc(t.Truncate(time.Hour))); hv != nil {
			if hv.count == 0 {
				hv.first = n
			}
			hv.count++
		}

		status := 0
		if m[4] != "-" {
			status, _ = strconv.Atoi(m[4])
		}
		req := strings.Fields(m[3])
		method, target := "", ""
		if len(req) >= 2 {
			method, target = req[0], req[1]
		} else if len(req) == 1 {
			method = req[0]
		}
		if !httpMethods[method] {
			method = "OTHER"
		}
		if target == "" {
			continue
		}

		lt := strings.ToLower(target)
		for _, p := range traversalPats {
			if strings.Contains(lt, p.sub) {
				addLabel("trav:"+p.label, ip, t, n)
			}
		}
		for _, r := range exploitRules {
			if r.matches(lt) {
				addLabel("exp:"+r.label, ip, t, n)
			}
		}

		pathOnly := target
		if i := strings.IndexByte(pathOnly, '?'); i >= 0 {
			pathOnly = pathOnly[:i]
		}
		if !hasScriptSuffix(strings.ToLower(pathOnly)) {
			continue
		}
		ps := paths.get(capKey(pathOnly))
		if ps == nil {
			continue
		}
		h := hit{t: t, line: n}
		switch {
		case status == 200:
			if ps.ok200 == nil || t.Before(ps.ok200.t) {
				ps.ok200 = &h
			}
			ps.n200++
		case status == 404:
			if len(ps.h404) < maxFlipHits {
				ps.h404 = append(ps.h404, h)
			} else {
				ps.capped404 = true
				hit404Cap = true
			}
		}
		if method == "POST" && status >= 200 && status < 300 {
			if ps.post == 0 || t.Before(ps.postFirst.t) {
				ps.postFirst = h
			}
			if ps.post == 0 || t.After(ps.postLast.t) {
				ps.postLast = h
			}
			ps.post++
			if ps.postSrc == nil {
				ps.postSrc = map[string]struct{}{}
			}
			if _, seen := ps.postSrc[ip]; !seen && len(ps.postSrc) < 4 {
				ps.postSrc[ip] = struct{}{}
			}
		}
	}

	out := &Output{}
	fs, ls := sp.strings()
	out.Coverage = &envelope.Coverage{First: fs, Last: ls, Lines: lr.N, UnparsedLines: stats.unparsed(lr), SourceTZ: "from-log"}

	// Status flip: a 404 later than the first 200 for the same script path.
	var flips []flipEntry
	var postRare []pathEntry
	for p, ps := range paths.m {
		if ps.ok200 != nil {
			var first404 *hit
			var after int64
			for i := range ps.h404 {
				h := ps.h404[i]
				if h.t.After(ps.ok200.t) {
					after++
					if first404 == nil || h.t.Before(first404.t) {
						first404 = &h
					}
				}
			}
			if first404 != nil {
				flips = append(flips, flipEntry{path: p, ps: ps, after: after, first404: *first404})
			}
		}
		if ps.post > 0 && len(ps.postSrc) <= 3 {
			postRare = append(postRare, pathEntry{path: p, ps: ps})
		}
	}
	sort.Slice(flips, func(i, j int) bool { return flips[i].ps.ok200.line < flips[j].ps.ok200.line })
	for i, f := range flips {
		if i == maxFindingsEach {
			out.Notes = append(out.Notes, fmt.Sprintf("web.status_flip: %d further paths not shown", len(flips)-i))
			break
		}
		a, b := f.ps.ok200.line, f.first404.line
		out.Findings = append(out.Findings, finding("web.status_flip", envelope.High, map[string]any{
			"first_200_time":       rfc(f.ps.ok200.t),
			"first_404_after_time": rfc(f.first404.t),
			"count_200":            f.ps.n200,
			"count_404_after":      f.after,
		}, f.path, lineSpec(min(a, b), max(a, b))))
	}

	sort.Slice(postRare, func(i, j int) bool { return postRare[i].ps.postFirst.line < postRare[j].ps.postFirst.line })
	for i, pr := range postRare {
		if i == maxFindingsEach {
			out.Notes = append(out.Notes, fmt.Sprintf("web.script_post_rare: %d further paths not shown", len(postRare)-i))
			break
		}
		ps := pr.ps
		out.Findings = append(out.Findings, finding("web.script_post_rare", envelope.Medium, map[string]any{
			"count":            ps.post,
			"distinct_sources": int64(len(ps.postSrc)),
			"first_time":       rfc(ps.postFirst.t),
			"last_time":        rfc(ps.postLast.t),
		}, pr.path, lineSpec(ps.postFirst.line, ps.postLast.line)))
	}

	// Label findings in a fixed order.
	for _, p := range traversalPats {
		if ls := labels["trav:"+p.label]; ls != nil {
			out.Findings = append(out.Findings, labelFinding("web.traversal", envelope.Medium, p.label, ls))
		}
	}
	for _, r := range exploitRules {
		if ls := labels["exp:"+r.label]; ls != nil {
			out.Findings = append(out.Findings, labelFinding("web.exploit_pattern", envelope.Medium, r.label, ls))
		}
	}

	items := make([]kv, 0, len(srcs.m))
	for k, v := range srcs.m {
		items = append(items, kv{key: k, count: v.count, first: v.first})
	}
	top := sortTop(items, 5)
	if len(top) > 0 {
		f := map[string]any{}
		for i, it := range top {
			f[fmt.Sprintf("ip_%d", i+1)] = it.key
			f[fmt.Sprintf("count_%d", i+1)] = it.count
		}
		out.Findings = append(out.Findings, finding("web.top_sources", envelope.Info, f, "", fmt.Sprint(top[0].first)))
	}

	hitems := make([]kv, 0, len(hours.m))
	for k, v := range hours.m {
		hitems = append(hitems, kv{key: k, count: v.count, first: v.first})
	}
	htop := sortTop(hitems, 5)
	if len(htop) > 0 {
		f := map[string]any{"requests": total}
		for i, it := range htop {
			f[fmt.Sprintf("hour_%d", i+1)] = it.key
			f[fmt.Sprintf("count_%d", i+1)] = it.count
		}
		out.Findings = append(out.Findings, finding("web.volume", envelope.Info, f, "", fmt.Sprint(htop[0].first)))
	}

	if srcs.capped {
		out.Notes = append(out.Notes, capNote("web.top_sources"))
	}
	if paths.capped || labelCap || hit404Cap {
		out.Notes = append(out.Notes, capNote("web.status_flip, web.script_post_rare"))
	}
	return out, nil
}

type flipEntry struct {
	path     string
	ps       *pathStat
	after    int64
	first404 hit
}

type pathEntry struct {
	path string
	ps   *pathStat
}

func hasScriptSuffix(p string) bool {
	for _, s := range scriptSuffixes {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

func labelFinding(code, sev, pattern string, ls *labelStat) envelope.Finding {
	return finding(code, sev, map[string]any{
		"pattern":          pattern,
		"count":            ls.count,
		"distinct_sources": int64(len(ls.src)),
		"first_time":       rfc(ls.firstT),
		"last_time":        rfc(ls.lastT),
	}, "", lineSpec(ls.firstLine, ls.lastLine))
}
