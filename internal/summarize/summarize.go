// Package summarize turns parsed probe output into findings. Rules are
// mechanical, high-signal checks; they rank what to read first and never
// decide whether a host is compromised.
package summarize

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
	"github.com/c4bbage/irkit/internal/guard"
	"github.com/c4bbage/irkit/internal/probe"
)

const perCodeCap = 40

type Result struct {
	Findings  []envelope.Finding
	Hostname  string // untrusted
	MachineID string // untrusted
	// Dropped counts findings left out by the per-code cap, by code.
	Dropped map[string]int
	// Notes are fixed-wording statements about what was and was not checked.
	// They never contain text from the target.
	Notes []string
}

type ctx struct {
	notes   []string
	ref     string
	now     int64
	out     []envelope.Finding
	perCode map[string]int
	flagged map[string]bool // pids already reported
}

func (c *ctx) add(code, sev string, fields map[string]any, text string, from, to int64) {
	c.perCode[code]++
	if c.perCode[code] > perCodeCap {
		return
	}
	lines := strconv.FormatInt(from, 10)
	if to > from {
		lines += "-" + strconv.FormatInt(to, 10)
	}
	for k, v := range fields {
		if s, ok := v.(string); ok && (s == "" || !guard.SafeValue(s)) {
			delete(fields, k)
		}
	}
	c.out = append(c.out, envelope.Finding{Code: code, Severity: sev, Fields: fields, UntrustedText: guard.Untrusted(text),
		Evidence: &envelope.EvRef{Ref: c.ref, Lines: lines}})
}

var (
	tmpPathRe  = regexp.MustCompile(`(^|[\s"'=:])/(tmp|var/tmp|dev/shm|run/shm)/`)
	hiddenRe   = regexp.MustCompile(`/\.[A-Za-z0-9_-][^/\s]*`)
	dlExecRe   = regexp.MustCompile(`(curl|wget|fetch)\b[^|;]*\|\s*(ba|da|z)?sh\b|base64\s+(-d|--decode)|/dev/(tcp|udp)/`)
	revShellRe = regexp.MustCompile(`/dev/(tcp|udp)/|\bn(c|cat)\b.*\s-[a-z]*e\b|\b(ba)?sh\s+-i\b|socat\b.*\bexec:|python[0-9.]*\s+-c\s.*socket|perl\s+-e\s.*socket|\bmkfifo\b`)
	interpRe   = regexp.MustCompile(`^(\S*/)?(sh|bash|dash|ash|zsh|python[0-9.]*|perl|php[0-9.]*|ruby|node|lua)\s+(-\S+\s+)*/(tmp|var/tmp|dev/shm|run/shm)/`)
	sysExeRe   = regexp.MustCompile(`^/(usr|bin|sbin|lib|lib64|opt|snap)/`)
	lsExeRe    = regexp.MustCompile(`/proc/([0-9]+)/exe -> (.*)$`)
)

func suspicious(s string) bool { return len(reasons(s)) > 0 }

// reasons says why a startup line looks suspicious (PRB-41).
func reasons(s string) []string {
	var r []string
	if tmpPathRe.MatchString(s) {
		r = append(r, "tmp_path")
	}
	if dlExecRe.MatchString(s) {
		r = append(r, "download_exec")
	}
	if hiddenRe.MatchString(s) {
		r = append(r, "hidden_path")
	}
	return r
}

// graded caps the severity at medium when the only reason is a dot-directory
// in the path (PRB-41). Plenty of ordinary tools live in one under a home
// directory; a name-based allowlist would be a hiding place, so the rule is
// general and the finding says which reason applied. Nothing is dropped.
func graded(sev string, why []string) (string, map[string]any) {
	if len(why) == 1 && why[0] == "hidden_path" && sev == envelope.High {
		sev = envelope.Medium
	}
	return sev, map[string]any{"reason": strings.Join(why, "+")}
}

func atoi(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }

func epoch(s string) string {
	n := atoi(s)
	if n <= 0 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}

// statRow parses "<P> <mode> <user> <mtime> <size> <path>" as printed by the st helper.
func statRow(line, prefix string) (mode, user string, mtime, size int64, path string, ok bool) {
	f := strings.SplitN(line, " ", 6)
	if len(f) != 6 || f[0] != prefix {
		return
	}
	return f[1], f[2], atoi(f[3]), atoi(f[4]), f[5], true
}

func (c *ctx) recent(mtime int64, days int64) bool {
	return c.now > 0 && mtime > 0 && c.now-mtime < days*86400 && mtime <= c.now+86400
}

// Probe summarises one parsed probe output. ref is the evidence reference of the raw file.
func Probe(p *probe.Parsed, ref string) Result {
	c := &ctx{ref: ref, perCode: map[string]int{}, flagged: map[string]bool{}}
	var res Result
	if s := p.Section("identity"); s != nil {
		var parts []string
		for _, l := range s.Lines {
			k, v, _ := strings.Cut(l, "=")
			switch k {
			case "now_epoch":
				c.now = atoi(v)
			case "hostname":
				res.Hostname = v
				parts = append(parts, l)
			case "machine_id":
				res.MachineID = v
				parts = append(parts, l)
			case "kernel", "PRETTY_NAME":
				parts = append(parts, l)
			}
		}
		if len(s.Lines) > 0 {
			c.add("host.identity", envelope.Info, nil, strings.Join(parts, " "), s.Start, s.Line(len(s.Lines)-1))
		}
	}
	for i := range p.Sections {
		s := &p.Sections[i]
		if len(s.Lines) > 0 && strings.HasPrefix(s.Lines[0], "SKIP ") {
			continue
		}
		if h := handlers[s.Name]; h != nil {
			h(c, s)
		}
	}
	res.Findings = c.out
	res.Notes = c.notes
	for code, n := range c.perCode {
		if n > perCodeCap {
			if res.Dropped == nil {
				res.Dropped = map[string]int{}
			}
			res.Dropped[code] = n - perCodeCap
		}
	}
	return res
}

var handlers = map[string]func(*ctx, *probe.Section){
	"processes":         processes,
	"proc_anomalies":    procAnomalies,
	"cron":              cron,
	"systemd_units":     units,
	"startup_files":     startup,
	"authorized_keys":   keys,
	"tmp_dirs":          tmpDirs,
	"recent_files":      recentFiles,
	"suid_unusual":      suid,
	"listeners":         listeners,
	"web_config":        webConfig,
	"web_logs":          webLogs,
	"kernel_modules":    kernelModules,
	"connections":       connections,
	"sys_context":       sysContext,
	"hidden_check":      hiddenCheck,
	"bin_hashes":        binHashes,
	"pkg_verify":        pkgVerify,
	"log_coverage":      logCoverage,
	"shell_profiles":    profiles,
	"pam":               pam,
	"proc_status":       procStatus,
	"proc_environ_keys": procEnviron,
	"proc_maps":         procMaps,
	"web_servers":       webServers,
	"web_recent":        webRecent,
	"container_list":    containerList,
	"container_inspect": containerInspect,
	"container_diff":    containerDiff,
}

func exeFinding(c *ctx, pid, user, exe, cmd string, n int64) {
	f := map[string]any{"pid": atoi(pid), "user": user}
	text := exe + " | " + cmd
	switch {
	case strings.Contains(exe, "memfd:"):
		c.add("proc.exe_memfd", envelope.High, f, text, n, n)
	case strings.HasSuffix(exe, " (deleted)"):
		sev := envelope.High
		if sysExeRe.MatchString(exe) {
			sev = envelope.Medium // commonly a package upgraded under a running service
		}
		c.add("proc.exe_deleted", sev, f, text, n, n)
	case tmpPathRe.MatchString(" " + exe):
		c.add("proc.exe_tmp", envelope.High, f, text, n, n)
	default:
		return
	}
	c.flagged[pid] = true
}

func processes(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		f := strings.SplitN(l, "\t", 7)
		if len(f) != 7 || f[0] != "P" {
			continue
		}
		pid, user, exe, cmd, n := f[1], f[3], f[5], f[6], s.Line(i)
		exeFinding(c, pid, user, exe, cmd, n)
		fields := func() map[string]any { return map[string]any{"pid": atoi(pid), "user": user} }
		if revShellRe.MatchString(cmd) {
			c.add("proc.reverse_shell", envelope.High, fields(), cmd, n, n)
			c.flagged[pid] = true
		} else if interpRe.MatchString(cmd) {
			c.add("proc.interp_tmp", envelope.Medium, fields(), cmd, n, n)
			c.flagged[pid] = true
		}
	}
}

// procAnomalies also folds "executable deleted" findings that look like a
// package upgrade under a long-running service into one finding (PRB-42).
// The three conditions need no package manager: the path is in a system
// directory, a file exists at it now, and that file's ctime is later than the
// process start. ctime rather than mtime because mtime is trivially set. A
// replaced binary looks exactly the same, so the finding stays visible and
// says so.
func procAnomalies(c *ctx, s *probe.Section) {
	replaced := map[int64]bool{}
	for _, l := range s.Lines {
		f := strings.Split(l, "\t")
		if len(f) == 5 && f[0] == "X" {
			start, ct := atoi(f[2]), atoi(f[3])
			if start > 0 && ct > start && sysExeRe.MatchString(f[4]) {
				replaced[atoi(f[1])] = true
			}
		}
	}
	defer foldReplaced(c, s, replaced)
	for i, l := range s.Lines {
		m := lsExeRe.FindStringSubmatch(l)
		if m == nil || c.flagged[m[1]] {
			continue
		}
		exeFinding(c, m[1], "", m[2], "", s.Line(i))
	}
}

func foldReplaced(c *ctx, s *probe.Section, replaced map[int64]bool) {
	if len(replaced) == 0 {
		return
	}
	var kept []envelope.Finding
	var names []string
	n := 0
	for _, f := range c.out {
		pid, _ := f.Fields["pid"].(int64)
		if f.Code == "proc.exe_deleted" && f.Severity == envelope.Medium && replaced[pid] {
			n++
			exe, _, _ := strings.Cut(f.UntrustedText, " (deleted)")
			if len(names) < 8 {
				names = append(names, exe[strings.LastIndex(exe, "/")+1:])
			}
			continue
		}
		kept = append(kept, f)
	}
	if n == 0 {
		return
	}
	c.out = kept
	c.perCode["proc.exe_deleted"] -= n
	c.add("proc.exe_replaced_on_disk", envelope.Medium, map[string]any{"count": n}, strings.Join(names, " "), s.Start, s.Line(len(s.Lines)-1))
}

func lRows(c *ctx, s *probe.Section, code, sev string) {
	for i, l := range s.Lines {
		f := strings.SplitN(l, "\t", 3)
		if len(f) != 3 || f[0] != "L" {
			continue
		}
		if why := reasons(f[2]); len(why) > 0 {
			sv, fields := graded(sev, why)
			c.add(code, sv, fields, f[1]+": "+f[2], s.Line(i), s.Line(i))
		}
	}
}

func cron(c *ctx, s *probe.Section) { lRows(c, s, "cron.suspicious", envelope.High) }

func units(c *ctx, s *probe.Section) {
	var recent []string
	first, last := int64(0), int64(0)
	for i, l := range s.Lines {
		if _, _, _, _, path, ok := statRow(l, "T"); ok {
			if first == 0 {
				first = s.Line(i)
			}
			last = s.Line(i)
			recent = append(recent, path)
			continue
		}
		if _, cmd, ok := strings.Cut(l, ":Exec"); ok && strings.HasPrefix(l, "/") {
			var why []string
			for _, w := range reasons(cmd) {
				if w != "download_exec" { // this rule is about where the unit runs from
					why = append(why, w)
				}
			}
			if len(why) > 0 {
				sv, fields := graded(envelope.High, why)
				c.add("persist.unit_tmp", sv, fields, l, s.Line(i), s.Line(i))
			}
		}
	}
	if len(recent) > 0 {
		c.add("persist.units_recent", envelope.Info, map[string]any{"count": len(recent)}, strings.Join(recent[:min(4, len(recent))], " "), first, last)
	}
}

func startup(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		n := s.Line(i)
		if v, ok := strings.CutPrefix(l, "PRELOAD\t"); ok {
			c.add("persist.ld_preload", envelope.High, nil, v, n, n)
		} else if _, _, mt, size, path, ok := statRow(l, "S"); ok && c.recent(mt, 7) {
			c.add("persist.startup_change", envelope.Medium, map[string]any{"mtime": epoch(strconv.FormatInt(mt, 10)), "size": size}, path, n, n)
		}
	}
	lRows(c, s, "persist.rc_suspicious", envelope.Medium)
}

func profiles(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		if f := strings.SplitN(l, "\t", 3); len(f) == 3 && f[0] == "L" {
			c.add("persist.rc_suspicious", envelope.Medium, nil, f[1]+": "+f[2], s.Line(i), s.Line(i))
		}
	}
}

func pam(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		if strings.HasPrefix(l, "/etc/pam.d/") && strings.Contains(l, ":") {
			c.add("persist.pam_exec", envelope.Medium, nil, l, s.Line(i), s.Line(i))
		}
	}
}

func keys(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		f := strings.Split(l, "\t")
		if len(f) != 5 || f[0] != "K" {
			continue
		}
		mt := atoi(f[3])
		fields := map[string]any{"user": f[1], "keys": atoi(f[4]), "mtime": epoch(f[3])}
		code, sev := "ssh.keys_present", envelope.Info
		if c.recent(mt, 7) {
			code, sev = "ssh.keys_recent", envelope.Medium
		}
		c.add(code, sev, fields, f[2], s.Line(i), s.Line(i))
	}
}

var knownTmpHidden = regexp.MustCompile(`/\.(X11-unix|ICE-unix|font-unix|XIM-unix|Test-unix|s\.PGSQL\.[0-9]+(\.lock)?)$`)

func tmpDirs(c *ctx, s *probe.Section) {
	seen := map[string]bool{}
	for i, l := range s.Lines {
		n := s.Line(i)
		if mode, user, mt, size, path, ok := statRow(l, "X"); ok {
			seen[path] = true
			c.add("fs.tmp_executable", envelope.Medium, map[string]any{"mode": mode, "user": user, "mtime": epoch(strconv.FormatInt(mt, 10)), "size": size}, path, n, n)
		} else if mode, user, mt, size, path, ok := statRow(l, "H"); ok && !seen[path] && !knownTmpHidden.MatchString(path) {
			c.add("fs.tmp_hidden", envelope.Medium, map[string]any{"mode": mode, "user": user, "mtime": epoch(strconv.FormatInt(mt, 10)), "size": size}, path, n, n)
		}
	}
}

func recentFiles(c *ctx, s *probe.Section) {
	var paths []string
	folded, inFolded := 0, int64(0)
	for _, l := range s.Lines {
		if _, _, _, _, path, ok := statRow(l, "R"); ok {
			paths = append(paths, path)
		} else if f := strings.Split(l, "\t"); len(f) == 3 && f[0] == "RD" { // a busy directory, folded on the target (PRB-46)
			folded++
			inFolded += atoi(f[1])
			paths = append(paths, f[2]+"/ ("+f[1]+" files)")
		}
	}
	if len(paths) > 0 {
		fields := map[string]any{"count": int64(len(paths)-folded) + inFolded, "days": 3}
		if folded > 0 {
			fields["directories_folded"] = folded
		}
		c.add("fs.recent_change", envelope.Info, fields, strings.Join(paths[:min(5, len(paths))], " "), s.Start, s.Line(len(s.Lines)-1))
	}
}

// connections reads the grouped table the probe builds on the target (PRB-45).
func connections(c *ctx, s *probe.Section) {
	var total, groups, unparsed, listed, listedSockets int64
	var top []string
	seenTotal := false
	for _, l := range s.Lines {
		f := strings.Split(l, "\t")
		switch {
		case len(f) == 4 && f[0] == "CONN_TOTAL":
			total, groups, unparsed, seenTotal = atoi(f[1]), atoi(f[2]), atoi(f[3]), true
		case len(f) == 6 && atoi(f[0]) > 0:
			listed++
			listedSockets += atoi(f[0])
			if len(top) < 5 {
				top = append(top, f[0]+"x "+f[4]+" "+f[1]+" "+f[2]+":"+f[3])
			}
		}
	}
	if !seenTotal {
		return
	}
	fields := map[string]any{"sockets": total, "groups": groups}
	if unparsed > 0 {
		fields["unparsed_lines"] = unparsed
		c.notes = append(c.notes, fmt.Sprintf("connections: %d lines of the socket tool's output were not understood and are not counted", unparsed))
	}
	if listed < groups {
		// More groups than the probe lists: it keeps the largest and the smallest. Say how much is missing.
		fields["groups_not_listed"] = groups - listed
		fields["sockets_not_listed"] = total - listedSockets
		c.notes = append(c.notes, fmt.Sprintf("connections: %d groups (%d sockets) are not in the evidence; the largest and the rarest groups were kept", groups-listed, total-listedSockets))
	}
	if total > 0 || unparsed > 0 {
		c.add("net.connections", envelope.Info, fields, strings.Join(top, " | "), s.Start, s.Line(len(s.Lines)-1))
	}
}

// Taint bits as documented upstream. Vendors add their own high bits; those
// are reported by number instead of being guessed (PRB-43).
var taintBits = []string{"proprietary_module", "forced_load", "smp_unsafe", "forced_unload", "machine_check", "bad_page", "user_request",
	"oops", "acpi_override", "warning", "staging_module", "firmware_workaround", "out_of_tree_module", "unsigned_module", "soft_lockup", "live_patch"}

func kernelModules(c *ctx, s *probe.Section) {
	last := s.Line(len(s.Lines) - 1)
	type mod struct {
		taint, src string
		line       int64
	}
	mods := map[string]mod{}
	var order []string
	var kp, ft int64 = -1, -1
	var hooks, missing []string
	moduleTaint := false
	for i, l := range s.Lines {
		f := strings.Split(l, "\t")
		switch {
		case f[0] == "TAINT" && len(f) == 2:
			v, err := strconv.ParseUint(strings.TrimSpace(f[1]), 10, 64)
			if err != nil || v == 0 {
				continue
			}
			var names, unknown []string
			for b := 0; b < 64; b++ {
				if v&(1<<b) == 0 {
					continue
				}
				if b < len(taintBits) {
					names = append(names, taintBits[b])
				} else {
					unknown = append(unknown, strconv.Itoa(b))
				}
			}
			fields := map[string]any{"value": int64(v), "flags": strings.Join(names, "+")}
			if len(unknown) > 0 {
				fields["unknown_bits"] = strings.Join(unknown, "+")
			}
			c.add("kernel.tainted", envelope.Info, fields, "", s.Line(i), s.Line(i))
			moduleTaint = v&(1<<0|1<<1|1<<12|1<<13) != 0
		case f[0] == "M" && len(f) == 4:
			mods[f[1]] = mod{f[2], f[3], s.Line(i)}
			order = append(order, f[1])
		case f[0] == "MI" && len(f) == 6:
			m, ok := mods[f[1]]
			if !ok {
				continue
			}
			text := f[1] + " taint=" + m.taint + " file=" + f[3] + " signer=" + orDash(f[4]) + " version=" + orDash(f[5])
			if f[2] == "no" {
				// Loaded, yet no file for it where this kernel keeps its modules.
				c.add("kernel.module_no_file", envelope.High, nil, text, m.line, s.Line(i))
			} else {
				c.add("kernel.module_untrusted", moduleSev(m.taint), map[string]any{"file_checked": f[2] == "yes"}, text, m.line, s.Line(i))
			}
			delete(mods, f[1])
		case f[0] == "KP" && len(f) == 2:
			kp = atoi(f[1])
		case f[0] == "FT" && len(f) == 2:
			ft = atoi(f[1])
		case (f[0] == "KPL" || f[0] == "FTL") && len(f) >= 2 && len(hooks) < 4:
			hooks = append(hooks, strings.Join(f[1:], " "))
		case f[0] == "NA" && len(f) == 3:
			missing = append(missing, f[1]+" ("+f[2]+")")
		}
	}
	if moduleTaint && len(order) == 0 {
		// The kernel says a module tainted it, and no loaded module admits to it: it may have been
		// unloaded since, per-module flags may be unreadable here, or a module is hiding.
		missing = append(missing, "taint attribution (the kernel carries module taint flags but no loaded module shows one)")
	}
	for _, name := range order { // no modinfo row: the flags are all there is
		if m, ok := mods[name]; ok {
			c.add("kernel.module_untrusted", moduleSev(m.taint), map[string]any{"file_checked": false}, name+" taint="+m.taint+" srcversion="+orDash(m.src), m.line, m.line)
		}
	}
	if kp > 0 || ft > 0 {
		c.add("kernel.hooks", envelope.Info, map[string]any{"kprobes": max(kp, 0), "ftrace_functions": max(ft, 0)}, strings.Join(hooks, " | "), s.Start, last)
	}
	if len(missing) > 0 {
		// Not looked at is not the same as nothing there (SAF-21).
		c.notes = append(c.notes, "kernel checks NOT done: "+strings.Join(missing, "; "))
	}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// moduleSev: out-of-tree (O) or unsigned (E) modules are what a loaded rootkit
// looks like, and also what most third-party drivers and agents look like.
func moduleSev(taint string) string {
	if strings.ContainsAny(taint, "OE") {
		return envelope.Medium
	}
	return envelope.Info
}

// sysContext reports a few resource numbers and never anything above info (PRB-47).
func sysContext(c *ctx, s *probe.Section) {
	fields := map[string]any{}
	for _, l := range s.Lines {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		w := strings.Fields(v)
		switch k {
		case "MemTotal", "MemAvailable", "SwapTotal", "SwapFree":
			if len(w) > 0 {
				fields[map[string]string{"MemTotal": "mem_total_kb", "MemAvailable": "mem_available_kb", "SwapTotal": "swap_total_kb", "SwapFree": "swap_free_kb"}[k]] = atoi(w[0])
			}
		case "sockets":
			if len(w) == 2 {
				fields["sockets_used"] = atoi(w[1])
			}
		case "TCP":
			for i := 0; i+1 < len(w); i += 2 {
				if w[i] == "inuse" || w[i] == "orphan" || w[i] == "mem" {
					fields["tcp_"+w[i]] = atoi(w[i+1])
				}
			}
		case "file-nr":
			if len(w) == 3 {
				fields["files_open"], fields["files_max"] = atoi(w[0]), atoi(w[2])
			}
		}
	}
	if len(fields) > 0 {
		c.add("sys.context", envelope.Info, fields, "", s.Start, s.Line(len(s.Lines)-1))
	}
}

func suid(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		if mode, user, mt, size, path, ok := statRow(l, "U"); ok {
			c.add("fs.suid_unusual", envelope.High, map[string]any{"mode": mode, "user": user, "mtime": epoch(strconv.FormatInt(mt, 10)), "size": size}, path, s.Line(i), s.Line(i))
		}
	}
}

func listeners(c *ctx, s *probe.Section) {
	n := 0
	for _, l := range s.Lines {
		if strings.Contains(l, "LISTEN") || strings.HasPrefix(l, "udp") {
			n++
		}
	}
	if n > 0 {
		c.add("net.listeners", envelope.Info, map[string]any{"count": n}, "", s.Start, s.Line(len(s.Lines)-1))
	}
}

func logCoverage(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		f := strings.Split(l, "\t")
		n := s.Line(i)
		switch {
		case len(f) == 7 && f[0] == "G":
			c.add("log.coverage", envelope.Info, map[string]any{"bytes": atoi(f[2]), "lines": atoi(f[4]), "mtime": epoch(f[3])}, f[1]+" first["+f[5]+"] last["+f[6]+"]", n, n)
		case len(f) == 5 && f[0] == "H":
			c.add("log.coverage", envelope.Info, map[string]any{"bytes": atoi(f[2]), "lines": atoi(f[4]), "mtime": epoch(f[3])}, f[1], n, n)
		}
	}
}

func procStatus(c *ctx, s *probe.Section) {
	kv := map[string]string{}
	for _, l := range s.Lines {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[k] = v
		}
	}
	if kv["pid"] == "" {
		return
	}
	last := s.Line(len(s.Lines) - 1)
	exeFinding(c, kv["pid"], "", kv["exe"], kv["cmdline"], s.Start)
	if revShellRe.MatchString(kv["cmdline"]) {
		c.add("proc.reverse_shell", envelope.High, map[string]any{"pid": atoi(kv["pid"])}, kv["cmdline"], s.Start, last)
	}
	c.add("proc.detail", envelope.Info, map[string]any{"pid": atoi(kv["pid"]), "exe_sha256": kv["exe_sha256"], "started": epoch(kv["start_epoch"])},
		fmt.Sprintf("exe=%s cwd=%s cmdline=%s", kv["exe"], kv["cwd"], kv["cmdline"]), s.Start, last)
}

func procEnviron(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		if strings.HasPrefix(l, "LD_PRELOAD=") && len(l) > len("LD_PRELOAD=") {
			c.add("proc.ld_preload", envelope.High, nil, l, s.Line(i), s.Line(i))
		}
	}
}

func procMaps(c *ctx, s *probe.Section) {
	f := map[string]any{}
	for _, l := range s.Lines {
		if v, ok := strings.CutPrefix(l, "ANON_EXEC "); ok {
			f["anon_exec_regions"] = atoi(v)
		} else if v, ok := strings.CutPrefix(l, "DELETED_MAPPINGS "); ok {
			f["deleted_mappings"] = atoi(v)
		}
	}
	if len(f) > 0 {
		c.add("proc.maps", envelope.Info, f, "", s.Start, s.Line(len(s.Lines)-1))
	}
}

func webServers(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		if f := strings.SplitN(l, "\t", 5); len(f) == 5 && f[0] == "W" {
			c.add("web.server", envelope.Info, map[string]any{"pid": atoi(f[1]), "user": f[2]}, f[3]+" | "+f[4], s.Line(i), s.Line(i))
		}
	}
}

// webConfig reports which configuration files were found and how (PRB-39).
func webConfig(c *ctx, s *probe.Section) {
	last := s.Line(len(s.Lines) - 1)
	var files []string
	src := map[string]int{}
	sites, skipped, unreadable := 0, int64(0), 0
	for _, l := range s.Lines {
		f := strings.Split(l, "\t")
		switch {
		case f[0] == "CONF" && len(f) == 3:
			src[f[1]]++
			if f[1] != "include" {
				files = append(files, f[2])
			}
		case f[0] == "D" && len(f) == 4 && (f[2] == "server_name" || f[2] == "ServerName"):
			sites++
		case f[0] == "SKIPPATH" && len(f) == 2:
			skipped = atoi(f[1])
		case f[0] == "UNREADABLE":
			unreadable++
		case f[0] == "INCLUDE_CUT" && len(f) == 2:
			c.notes = append(c.notes, "web configuration: "+f[1])
		}
	}
	if skipped > 0 {
		c.notes = append(c.notes, fmt.Sprintf("web configuration: %d paths were not followed because they are not plain absolute paths (variables, quotes, spaces or ..)", skipped))
	}
	if unreadable > 0 {
		c.notes = append(c.notes, fmt.Sprintf("web configuration: %d configuration files exist but could NOT be read; sites and logs in them are not covered", unreadable))
	}
	n := src["cmdline"] + src["prefix"] + src["default"] + src["include"]
	if n > 0 {
		c.add("web.config", envelope.Info, map[string]any{"files": n, "from_cmdline": src["cmdline"], "from_prefix": src["prefix"], "from_default": src["default"], "included": src["include"], "sites": sites},
			strings.Join(files[:min(5, len(files))], " "), s.Start, last)
	}
}

var compressedRe = regexp.MustCompile(`\.(gz|xz|bz2|zst|zip|Z)$`)

// webLogs lists the servers' log files by size (PRB-40). "Outsized" compares
// the live file with its uncompressed rotated siblings and needs at least
// three of them; with no such baseline only the size is reported. One
// snapshot cannot say how fast a file grew.
func webLogs(c *ctx, s *probe.Section) {
	type lg struct {
		path          string
		size          int64
		line          int64
		sib           []int64
		compressedSib int
	}
	var logs []*lg
	bad, noFD := 0, 0
	for i, l := range s.Lines {
		f := strings.Split(l, "\t")
		switch {
		case f[0] == "LOG" && len(f) == 4:
			logs = append(logs, &lg{path: f[3], size: atoi(strings.Fields(f[2] + " 0")[0]), line: s.Line(i)})
		case f[0] == "SIB" && len(f) == 3 && len(logs) > 0:
			cur := logs[len(logs)-1]
			if compressedRe.MatchString(f[2]) {
				cur.compressedSib++
			} else {
				cur.sib = append(cur.sib, atoi(strings.Fields(f[1] + " 0")[0]))
			}
		case f[0] == "FD" && len(f) == 3 && strings.HasSuffix(f[2], " (deleted)"):
			// Servers keep deleted temp files open all the time; a deleted log is the one worth a look.
			if strings.Contains(strings.ToLower(f[2]), "log") {
				c.add("web.log_deleted_open", envelope.High, map[string]any{"pid": atoi(f[1])}, f[2], s.Line(i), s.Line(i))
			}
		case f[0] == "FDNA":
			noFD++
		case f[0] == "BADPATH":
			bad++
		}
	}
	if noFD > 0 {
		c.notes = append(c.notes, fmt.Sprintf("web logs: the open files of %d server processes could NOT be read (not root?); only logs named in the configuration are listed", noFD))
	}
	if bad > 0 {
		c.notes = append(c.notes, fmt.Sprintf("web logs: %d log paths were left alone because they are not plain absolute paths", bad))
	}
	if len(logs) == 0 {
		return
	}
	var total int64
	compressedOnly := 0
	for _, g := range logs {
		total += g.size
		if len(g.sib) < 3 {
			if g.compressedSib > 0 {
				compressedOnly++
			}
			continue
		}
		slices.Sort(g.sib)
		med := g.sib[len(g.sib)/2]
		if med > 0 && g.size >= 10*med {
			c.add("web.log_outsized", envelope.Medium, map[string]any{"size": g.size, "median_rotated": med, "ratio": g.size / med, "rotated_compared": len(g.sib)}, g.path, g.line, g.line+2)
		}
	}
	if compressedOnly > 0 {
		c.notes = append(c.notes, fmt.Sprintf("web logs: %d logs have only compressed rotated files, whose sizes are not comparable; no size comparison was made for them", compressedOnly))
	}
	bySize := slices.Clone(logs)
	slices.SortStableFunc(bySize, func(a, b *lg) int { return int(min(max(b.size-a.size, -1), 1)) })
	var top []string
	for _, g := range bySize[:min(5, len(bySize))] {
		top = append(top, fmt.Sprintf("%s (%d bytes)", g.path, g.size))
	}
	c.add("web.logs", envelope.Info, map[string]any{"count": len(logs), "total_bytes": total}, strings.Join(top, " "), s.Start, s.Line(len(s.Lines)-1))
}

func webRecent(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		if mode, user, mt, size, path, ok := statRow(l, "R"); ok {
			c.add("web.recent_script", envelope.Medium, map[string]any{"mode": mode, "user": user, "mtime": epoch(strconv.FormatInt(mt, 10)), "size": size}, path, s.Line(i), s.Line(i))
		}
	}
}

func containerList(c *ctx, s *probe.Section) {
	n, stopped := 0, 0
	for _, l := range s.Lines {
		if f := strings.Split(l, "|~|"); len(f) == 6 && f[0] == "C" {
			n++
			if !strings.HasPrefix(f[3], "Up") {
				stopped++
			}
		}
	}
	if n > 0 {
		c.add("container.present", envelope.Info, map[string]any{"count": n, "stopped": stopped}, "", s.Start, s.Line(len(s.Lines)-1))
	}
}

var hexRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

func shortID(id string) string {
	if hexRe.MatchString(id) {
		return id[:12]
	}
	return ""
}

func containerInspect(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		f := strings.Split(l, "|~|")
		if len(f) != 8 || f[0] != "I" {
			continue
		}
		priv, caps, pid := f[3] == "true", f[4] != "[]" && f[4] != "<no value>" && f[4] != "", f[5] == "host"
		if priv || caps || pid {
			c.add("container.privileged", envelope.Medium, map[string]any{"id": shortID(f[1]), "privileged": priv, "host_pid": pid},
				"name="+f[2]+" cap_add="+f[4]+" mounts="+f[7], s.Line(i), s.Line(i))
		}
	}
}

func containerDiff(c *ctx, s *probe.Section) {
	type agg struct {
		n           int
		first, last int64
		paths       []string
	}
	order := []string{}
	m := map[string]*agg{}
	for i, l := range s.Lines {
		f := strings.SplitN(l, "\t", 3)
		if len(f) != 3 || f[0] != "D" {
			continue
		}
		a := m[f[1]]
		if a == nil {
			a = &agg{first: s.Line(i)}
			m[f[1]] = a
			order = append(order, f[1])
		}
		a.n++
		a.last = s.Line(i)
		if len(a.paths) < 4 {
			a.paths = append(a.paths, f[2])
		}
	}
	for _, id := range order {
		a := m[id]
		c.add("container.changed", envelope.Info, map[string]any{"id": shortID(id), "changes_listed": a.n}, strings.Join(a.paths, " "), a.first, a.last)
	}
}

// portOf returns the decimal port of "addr:port" (decimal) or "HEX:HEX".
func portOf(s string, hex bool) (int64, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 || i == len(s)-1 {
		return 0, false
	}
	base := 10
	if hex {
		base = 16
	}
	n, err := strconv.ParseInt(s[i+1:], base, 32)
	if err != nil || n <= 0 || n > 65535 {
		return 0, false
	}
	return n, true
}

// hiddenCheck compares two views of the same objects. A mismatch is reported
// as an inconsistency, never as proof; agreement proves nothing (SAF-24).
func hiddenCheck(c *ctx, s *probe.Section) {
	ss, pn := map[int64]int64{}, map[int64]int64{} // port -> first line
	ssLines, pnLines, pnOK := 0, 0, false
	skipped := map[string]bool{}
	compared := []string{}
	var scan string
	partialScan := false
	for i, l := range s.Lines {
		f := strings.Split(l, "\t")
		n := s.Line(i)
		switch {
		case f[0] == "SCAN" && len(f) == 3:
			scan = "pids 1-" + f[1]
			if atoi(f[1]) < atoi(f[2]) {
				scan += " of " + f[2] + " (partial)"
				partialScan = true
			}
		case f[0] == "HP" && len(f) >= 2:
			exe := ""
			if len(f) > 2 {
				exe = f[2]
			}
			c.add("hide.pid", envelope.High, map[string]any{"pid": atoi(f[1])}, exe, n, n)
		case (f[0] == "MP" || f[0] == "MS") && len(f) == 2:
			only := "proc_modules"
			if f[0] == "MS" {
				only = "sys_module"
			}
			c.add("hide.module", envelope.High, map[string]any{"only_in": only}, f[1], n, n)
		case f[0] == "SKIPPART" && len(f) >= 2:
			skipped[f[1]] = true
		case f[0] == "PNOK":
			pnOK = true
		case f[0] == "SS" && len(f) == 2:
			ssLines++
			if p, ok := portOf(f[1], false); ok {
				if _, seen := ss[p]; !seen {
					ss[p] = n
				}
			}
		case f[0] == "PN" && len(f) == 2:
			pnLines++
			if p, ok := portOf(f[1], true); ok {
				if _, seen := pn[p]; !seen {
					pn[p] = n
				}
			}
		}
	}
	if scan != "" {
		compared = append(compared, scan)
	}
	if !skipped["modules"] {
		compared = append(compared, "modules")
	}
	// Compare listeners only when both sources produced output and neither was cut.
	if !skipped["listeners"] && pnOK && ssLines > 0 && ssLines < 400 && pnLines < 400 {
		compared = append(compared, "tcp listeners")
		for p, n := range pn {
			if _, ok := ss[p]; !ok {
				c.add("hide.listener", envelope.High, map[string]any{"port": p, "only_in": "proc_net_tcp"}, "", n, n)
			}
		}
		for p, n := range ss {
			if _, ok := pn[p]; !ok {
				c.add("hide.listener", envelope.High, map[string]any{"port": p, "only_in": "socket_tool"}, "", n, n)
			}
		}
	}
	text := "compared: " + strings.Join(compared, "; ")
	// One note, so that it survives when the output is cut to its first notes.
	var limits []string
	if notDone := 3 - len(compared); notDone > 0 {
		limits = append(limits, fmt.Sprintf("%d of 3 groups could NOT be compared (not agreement)", notDone))
	}
	if partialScan {
		limits = append(limits, "the pid scan covered only part of the pid range")
	}
	if len(limits) > 0 {
		c.notes = append(c.notes, "hidden-object cross-checks: "+strings.Join(limits, "; "))
	}
	if len(s.Lines) > 0 {
		c.add("hide.check", envelope.Info, map[string]any{"groups_compared": len(compared), "groups_total": 3}, text, s.Start, s.Line(len(s.Lines)-1))
	}
}

func binHashes(c *ctx, s *probe.Section) {
	pm, bins := "none", 0
	for i, l := range s.Lines {
		f := strings.Split(l, "\t")
		n := s.Line(i)
		switch {
		case f[0] == "PM" && len(f) == 2:
			pm = f[1]
		case f[0] == "B" && len(f) == 9:
			bins++
			if pm != "none" && f[8] == "" {
				c.add("integrity.unowned_binary", envelope.Medium, map[string]any{"sha256": f[4], "size": atoi(f[5]), "mtime": epoch(f[6]), "changed": epoch(f[7])}, f[2], n, n)
			}
		}
	}
	if pm == "rpm" {
		c.notes = append(c.notes, "rpm was queried on the target: rpm updates lock and shared-memory files in its own database directory when read; package data is not changed")
	}
	if bins > 0 {
		c.add("integrity.binaries", envelope.Info, map[string]any{"count": bins, "package_tool": pm}, "", s.Start, s.Line(len(s.Lines)-1))
	}
}

var (
	verifyRe = regexp.MustCompile(`^(missing|[.?A-Za-z0-9]{8,11})\s+(?:([a-z])\s+)?(/.*)$`)
	binDirRe = regexp.MustCompile(`^/(usr/)?(local/)?(s?bin|lib(32|64|exec)?)/`)
)

func pkgVerify(c *ctx, s *probe.Section) {
	for i, l := range s.Lines {
		f := strings.SplitN(l, "\t", 3)
		if len(f) != 3 || f[0] != "V" {
			continue
		}
		m := verifyRe.FindStringSubmatch(f[2])
		if m == nil || m[2] != "" { // unparsed, or a config/doc/ghost file: expected to change
			continue
		}
		missing := m[1] == "missing"
		if !missing && !strings.Contains(m[1], "5") {
			continue // mode, owner or time only
		}
		sev := envelope.Medium
		if !missing && binDirRe.MatchString(m[3]) {
			sev = envelope.High
		}
		if missing && !binDirRe.MatchString(m[3]) {
			continue
		}
		fields := map[string]any{"package": f[1], "missing": missing}
		n := s.Line(i)
		c.add("integrity.pkg_file_modified", sev, fields, m[3], n, n)
	}
}
