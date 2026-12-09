package guard

import (
	"fmt"
	"regexp"
	"strings"
)

// The probe lint (PRB-20, PRB-21) accepts a deliberately small shell dialect
// and fails closed: anything it cannot parse is an error.
//
// Allowed: simple commands, pipes, && || ; if/elif/else, for, while, { },
// function definitions, $( ), ${ }, $(( )), quotes, and the redirections
// >/dev/null, 2>/dev/null, 2>&1, >&2 and < file.
// Not allowed: case, here-documents, backticks, background jobs, process
// substitution, a variable or substitution in command position, and any
// command outside the allowlist.

// plain commands have no option that writes or changes state.
var plainCmds = set("cat ls stat readlink head tail wc cut tr grep sha256sum md5sum id getent uname who w last uptime lsmod df basename dirname ps netstat lsattr sleep nproc free " +
	"echo printf test [ read true false : exit return continue break shift")

// strict commands have dangerous options or operands; their arguments are
// checked by argPolicy and dynamic arguments are restricted.
var strictCmds = set("find sort uniq awk ss journalctl rpm dpkg date hostname ip docker systemctl crontab command modinfo")

var keywordsStay = set("if then elif else while until do ! {")
var keywordsEnd = set("fi done }")
var keywordsBanned = set("case esac function select time coproc eval exec source . sh bash env xargs sudo nohup trap kill set export cd")

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

type word struct {
	text    string // quotes removed, substitutions kept verbatim
	dynamic bool   // contains $ expansion
	lit     string // leading literal text before the first expansion
}

type linter struct {
	src   string
	pos   int
	funcs map[string]bool
	errs  []string
	depth int
}

// LintProbe checks a probe script. It returns nil when the script stays
// inside the read-only dialect.
func LintProbe(src string) []string {
	l := &linter{src: src, funcs: map[string]bool{}}
	// function names may be used before their definition is seen in nested text
	for _, m := range regexp.MustCompile(`(?m)^\s*([a-z_][a-z0-9_]*)\(\)\s*\{`).FindAllStringSubmatch(src, -1) {
		l.funcs[m[1]] = true
	}
	l.script()
	return l.errs
}

func (l *linter) errf(format string, a ...any) {
	line := 1 + strings.Count(l.src[:min(l.pos, len(l.src))], "\n")
	if l.depth > 0 {
		l.errs = append(l.errs, fmt.Sprintf("in substitution: "+format, a...))
		return
	}
	l.errs = append(l.errs, fmt.Sprintf("line %d: "+format, append([]any{line}, a...)...))
}

func (l *linter) peek() byte {
	if l.pos < len(l.src) {
		return l.src[l.pos]
	}
	return 0
}

func (l *linter) sub(inner string) {
	s := &linter{src: inner, funcs: l.funcs, depth: l.depth + 1}
	s.script()
	l.errs = append(l.errs, s.errs...)
}

// balanced reads from pos (just after the opener) to the matching closer.
func (l *linter) balanced(open, close byte) (string, bool) {
	depth, start := 1, l.pos
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '\\':
			l.pos++
		case c == '\'':
			if j := strings.IndexByte(l.src[l.pos+1:], '\''); j >= 0 {
				l.pos += j + 1
			}
		case c == open:
			depth++
		case c == close:
			depth--
			if depth == 0 {
				s := l.src[start:l.pos]
				l.pos++
				return s, true
			}
		}
		l.pos++
	}
	return "", false
}

// dollar handles an expansion starting at '$' and appends its verbatim text.
func (l *linter) dollar(b *strings.Builder) {
	start := l.pos
	l.pos++ // $
	switch {
	case strings.HasPrefix(l.src[l.pos:], "(("):
		l.pos += 2
		if _, ok := l.balanced('(', ')'); !ok || l.peek() != ')' {
			l.errf("unterminated arithmetic expansion")
			return
		}
		l.pos++
	case l.peek() == '(':
		l.pos++
		inner, ok := l.balanced('(', ')')
		if !ok {
			l.errf("unterminated command substitution")
			return
		}
		l.sub(inner)
	case l.peek() == '{':
		l.pos++
		inner, ok := l.balanced('{', '}')
		if !ok {
			l.errf("unterminated parameter expansion")
			return
		}
		if strings.ContainsAny(inner, "`") || strings.Contains(inner, "$(") {
			l.errf("command substitution inside ${ } is not allowed")
		}
	default:
		for l.pos < len(l.src) && (isName(l.src[l.pos]) || strings.IndexByte("?#@*!$-", l.src[l.pos]) >= 0 && l.pos == start+1) {
			l.pos++
			if l.pos == start+2 && !isName(l.src[start+1]) {
				break
			}
		}
	}
	b.WriteString(l.src[start:l.pos])
}

func isName(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// readWord reads one shell word. ok is false at a delimiter.
func (l *linter) readWord() (w word, ok bool) {
	var b strings.Builder
	litDone := false
	markDyn := func() {
		if !litDone {
			w.lit, litDone = b.String(), true
		}
		w.dynamic = true
	}
	start := l.pos
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '<' || c == '>':
			goto done
		case c == '\\':
			if l.pos+1 < len(l.src) {
				b.WriteByte(l.src[l.pos+1])
			}
			l.pos += 2
		case c == '\'':
			j := strings.IndexByte(l.src[l.pos+1:], '\'')
			if j < 0 {
				l.errf("unterminated single quote")
				l.pos = len(l.src)
				goto done
			}
			b.WriteString(l.src[l.pos+1 : l.pos+1+j])
			l.pos += j + 2
		case c == '"':
			l.pos++
			for l.pos < len(l.src) && l.src[l.pos] != '"' {
				switch l.src[l.pos] {
				case '\\':
					if l.pos+1 < len(l.src) {
						b.WriteByte(l.src[l.pos+1])
					}
					l.pos += 2
				case '$':
					markDyn()
					l.dollar(&b)
				case '`':
					l.errf("backticks are not allowed")
					l.pos++
				default:
					b.WriteByte(l.src[l.pos])
					l.pos++
				}
			}
			if l.pos >= len(l.src) {
				l.errf("unterminated double quote")
				goto done
			}
			l.pos++
		case c == '$':
			markDyn()
			l.dollar(&b)
		case c == '`':
			l.errf("backticks are not allowed")
			l.pos++
		default:
			b.WriteByte(c)
			l.pos++
		}
	}
done:
	w.text = b.String()
	if !litDone {
		w.lit = w.text
	}
	return w, l.pos > start
}

func (l *linter) skipSpace() {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == ' ' || c == '\t' {
			l.pos++
		} else if c == '\\' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '\n' {
			l.pos += 2
		} else {
			return
		}
	}
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
var digitsRe = regexp.MustCompile(`^[0-9]+$`)

func (l *linter) redirect(fd string) {
	op := ""
	for l.pos < len(l.src) && strings.IndexByte("<>&|", l.src[l.pos]) >= 0 && len(op) < 3 {
		op += string(l.src[l.pos])
		l.pos++
	}
	l.skipSpace()
	if op == "<" && l.peek() == '(' || op == ">" && l.peek() == '(' {
		l.errf("process substitution is not allowed")
		return
	}
	tgt, ok := l.readWord()
	if !ok {
		l.errf("redirection %q has no target", op)
		return
	}
	switch op {
	case "<":
		// reading a file is allowed
	case ">", ">>":
		if tgt.text != "/dev/null" || tgt.dynamic {
			l.errf("redirection %s%s %s writes a file; only /dev/null is allowed", fd, op, tgt.text)
		}
	case ">&":
		if tgt.text != "1" && tgt.text != "2" {
			l.errf("redirection %s>&%s is not allowed", fd, tgt.text)
		}
	default:
		l.errf("redirection %q is not allowed", op)
	}
}

func (l *linter) script() {
	cmdPos := true
	var cmd string
	var args []word
	flush := func() {
		if cmd != "" {
			l.checkArgs(cmd, args)
		}
		cmd, args = "", nil
	}
	for l.pos < len(l.src) {
		l.skipSpace()
		if l.pos >= len(l.src) {
			break
		}
		c := l.src[l.pos]
		switch {
		case c == '#' && (l.pos == 0 || strings.IndexByte(" \t\n;", l.src[l.pos-1]) >= 0):
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
			continue
		case c == '\n' || c == ';':
			l.pos++
			flush()
			cmdPos = true
			continue
		case c == '|':
			l.pos++
			if l.peek() == '|' {
				l.pos++
			} else if l.peek() == '&' {
				l.errf("|& is not allowed")
			}
			flush()
			cmdPos = true
			continue
		case c == '&':
			if strings.HasPrefix(l.src[l.pos:], "&&") {
				l.pos += 2
				flush()
				cmdPos = true
				continue
			}
			l.errf("background jobs (&) are not allowed")
			l.pos++
			continue
		case c == '(':
			l.pos++
			flush()
			cmdPos = true
			continue
		case c == ')':
			l.pos++
			flush()
			cmdPos = false
			continue
		case c == '<' || c == '>':
			l.redirect("")
			continue
		}
		w, ok := l.readWord()
		if !ok {
			l.errf("cannot parse near %q", l.src[l.pos:min(l.pos+12, len(l.src))])
			l.pos++
			continue
		}
		if (l.peek() == '>' || l.peek() == '<') && !w.dynamic && digitsRe.MatchString(w.text) {
			l.redirect(w.text)
			continue
		}
		if !cmdPos {
			args = append(args, w)
			continue
		}
		t := w.text
		switch {
		case w.dynamic && !assignRe.MatchString(w.lit):
			l.errf("a variable or substitution in command position is not allowed")
			cmdPos = false
		case assignRe.MatchString(t) || assignRe.MatchString(w.lit):
			// assignment prefix; still at command position
		case keywordsBanned[t]:
			l.errf("%q is not allowed in a probe", t)
			cmdPos = false
		case keywordsStay[t]:
		case keywordsEnd[t]:
			cmdPos = false
		case t == "for":
			l.skipSpace()
			l.readWord() // loop variable
			for l.pos < len(l.src) && l.src[l.pos] != ';' && l.src[l.pos] != '\n' {
				l.skipSpace()
				if l.peek() == ';' || l.peek() == '\n' {
					break
				}
				if _, ok := l.readWord(); !ok {
					l.errf("cannot parse the word list of a for loop")
					l.pos++
				}
			}
		case strings.HasPrefix(l.src[l.pos:], "()"):
			l.pos += 2
			if !regexp.MustCompile(`^[a-z_][a-z0-9_]*$`).MatchString(t) || plainCmds[t] || strictCmds[t] {
				l.errf("invalid function name %q", t)
			}
			l.funcs[t] = true
		case plainCmds[t] || strictCmds[t] || l.funcs[t]:
			cmd, cmdPos = t, false
		default:
			l.errf("command %q is not in the read-only allowlist", t)
			cmdPos = false
		}
	}
	flush()
}

var awkBad = regexp.MustCompile(`system|getline|close\s*\(|fflush|ENVIRON`)

func (l *linter) checkArgs(cmd string, args []word) {
	if !strictCmds[cmd] {
		return
	}
	static := func(i int) bool { return !args[i].dynamic }
	has := func(names ...string) bool {
		for _, a := range args {
			for _, n := range names {
				if a.text == n || strings.HasPrefix(a.text, n+"=") {
					return true
				}
			}
		}
		return false
	}
	// argDyn: a dynamic argument is acceptable only in forms that cannot turn into an option.
	argOK := func(a word) bool {
		return !a.dynamic || strings.HasPrefix(a.lit, "/") || regexp.MustCompile(`^-?\$\{?ARG_[a-z0-9_]+\}?$`).MatchString(a.text)
	}
	afterDD := func() int {
		for i, a := range args {
			if a.text == "--" && !a.dynamic {
				return i
			}
		}
		return len(args)
	}
	switch cmd {
	case "command":
		if len(args) != 2 || args[0].text != "-v" || args[0].dynamic {
			l.errf("only `command -v <name>` is allowed")
		}
	case "find":
		for _, a := range args {
			if !argOK(a) {
				l.errf("find: dynamic argument %q must start with a literal / so it cannot become an option", a.text)
			}
			switch a.text {
			case "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fprint0", "-fls":
				l.errf("find %s is not allowed", a.text)
			}
		}
	case "sort":
		dd := afterDD()
		for i, a := range args {
			if i >= dd {
				break
			}
			switch {
			case a.dynamic:
				l.errf("sort: dynamic operand %q is only allowed after --", a.text)
			case strings.HasPrefix(a.text, "--"):
				if !set("--numeric-sort --reverse --unique --ignore-case --human-numeric-sort --version-sort --stable")[a.text] {
					l.errf("sort: option %q is not allowed", a.text)
				}
			case strings.HasPrefix(a.text, "-"):
				// short option cluster: only flags that take no file or program
				if !regexp.MustCompile(`^-[bdfghinrsuV]+$|^-[kt]`).MatchString(a.text) {
					l.errf("sort: option %q is not allowed (no -o, -T)", a.text)
				}
			}
		}
	case "uniq":
		for _, a := range args {
			if a.dynamic || !strings.HasPrefix(a.text, "-") {
				l.errf("uniq: operands are not allowed (the second operand is an output file)")
			}
		}
	case "awk":
		prog := -1
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a.text == "-v" || a.text == "-F" {
				if i+1 < len(args) && a.text == "-v" && !assignRe.MatchString(args[i+1].lit) {
					l.errf("awk -v needs a literal name= prefix")
				}
				i++
				continue
			}
			if strings.HasPrefix(a.text, "-F") && static(i) {
				continue
			}
			if strings.HasPrefix(a.text, "-") && static(i) {
				l.errf("awk option %q is not allowed", a.text)
				continue
			}
			prog = i
			break
		}
		if prog < 0 || args[prog].dynamic {
			l.errf("awk needs a literal program")
			return
		}
		p := strings.ReplaceAll(strings.ReplaceAll(args[prog].text, "||", ""), ">=", "")
		if awkBad.MatchString(p) || strings.ContainsAny(p, ">|") {
			l.errf("awk program may not use system, getline, pipes or output redirection (write comparisons with < and >=)")
		}
	case "docker":
		if len(args) == 0 || args[0].dynamic || !set("ps inspect diff images version info")[args[0].text] {
			l.errf("docker: only ps, inspect, diff, images, version and info are allowed")
			return
		}
		dd := afterDD()
		for i, a := range args {
			if a.dynamic && i < dd {
				l.errf("docker: dynamic argument %q is only allowed after --", a.text)
			}
		}
	case "systemctl":
		ok := false
		for i, a := range args {
			if a.dynamic {
				l.errf("systemctl: dynamic arguments are not allowed")
			}
			if !strings.HasPrefix(a.text, "-") && !ok {
				if !set("list-units list-unit-files list-timers list-sockets is-enabled is-active is-failed cat show status")[a.text] {
					l.errf("systemctl %s is not allowed", a.text)
				}
				ok = true
				_ = i
			}
		}
		if !ok {
			l.errf("systemctl needs an explicit read-only subcommand")
		}
	case "crontab":
		if len(args) == 0 || has("-r", "-e", "-i") || !has("-l") {
			l.errf("only `crontab -l` is allowed")
		}
		for _, a := range args {
			if a.dynamic && !argOK(a) || !a.dynamic && !strings.HasPrefix(a.text, "-") {
				l.errf("crontab: operand %q is not allowed (it would install a crontab)", a.text)
			}
		}
	case "ip":
		sub := ""
		for _, a := range args {
			if a.dynamic {
				l.errf("ip: dynamic arguments are not allowed")
			}
			if !strings.HasPrefix(a.text, "-") && sub == "" {
				sub = a.text
			}
			if set("add del delete change replace set flush append link-set up down netns exec")[a.text] {
				l.errf("ip %s is not allowed", a.text)
			}
		}
		if !set("addr address route neigh neighbor link rule")[sub] {
			l.errf("ip %s is not allowed", sub)
		}
	case "date":
		for _, a := range args {
			if a.dynamic && !argOK(a) || !a.dynamic && !strings.HasPrefix(a.text, "+") && !set("-u -R --utc")[a.text] {
				l.errf("date %q is not allowed (only -u and +FORMAT)", a.text)
			}
		}
	case "hostname":
		for _, a := range args {
			if a.dynamic || !set("-f -s -I -i -d")[a.text] {
				l.errf("hostname %q is not allowed", a.text)
			}
		}
	case "ss":
		for _, a := range args {
			if a.dynamic || !regexp.MustCompile(`^-[HantuplnoeimsxwO46]+$`).MatchString(a.text) {
				l.errf("ss %q is not allowed (no -K, -D, -F or filters)", a.text)
			}
		}
	case "journalctl":
		for _, a := range args {
			if a.dynamic || regexp.MustCompile(`^--(vacuum|rotate|flush|sync|relinquish|setup-keys|update-catalog|root|file|directory|image)`).MatchString(a.text) || a.text == "-D" {
				l.errf("journalctl %q is not allowed", a.text)
			}
		}
	case "rpm":
		if len(args) == 0 || args[0].dynamic || !regexp.MustCompile(`^-(q[a-zA-Z]*|V[a-zA-Z]*)$`).MatchString(args[0].text) {
			l.errf("rpm: only query (-q…) and verify (-V…) modes are allowed")
		}
		for _, a := range args[min(1, len(args)):] {
			if !argOK(a) || !a.dynamic && strings.HasPrefix(a.text, "-") && !regexp.MustCompile(`^--(qf|queryformat|nodeps|nodigest|nosignature|last)`).MatchString(a.text) {
				l.errf("rpm %q is not allowed", a.text)
			}
		}
	case "modinfo":
		// Exactly: modinfo -F <one literal field> -- <module>. It reads a module file and prints one field (PRB-21).
		if len(args) != 4 || args[0].dynamic || args[0].text != "-F" || args[1].dynamic ||
			!set("filename signer sig_key vermagic version srcversion")[args[1].text] || args[2].dynamic || args[2].text != "--" {
			l.errf("modinfo: only `modinfo -F <filename|signer|sig_key|vermagic|version|srcversion> -- <module>` is allowed")
		}
	case "dpkg":
		if len(args) == 0 || args[0].dynamic || !set("-l -L -S -s -V --list --listfiles --search --status --verify")[args[0].text] {
			l.errf("dpkg: only list, search, status and verify are allowed")
		}
		dd := afterDD()
		for i, a := range args {
			if i == 0 || i >= dd { // operands after a literal -- cannot be read as options
				continue
			}
			if !argOK(a) || !a.dynamic && strings.HasPrefix(a.text, "-") {
				l.errf("dpkg %q is not allowed", a.text)
			}
		}
	}
}
