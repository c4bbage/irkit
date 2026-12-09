package analyze

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"
)

// ANL-12, ANL-22: static scan of a directory or an archive for web-shell
// shapes. Nothing is executed, included or decoded beyond reading bytes.
// Symlinks are not followed, archive entries are never extracted to disk.

func init() { Register("webshell", analyzeWebshell) }

const (
	maxScriptBytes   = 2 << 20
	maxDecompressed  = 512 << 20
	maxWebshellFinds = 40
)

var scriptSuffixSet = []string{".php", ".phtml", ".php5", ".inc", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".py", ".sh"}

var errDecompressedCap = errors.New("decompressed byte cap reached")

type ruleDef struct {
	code string
	sev  string
	re   *regexp.Regexp
}

// Round 1: single-line rules. Several regexps may share one code; a line
// produces at most one match per code.
var round1 = []ruleDef{
	{"webshell.exec_input", envelope.High, regexp.MustCompile(`(?i)\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|create_function|call_user_func)\s*\(\s*(?:base64_decode\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[`)},
	{"webshell.exec_input", envelope.High, regexp.MustCompile(`(?i)preg_replace\s*\(\s*['"][^'"]*/[a-z]*e[a-z]*['"].*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[`)},
	{"webshell.exec_input", envelope.High, regexp.MustCompile(`Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter`)},
	{"webshell.exec_input", envelope.High, regexp.MustCompile(`ProcessBuilder\(.*request\.getParameter`)},
	{"webshell.exec_input", envelope.High, regexp.MustCompile(`(?i)\beval\(\s*Request`)},
	{"webshell.exec_input", envelope.High, regexp.MustCompile(`(?i)\bExecute\(\s*Request`)},
	{"webshell.include_input", envelope.High, regexp.MustCompile(`(?i)\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[`)},
}

// Round 2: file-level. A write primitive and a request-input source anywhere
// in the same file.
var (
	writePrimRe = regexp.MustCompile(`(?i)\b(file_put_contents|fwrite|fputs|move_uploaded_file|FileOutputStream|SaveAs)\s*\(`)
	inputSrcRe  = regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|request\.getParameter|\bRequest\s*[(.\[]`)
)

// hitRec is one match, kept for the findings after the scan.
type hitRec struct {
	code   string
	sev    string
	rel    string
	report int64 // line of the report
	dep    bool
}

type scanState struct {
	report     bytes.Buffer
	reportN    int64
	hits       []hitRec
	filesScan  int64 // scanned files outside dependency directories
	filesDep   int64 // scanned files inside dependency directories
	filesMatch int64 // non-dependency files with at least one match
	matches    int64
	matchesDep int64
	vcs        int64
	symlinks   int64
	oversize   int64
	unsafe     int64
	total      int64 // decompressed bytes read
	capHit     bool
	first      time.Time
	last       time.Time
	haveTime   bool
}

func (st *scanState) addReport(rel string, line int64, text string) int64 {
	st.reportN++
	fmt.Fprintf(&st.report, "%s:%d: %s\n", escapeReportPath(rel), line, text)
	return st.reportN
}

// escapeReportPath keeps one report line per match even when a file name
// holds a line break.
func escapeReportPath(s string) string {
	return strings.NewReplacer("\n", `\n`, "\r", `\r`).Replace(s)
}

func (st *scanState) noteTime(t time.Time) {
	if t.IsZero() {
		return
	}
	if !st.haveTime || t.Before(st.first) {
		st.first = t
	}
	if !st.haveTime || t.After(st.last) {
		st.last = t
	}
	st.haveTime = true
}

func isScriptName(name string) bool {
	l := strings.ToLower(name)
	for _, s := range scriptSuffixSet {
		if strings.HasSuffix(l, s) {
			return true
		}
	}
	return false
}

// inDepDir reports whether a relative path lies under vendor/ or node_modules/.
func inDepDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if p == "vendor" || p == "node_modules" {
			return true
		}
	}
	return false
}

// scanContent runs both rounds over one file's bytes.
func (st *scanState) scanContent(rel string, data []byte, mtime time.Time) {
	dep := inDepDir(rel)
	if dep {
		st.filesDep++
	} else {
		st.filesScan++
	}
	st.noteTime(mtime)

	matchedHere := false
	defer func() {
		if matchedHere && !dep {
			st.filesMatch++
		}
	}()
	lines := bytes.Split(data, []byte("\n"))
	for i, ln := range lines {
		raw := strings.TrimRight(string(ln), "\r")
		seen := map[string]bool{}
		for _, r := range round1 {
			if seen[r.code] || !r.re.MatchString(raw) {
				continue
			}
			seen[r.code] = true
			rep := st.addReport(rel, int64(i+1), raw)
			st.recordHit(hitRec{code: r.code, sev: r.sev, rel: rel, report: rep, dep: dep})
			matchedHere = true
		}
	}
	if matchedHere {
		return
	}
	// Round 2 runs only on files that round 1 did not report.
	pm := writePrimRe.FindSubmatch(data)
	if pm == nil {
		return
	}
	sm := inputSrcRe.FindSubmatch(data)
	if sm == nil {
		return
	}
	rep := st.addReport(rel, 0, fmt.Sprintf("write=%s input=%s", strings.ToLower(string(pm[1])), string(sm[0])))
	st.recordHit(hitRec{code: "webshell.write_input", sev: envelope.Medium, rel: rel, report: rep, dep: dep})
	matchedHere = true
}

func (st *scanState) recordHit(h hitRec) {
	if h.dep {
		st.matchesDep++
	} else {
		st.matches++
	}
	st.hits = append(st.hits, h)
}

func countFiles(root string) (int64, error) {
	var n int64
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			n++
		}
		return nil
	})
	return n, err
}

func analyzeWebshell(root string, opt Options) (*Output, error) {
	st, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: input is a symlink; give the real path", ErrUsage)
	}
	s := &scanState{}
	var notes []string
	switch {
	case st.IsDir():
		if err := scanDir(root, s); err != nil && !errors.Is(err, fs.SkipAll) {
			return nil, err
		}
	case st.Mode().IsRegular():
		lower := strings.ToLower(root)
		switch {
		case strings.HasSuffix(lower, ".zip"):
			if err := scanZip(root, s); err != nil {
				return nil, err
			}
		case strings.HasSuffix(lower, ".tar"):
			if err := scanTarFile(root, false, s); err != nil {
				return nil, err
			}
		case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
			if err := scanTarFile(root, true, s); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%w: webshell input must be a directory, .tar, .tar.gz, .tgz or .zip", ErrUsage)
		}
	default:
		return nil, fmt.Errorf("%w: webshell input must be a directory or archive", ErrUsage)
	}
	if s.capHit {
		notes = append(notes, "decompressed-byte cap of 512 MiB reached; remaining input not scanned")
	}
	if !opt.From.IsZero() || !opt.To.IsZero() {
		notes = append(notes, "webshell scan has no event time; --from and --to do not apply")
	}

	out := &Output{Notes: notes, Report: []byte(s.report.String())}
	out.Coverage = &envelope.Coverage{
		Lines:    s.filesScan + s.filesDep,
		SourceTZ: "UTC",
	}
	if s.haveTime {
		out.Coverage.First, out.Coverage.Last = rfc(s.first), rfc(s.last)
	}

	perCode := map[string]int{}
	for _, h := range s.hits {
		if perCode[h.code] >= maxWebshellFinds {
			continue
		}
		perCode[h.code]++
		out.Findings = append(out.Findings, finding(h.code, h.sev,
			map[string]any{"in_dependency_dir": h.dep}, h.rel, fmt.Sprint(h.report)))
	}
	for _, code := range []string{"webshell.exec_input", "webshell.include_input", "webshell.write_input"} {
		total := 0
		for _, h := range s.hits {
			if h.code == code {
				total++
			}
		}
		if total > maxWebshellFinds {
			out.Notes = append(out.Notes, fmt.Sprintf("%s: %d matches, first %d listed in findings; see report", code, total, maxWebshellFinds))
		}
	}

	scanEv := ""
	if s.reportN > 0 {
		scanEv = lineSpec(1, s.reportN)
	}
	out.Findings = append(out.Findings, finding("webshell.scan", envelope.Info, map[string]any{
		"files_scanned":              s.filesScan,
		"files_matched":              s.filesMatch,
		"files_in_dependency_dirs":   s.filesDep,
		"matches":                    s.matches,
		"matches_in_dependency_dirs": s.matchesDep,
		"vcs_files_skipped":          s.vcs,
		"symlinks_skipped":           s.symlinks,
		"oversize_skipped":           s.oversize,
		"unsafe_archive_entries":     s.unsafe,
	}, "", scanEv))
	return out, nil
}

func scanDir(root string, s *scanState) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == ".svn" {
				n, cerr := countFiles(p)
				if cerr != nil {
					return cerr
				}
				s.vcs += n
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			s.symlinks++
			return nil
		}
		if !d.Type().IsRegular() || !isScriptName(name) {
			return nil
		}
		if s.total >= maxDecompressed {
			s.capHit = true
			return fs.SkipAll
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Size() > maxScriptBytes {
			s.oversize++
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		s.total += int64(len(data))
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		s.scanContent(filepath.ToSlash(rel), data, info.ModTime())
		return nil
	})
}

// capReader counts decompressed bytes and fails once the cap is reached.
// Skipped tar entries are read through it too, so they count.
type capReader struct {
	r io.Reader
	s *scanState
}

func (c *capReader) Read(p []byte) (int, error) {
	rem := maxDecompressed - c.s.total
	if rem <= 0 {
		c.s.capHit = true
		return 0, errDecompressedCap
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	c.s.total += int64(n)
	return n, err
}

// archiveEntry applies the name, VCS, suffix and size rules to one entry.
func archiveEntry(s *scanState, name string, size int64, mtime time.Time, open func() (io.Reader, error), counted bool) error {
	norm := strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(norm, "/") || (len(norm) > 1 && norm[1] == ':') {
		s.unsafe++
		return nil
	}
	parts := strings.Split(norm, "/")
	for _, p := range parts {
		if p == ".." {
			s.unsafe++
			return nil
		}
	}
	for _, p := range parts[:len(parts)-1] {
		if p == ".git" || p == ".svn" {
			s.vcs++
			return nil
		}
	}
	if !isScriptName(path.Base(norm)) {
		return nil
	}
	if size > maxScriptBytes {
		s.oversize++
		return nil
	}
	rc, err := open()
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(rc, maxScriptBytes+1))
	if err != nil {
		return err
	}
	if !counted {
		s.total += int64(len(data))
	}
	if len(data) > maxScriptBytes {
		s.oversize++
		return nil
	}
	s.scanContent(norm, data, mtime)
	return nil
}

func scanTarFile(p string, gz bool, s *scanState) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	var src io.Reader = f
	if gz {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		defer zr.Close()
		src = zr
	}
	tr := tar.NewReader(&capReader{r: src, s: s})
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, errDecompressedCap) {
			s.capHit = true
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		switch h.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			s.symlinks++
			continue
		case tar.TypeReg, '\x00':
		default:
			continue
		}
		if s.capHit {
			return nil
		}
		reader := tr
		err = archiveEntry(s, h.Name, h.Size, h.ModTime, func() (io.Reader, error) { return reader, nil }, true)
		if err != nil {
			if errors.Is(err, errDecompressedCap) {
				s.capHit = true
				return nil
			}
			return fmt.Errorf("tar entry: %w", err)
		}
	}
}

func scanZip(p string, s *scanState) error {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return fmt.Errorf("zip: %w", err)
	}
	defer zr.Close()
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Mode()&fs.ModeSymlink != 0 {
			s.symlinks++
			continue
		}
		if s.total >= maxDecompressed {
			s.capHit = true
			return nil
		}
		f := zf
		err := archiveEntry(s, f.Name, int64(f.UncompressedSize64), f.Modified, func() (io.Reader, error) {
			return f.Open()
		}, false)
		if err != nil {
			return fmt.Errorf("zip entry: %w", err)
		}
	}
	return nil
}
