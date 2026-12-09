// Package casestore implements docs/contracts/evidence.md: the case
// directory, append-only evidence with hashes, and the SQLite index.
package casestore

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/envelope"

	_ "modernc.org/sqlite"
)

var (
	idRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	refRe  = regexp.MustCompile(`^e:([0-9]{8}T[0-9]{6}Z-[0-9a-f]{4})/([A-Za-z0-9][A-Za-z0-9._-]{0,99})$`)
)

// ErrRefused marks conditions that map to the "refused" status.
var ErrRefused = errors.New("refused")

// ErrUsage marks conditions that map to the "usage" status.
var ErrUsage = errors.New("usage")

const pointerFile = ".irkit-case"

type Case struct {
	ID  string
	Dir string
	db  *sql.DB
}

const ddl = `
CREATE TABLE IF NOT EXISTS runs(run_id TEXT PRIMARY KEY, command TEXT, target TEXT, transport TEXT, probe TEXT,
  started_at TEXT, finished_at TEXT, status TEXT, exit_code INTEGER, dir TEXT);
CREATE TABLE IF NOT EXISTS evidence(ref TEXT PRIMARY KEY, run_id TEXT, path TEXT, sha256 TEXT, bytes INTEGER, lines INTEGER, external INTEGER);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, run_id TEXT, code TEXT, severity TEXT, fields TEXT, untrusted_text TEXT, ref TEXT, lines TEXT);
CREATE TABLE IF NOT EXISTS hosts(target TEXT PRIMARY KEY, hostname TEXT, machine_id TEXT, first_seen TEXT, last_seen TEXT);
CREATE TABLE IF NOT EXISTS iocs(id INTEGER PRIMARY KEY, type TEXT, value TEXT, note TEXT, added_at TEXT, UNIQUE(type,value));
`

// Root returns the directory that holds cases: flag, then IRKIT_ROOT, then ./irkit-cases.
func Root(flag string) string {
	if r, ok := explicitRoot(flag); ok {
		return r
	}
	return "irkit-cases"
}

func explicitRoot(flag string) (string, bool) {
	if flag != "" {
		return flag, true
	}
	if v := os.Getenv("IRKIT_ROOT"); v != "" {
		return v, true
	}
	return "", false
}

// How the current case was chosen (CLI-24).
const (
	SourceFlag    = "flag"
	SourceEnv     = "env"
	SourcePointer = "pointer"
)

// Create makes (or opens) the case directory and database. It does not touch the pointer file.
func Create(root, id string) (*Case, error) {
	if !idRe.MatchString(id) {
		return nil, fmt.Errorf("%w: case id must match %s", ErrUsage, idRe)
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(root, id)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	return Open(dir)
}

// CaseDir is where Create would put the case, as an absolute path.
func CaseDir(root, id string) (string, error) {
	if !idRe.MatchString(id) {
		return "", fmt.Errorf("%w: case id must match %s", ErrUsage, idRe)
	}
	return filepath.Abs(filepath.Join(root, id))
}

// Pointer reads the pointer file in cwd. exists is false when there is none.
// The content is whatever some program wrote there: treat it as untrusted.
func Pointer(cwd string) (target string, exists bool) {
	b, err := os.ReadFile(filepath.Join(cwd, pointerFile))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// ErrPointerTaken means another process created the pointer file first.
var ErrPointerTaken = errors.New("pointer file already exists")

// SetPointer points cwd at dir (CLI-10). Without replace it only creates the
// file and fails with ErrPointerTaken when one is already there, so two
// concurrent "case init" runs cannot both win.
func SetPointer(cwd, dir string, replace bool) error {
	path := filepath.Join(cwd, pointerFile)
	if !replace {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if os.IsExist(err) {
				return ErrPointerTaken
			}
			return err
		}
		_, werr := f.WriteString(dir + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		return werr
	}
	tmp, err := os.CreateTemp(cwd, pointerFile+".*")
	if err != nil {
		return err
	}
	_, werr := tmp.WriteString(dir + "\n")
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	if werr != nil {
		os.Remove(tmp.Name())
	}
	return werr
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// Resolve finds the current case directory and says how it was chosen
// (CLI-02, CLI-24). A case given by name is looked up under the explicit root
// (--root or IRKIT_ROOT) when there is one; otherwise next to the case that
// the pointer file names, then under the default root.
func Resolve(flag, root, cwd string) (dir, source string, err error) {
	v, source := flag, SourceFlag
	if v == "" {
		v, source = os.Getenv("IRKIT_CASE"), SourceEnv
	}
	if v != "" {
		if strings.ContainsAny(v, `/\`) {
			dir, err = filepath.Abs(v)
			return dir, source, err
		}
		if !idRe.MatchString(v) {
			return "", "", fmt.Errorf("%w: invalid case id", ErrUsage)
		}
		if r, ok := explicitRoot(root); ok {
			dir, err = filepath.Abs(filepath.Join(r, v))
			return dir, source, err
		}
		def, err := filepath.Abs(filepath.Join(cwd, "irkit-cases", v))
		if err != nil {
			return "", "", err
		}
		// The pointer's content is not echoed in the error: it is a file any program may have written.
		where := def
		if p, ok := Pointer(cwd); ok && filepath.IsAbs(p) {
			if d := filepath.Join(filepath.Dir(p), v); isDir(d) {
				return d, source, nil
			}
			where += " and next to the case selected by " + pointerFile
		}
		if isDir(def) {
			return def, source, nil
		}
		return "", "", fmt.Errorf("%w: case %s not found; looked in %s; use --root DIR or IRKIT_ROOT", ErrUsage, v, where)
	}
	p, ok := Pointer(cwd)
	if !ok || p == "" {
		return "", "", fmt.Errorf("%w: no case selected; use --case, IRKIT_CASE or run `irkit case init`", ErrUsage)
	}
	return p, SourcePointer, nil
}

func checkPerm(path string, isDir bool) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %o; evidence must not be readable by others (chmod go-rwx)", ErrRefused, filepath.Base(path), st.Mode().Perm())
	}
	return nil
}

// Open opens an existing case directory. It refuses directories that are
// accessible to other users (EVD-01).
func Open(dir string) (*Case, error) {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: case directory not found", ErrUsage)
	}
	if err := checkPerm(dir, true); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dir, "case.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout=5000;" + ddl); err != nil {
		db.Close()
		return nil, err
	}
	_ = os.Chmod(dbPath, 0o600)
	return &Case{ID: filepath.Base(dir), Dir: dir, db: db}, nil
}

func (c *Case) Close() { c.db.Close() }

// SafeTarget turns a target into a directory name.
func SafeTarget(t string) string {
	s := regexp.MustCompile(`[^A-Za-z0-9._-]`).ReplaceAllString(t, "_")
	if s == "" || s[0] == '.' {
		s = "_" + s
	}
	return s
}

// Lock takes the per-target lock (TRN-04). A lock left by a dead process is replaced.
func (c *Case) Lock(target string) (func(), error) {
	dir := filepath.Join(c.Dir, "locks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, SafeTarget(target)+".lock")
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		b, _ := os.ReadFile(path)
		pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		if pid > 0 && processAlive(pid) {
			return nil, fmt.Errorf("%w: target is in use by another irkit call (pid %d)", ErrRefused, pid)
		}
		os.Remove(path)
	}
	return nil, fmt.Errorf("%w: could not take target lock", ErrRefused)
}

type EvidenceMeta struct {
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	Lines    int64  `json:"lines"`
	External string `json:"external_path,omitempty"`
	// Original is the name the file had at its source; it is untrusted.
	Original string `json:"untrusted_original_name,omitempty"`
}

type Meta struct {
	RunID        string         `json:"run_id"`
	Command      string         `json:"command"`
	Target       string         `json:"target"`
	Transport    string         `json:"transport"`
	Probe        string         `json:"probe,omitempty"`
	ProbeVersion int            `json:"probe_version,omitempty"`
	ScriptSHA256 string         `json:"script_sha256,omitempty"`
	StartedAt    string         `json:"started_at"`
	FinishedAt   string         `json:"finished_at"`
	Status       string         `json:"status"`
	ExitCode     int            `json:"exit_code"`
	Bytes        int64          `json:"bytes"`
	Truncated    bool           `json:"truncated"`
	LandsFile    bool           `json:"transport_lands_file_on_target"`
	Evidence     []EvidenceMeta `json:"evidence"`
	Dir          string         `json:"dir"`
}

type Run struct {
	Meta
	AbsDir string
	c      *Case
}

// NewRun allocates a run id and its directory. kind is "artifacts" or "pulled".
func (c *Case) NewRun(kind, command, target, transport string) (*Run, error) {
	now := time.Now().UTC()
	var rnd [2]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	id := now.Format("20060102T150405Z") + "-" + hex.EncodeToString(rnd[:])
	rel := filepath.Join(kind, SafeTarget(target), id)
	abs := filepath.Join(c.Dir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(abs, 0o700); err != nil {
		return nil, fmt.Errorf("run id collision: %w", err) // EVD-03
	}
	return &Run{Meta: Meta{RunID: id, Command: command, Target: target, Transport: transport,
		StartedAt: now.Format(time.RFC3339), Dir: filepath.ToSlash(rel)}, AbsDir: abs, c: c}, nil
}

// Create opens a new evidence file in the run directory; it never overwrites (EVD-03).
func (r *Run) Create(name string) (*os.File, error) {
	if !nameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid evidence name %q", name)
	}
	return os.OpenFile(filepath.Join(r.AbsDir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func (r *Run) Path(name string) string { return filepath.Join(r.AbsDir, name) }

func hashFile(path string) (sum string, size, lines int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, 0, err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<16)
	var last byte = '\n'
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			size += int64(n)
			for _, b := range buf[:n] {
				if b == '\n' {
					lines++
				}
			}
			last = buf[n-1]
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", 0, 0, rerr
		}
	}
	if size > 0 && last != '\n' {
		lines++
	}
	return hex.EncodeToString(h.Sum(nil)), size, lines, nil
}

// HashFile exposes the hashing used for evidence.
func HashFile(path string) (string, int64, int64, error) { return hashFile(path) }

// Register hashes a file already written in the run directory, appends it to
// the manifest and returns its reference (EVD-04, EVD-10).
func (r *Run) Register(name, original string) (envelope.Evidence, error) {
	p := r.Path(name)
	_ = os.Chmod(p, 0o600)
	sum, size, lines, err := hashFile(p)
	if err != nil {
		return envelope.Evidence{}, err
	}
	rel := filepath.ToSlash(filepath.Join(r.Dir, name))
	mf, err := os.OpenFile(filepath.Join(r.c.Dir, "MANIFEST.sha256"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return envelope.Evidence{}, err
	}
	_, werr := fmt.Fprintf(mf, "%s  %s\n", sum, rel)
	if cerr := mf.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return envelope.Evidence{}, werr
	}
	r.Evidence = append(r.Evidence, EvidenceMeta{Name: name, SHA256: sum, Bytes: size, Lines: lines, Original: original})
	return envelope.Evidence{Ref: "e:" + r.RunID + "/" + name, SHA256: sum, Bytes: size, Lines: lines}, nil
}

// RegisterExternal pins a file outside the case by hash. `irkit show`
// re-verifies the hash before reading it, so ENV-13 holds or fails loudly.
func (r *Run) RegisterExternal(name, absPath string) (envelope.Evidence, error) {
	if !nameRe.MatchString(name) {
		return envelope.Evidence{}, fmt.Errorf("invalid evidence name")
	}
	sum, size, lines, err := hashFile(absPath)
	if err != nil {
		return envelope.Evidence{}, err
	}
	r.Evidence = append(r.Evidence, EvidenceMeta{Name: name, SHA256: sum, Bytes: size, Lines: lines, External: absPath})
	return envelope.Evidence{Ref: "e:" + r.RunID + "/" + name, SHA256: sum, Bytes: size, Lines: lines}, nil
}

// Finish writes meta.json and indexes the run (EVD-05).
func (r *Run) Finish(status string) error {
	r.Status = status
	r.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	b, err := json.MarshalIndent(r.Meta, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(r.Path("meta.json"), append(b, '\n'), 0o600); err != nil {
		return err
	}
	return r.c.indexRun(&r.Meta)
}

func (c *Case) indexRun(m *Meta) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?,?,?,?,?,?)`, m.RunID, m.Command, m.Target, m.Transport, m.Probe,
		m.StartedAt, m.FinishedAt, m.Status, m.ExitCode, m.Dir); err != nil {
		return err
	}
	for _, e := range m.Evidence {
		path := filepath.ToSlash(filepath.Join(m.Dir, e.Name))
		ext := 0
		if e.External != "" {
			path, ext = e.External, 1
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO evidence VALUES(?,?,?,?,?,?,?)`, "e:"+m.RunID+"/"+e.Name, m.RunID, path, e.SHA256, e.Bytes, e.Lines, ext); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveFindings stores the findings of a run.
func (c *Case) SaveFindings(runID string, fs []envelope.Finding) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, f := range fs {
		fj, _ := json.Marshal(f.Fields)
		ref, lines := "", ""
		if f.Evidence != nil {
			ref, lines = f.Evidence.Ref, f.Evidence.Lines
		}
		if _, err := tx.Exec(`INSERT INTO findings(run_id,code,severity,fields,untrusted_text,ref,lines) VALUES(?,?,?,?,?,?,?)`,
			runID, f.Code, f.Severity, string(fj), f.UntrustedText, ref, lines); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpsertHost records identity facts for a target. Values come from the
// target and are stored as given; callers sanitise before output.
func (c *Case) UpsertHost(target, hostname, machineID string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := c.db.Exec(`INSERT INTO hosts VALUES(?,?,?,?,?) ON CONFLICT(target) DO UPDATE SET hostname=excluded.hostname, machine_id=excluded.machine_id, last_seen=excluded.last_seen`,
		target, hostname, machineID, now, now)
	return err
}

type EvidenceInfo struct {
	Ref      string
	Path     string // absolute
	SHA256   string
	Bytes    int64
	Lines    int64
	External bool
}

// Lookup resolves an evidence reference inside this case only (EVD-11).
// For pinned external files it re-verifies the hash.
func (c *Case) Lookup(ref string) (*EvidenceInfo, error) {
	m := refRe.FindStringSubmatch(ref)
	if m == nil {
		return nil, fmt.Errorf("%w: evidence reference must look like e:<run_id>/<name>", ErrUsage)
	}
	var e EvidenceInfo
	var ext int
	err := c.db.QueryRow(`SELECT ref,path,sha256,bytes,lines,external FROM evidence WHERE ref=?`, ref).Scan(&e.Ref, &e.Path, &e.SHA256, &e.Bytes, &e.Lines, &ext)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: no such evidence in this case", ErrUsage)
	}
	if err != nil {
		return nil, err
	}
	e.External = ext == 1
	if !e.External {
		e.Path = filepath.Join(c.Dir, filepath.FromSlash(e.Path))
		return &e, nil
	}
	sum, _, _, err := hashFile(e.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: pinned file is no longer readable", ErrRefused)
	}
	if sum != e.SHA256 {
		return nil, fmt.Errorf("%w: pinned file changed since it was analysed (sha256 differs)", ErrRefused)
	}
	return &e, nil
}

type Status struct{ Hosts, Runs, Evidence, Findings, IOCs int }

func (c *Case) Status() (Status, error) {
	var s Status
	err := c.db.QueryRow(`SELECT (SELECT count(DISTINCT target) FROM runs),(SELECT count(*) FROM runs),(SELECT count(*) FROM evidence),(SELECT count(*) FROM findings),(SELECT count(*) FROM iocs)`).
		Scan(&s.Hosts, &s.Runs, &s.Evidence, &s.Findings, &s.IOCs)
	return s, err
}

// Runs lists runs, newest first, optionally for one target (CLI-12).
func (c *Case) Runs(target string) ([]map[string]any, error) {
	q := `SELECT r.run_id,r.command,r.target,r.transport,r.probe,r.started_at,r.status,
	  (SELECT count(*) FROM findings f WHERE f.run_id=r.run_id),
	  COALESCE((SELECT group_concat(ref,' ') FROM evidence e WHERE e.run_id=r.run_id),'')
	  FROM runs r`
	args := []any{}
	if target != "" {
		q += ` WHERE r.target=?`
		args = append(args, target)
	}
	rows, err := c.db.Query(q+` ORDER BY r.started_at DESC, r.run_id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, cmd, tgt, tr, probe, started, status, refs string
		var nf int
		if err := rows.Scan(&id, &cmd, &tgt, &tr, &probe, &started, &status, &nf, &refs); err != nil {
			return nil, err
		}
		row := map[string]any{"run_id": id, "command": strings.ReplaceAll(cmd, " ", "_"), "target": tgt, "transport": tr, "started_at": started, "status": status, "findings": nf}
		if probe != "" {
			row["probe"] = probe
		}
		for i, ref := range strings.Fields(refs) {
			row["evidence_"+strconv.Itoa(i+1)] = ref
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

var iocTypes = map[string]*regexp.Regexp{
	"ip":     regexp.MustCompile(`^[0-9A-Fa-f:.]{2,45}$`),
	"domain": regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+\.?$`),
	"sha256": regexp.MustCompile(`^[0-9a-fA-F]{64}$`),
	"path":   nil,
	"url":    nil,
}

// AddIOC records an indicator (CLI-18). path and url values are free text
// and are always treated as untrusted on output.
func (c *Case) AddIOC(typ, value, note string) error {
	re, ok := iocTypes[typ]
	if !ok {
		return fmt.Errorf("%w: ioc type must be one of ip, domain, sha256, path, url", ErrUsage)
	}
	if value == "" || len(value) > 2048 || (re != nil && !re.MatchString(value)) {
		return fmt.Errorf("%w: value is not a valid %s", ErrUsage, typ)
	}
	_, err := c.db.Exec(`INSERT OR IGNORE INTO iocs(type,value,note,added_at) VALUES(?,?,?,?)`, typ, value, note, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (c *Case) IOCs() ([]map[string]any, error) {
	rows, err := c.db.Query(`SELECT type,value,note,added_at FROM iocs ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var t, v, n, at string
		if err := rows.Scan(&t, &v, &n, &at); err != nil {
			return nil, err
		}
		row := map[string]any{"type": t, "added_at": at}
		ut := ""
		if t == "path" || t == "url" {
			ut = v
		} else {
			row["value"] = v
		}
		if n != "" {
			if ut != "" {
				ut += " | "
			}
			ut += "note: " + n
		}
		if ut != "" {
			row["untrusted_text"] = ut
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// Reindex rebuilds runs and evidence from the meta.json files on disk
// (EVD-22). Findings are derived data and are not rebuilt.
func (c *Case) Reindex() (int, error) {
	var metas []string
	for _, kind := range []string{"artifacts", "pulled"} {
		m, _ := filepath.Glob(filepath.Join(c.Dir, kind, "*", "*", "meta.json"))
		metas = append(metas, m...)
	}
	sort.Strings(metas)
	if _, err := c.db.Exec(`DELETE FROM runs; DELETE FROM evidence;`); err != nil {
		return 0, err
	}
	n := 0
	for _, p := range metas {
		b, err := os.ReadFile(p)
		if err != nil {
			return n, err
		}
		var m Meta
		if err := json.Unmarshal(b, &m); err != nil {
			return n, fmt.Errorf("%s: %w", p, err)
		}
		if err := c.indexRun(&m); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
