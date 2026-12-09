package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/c4bbage/irkit/internal/bundle"
	"github.com/c4bbage/irkit/internal/casestore"
	"github.com/c4bbage/irkit/internal/envelope"
	"github.com/c4bbage/irkit/internal/guard"
	"github.com/c4bbage/irkit/internal/probe"
	"github.com/c4bbage/irkit/internal/summarize"
	"github.com/c4bbage/irkit/internal/transport"
)

// DefaultCollectDir is a memory-backed file system: collecting there does not
// write to the target's disks (SAF-25). It is a variable so tests can point it elsewhere.
var DefaultCollectDir = "/dev/shm"

const defaultCollectProbes = "triage,persistence,integrity,web,container"

// BundleNote is attached to every import result (SAF-25).
// It is a prefix: the statements that must survive a small budget (hash not
// checked, what was left out, limits of the cross-checks) are appended to the
// same note, because only the first notes are kept when the output is cut.
const BundleNote = "collected by irkit placed on the target (it wrote one bundle file there); in-bundle hashes come from the target"

// collectExec runs one probe script on this machine. Tests replace it: a test
// must never run a real probe on the machine it runs on.
var collectExec = func(script []byte, out, errw io.Writer, eo transport.ExecOptions) (transport.ExecResult, error) {
	t, err := transport.Get("local")
	if err != nil {
		return transport.ExecResult{}, err
	}
	return t.Exec(context.Background(), "local", script, out, errw, eo)
}

var probeListRe = regexp.MustCompile(`^[a-z0-9_]{1,48}(,[a-z0-9_]{1,48}){0,15}$`)

// collect runs probes on this machine and writes exactly one file: the bundle.
func (a *app) collect() *envelope.Result {
	r := envelope.New("collect")
	list := a.p.get("probes")
	if list == "" {
		list = defaultCollectProbes
	}
	if !probeListRe.MatchString(list) {
		return r.Fail(envelope.StatusUsage, "--probes must be a comma-separated list of probe names")
	}
	eo, err := a.execOptions()
	if err != nil {
		return r.Fail(envelope.StatusUsage, err.Error())
	}
	if eo.MaxBytes > bundle.MaxEntry {
		return r.Fail(envelope.StatusUsage, fmt.Sprintf("--max-bytes may be at most %d for collect", bundle.MaxEntry))
	}
	type job struct {
		p      *probe.Probe
		script []byte
	}
	var jobs []job
	seen := map[string]bool{}
	for _, name := range strings.Split(list, ",") {
		p, err := probe.Get(name)
		if err != nil {
			return fail(r, err)
		}
		if seen[name] {
			return r.Fail(envelope.StatusUsage, "--probes repeats a name")
		}
		seen[name] = true
		script, err := p.Build(nil)
		if err != nil {
			return r.Fail(envelope.StatusUsage, fmt.Sprintf("probe %s needs arguments and cannot be collected", p.Name))
		}
		jobs = append(jobs, job{p, script})
	}
	// Decide where the one file goes before running anything.
	dir, explicit := a.p.get("out"), a.p.has("out")
	if !explicit {
		dir = DefaultCollectDir
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(a.cwd, dir)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		if explicit {
			return r.Fail(envelope.StatusUsage, "--out is not an existing directory")
		}
		return r.Fail(envelope.StatusUsage, DefaultCollectDir+" is not available; irkit does not pick a disk location by itself, name one with --out")
	}
	exe, _ := os.Executable()
	b := &bundle.Bundle{
		Manifest: bundle.Manifest{Schema: bundle.Schema, IrkitVersion: Version, CollectedAt: time.Now().UTC().Format(time.RFC3339),
			CollectorPID: int64(os.Getpid()), CollectorExe: exe},
		Files: map[string]*bundle.Files{},
	}
	for _, j := range jobs {
		var raw, errb bytes.Buffer
		start := time.Now()
		res, execErr := collectExec(j.script, &raw, &limitedBuffer{b: &errb, n: 64 << 10}, eo)
		row := map[string]any{"probe": j.p.Name, "bytes": int64(raw.Len())}
		sub := envelope.New("collect")
		if execErr != nil {
			row["status"] = envelope.StatusPartial
			r.Fail(envelope.StatusPartial, fmt.Sprintf("probe %s could not be run", j.p.Name))
		} else {
			parsed, _ := probe.Parse(bytes.NewReader(raw.Bytes()))
			sub.DataQuality.SectionsExpected = len(j.p.Sections)
			assess(sub, j.p, parsed, res.TimedOut, res.Truncated)
			row["status"], row["sections_seen"], row["sections_expected"] = sub.Status, sub.DataQuality.SectionsSeen, sub.DataQuality.SectionsExpected
			if sub.Status != envelope.StatusOK {
				r.Fail(envelope.StatusPartial, fmt.Sprintf("probe %s is incomplete", j.p.Name))
			}
		}
		r.Rows = append(r.Rows, row)
		b.Manifest.Probes = append(b.Manifest.Probes, bundle.Probe{Name: j.p.Name, Version: j.p.Version, ScriptSHA256: bundle.Sum(j.script), RawSHA256: bundle.Sum(raw.Bytes()),
			Bytes: int64(raw.Len()), ExitCode: res.ExitCode, Truncated: res.Truncated, TimedOut: res.TimedOut,
			StartedAt: start.UTC().Format(time.RFC3339), DurationMS: time.Since(start).Milliseconds()})
		b.Files[j.p.Name] = &bundle.Files{Raw: raw.Bytes(), Stderr: errb.Bytes(), Script: j.script}
	}
	var out bytes.Buffer
	if err := bundle.Write(&out, b); err != nil {
		return fail(r, err)
	}
	rnd := make([]byte, 4)
	rand.Read(rnd)
	name := fmt.Sprintf("irkit-collect-%s-%s.tar.gz", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(rnd))
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return r.Fail(envelope.StatusInternal, "could not create the bundle file in the output directory")
	}
	_, werr := f.Write(out.Bytes())
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(path)
		return r.Fail(envelope.StatusInternal, "could not write the bundle file; nothing was left behind")
	}
	sum := bundle.Sum(out.Bytes())
	r.Rows = append(r.Rows, map[string]any{"bundle": name, "sha256": sum, "bytes": int64(out.Len())})
	// The hash and path go first among the notes: rows are dropped before notes when the output is cut.
	r.DataQuality.Notes = append([]string{fmt.Sprintf("bundle sha256=%s written to %s", sum, guard.StripControl(path))}, r.DataQuality.Notes...)
	r.Note("copy the bundle off this host, then remove it and the irkit binary; import with: irkit import <bundle> --sha256 <sha256 above>")
	if explicit {
		r.Note("--out was given: if that directory is on disk, this run wrote to the target's disk")
	}
	return r
}

type limitedBuffer struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

var sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// importBundle validates a bundle completely before the case is touched.
func (a *app) importBundle(c *casestore.Case, r *envelope.Result, path string) *envelope.Result {
	want := a.p.get("sha256")
	if a.p.has("sha256") && !sha256Re.MatchString(want) {
		return r.Fail(envelope.StatusUsage, "--sha256 must be 64 hexadecimal characters")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(a.cwd, path)
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return r.Fail(envelope.StatusUsage, "the bundle path does not exist or is not a regular file")
	}
	if st.Size() > bundle.MaxTotal {
		return r.Fail(envelope.StatusRefused, "the bundle file is larger than irkit accepts")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return r.Fail(envelope.StatusUsage, "the bundle could not be read")
	}
	sum := bundle.Sum(data)
	if want != "" && !strings.EqualFold(want, sum) {
		return r.Fail(envelope.StatusRefused, "the bundle does not match --sha256; it changed after it was collected, or the wrong file was given")
	}
	b, err := bundle.Read(data, func(n string) bool { _, e := probe.Get(n); return e == nil })
	if err != nil {
		status := envelope.StatusRefused
		if errors.Is(err, bundle.ErrFormat) {
			status = envelope.StatusUsage
		}
		msg := strings.TrimPrefix(strings.TrimPrefix(err.Error(), bundle.ErrRefused.Error()+": "), bundle.ErrFormat.Error()+": ")
		return r.Fail(status, "bundle not imported: "+guard.StripControl(msg))
	}

	target := "bundle-" + sum[:12]
	r.Target = target
	// Importing the same bundle again writes nothing: the stored runs are read
	// and the result is produced again (for example with a larger --budget).
	stored := map[string]string{} // probe name ("" for the bundle itself) -> run id
	if prev, _ := c.Runs(target); len(prev) > 0 {
		for _, row := range prev {
			id, _ := row["run_id"].(string)
			name, _ := row["probe"].(string)
			stored[name] = id
		}
	}
	again := len(stored) > 0
	evidenceOf := func(ref string) (envelope.Evidence, error) {
		info, err := c.Lookup(ref)
		if err != nil {
			return envelope.Evidence{}, err
		}
		return envelope.Evidence{Ref: info.Ref, SHA256: info.SHA256, Bytes: info.Bytes, Lines: info.Lines}, nil
	}
	var keep *casestore.Run
	if again {
		bev, err := evidenceOf("e:" + stored[""] + "/bundle.tar.gz")
		if err != nil || bev.SHA256 != sum {
			return r.Fail(envelope.StatusRefused, "a bundle with this hash is recorded in the case but its stored copy cannot be read back")
		}
		r.RunID = stored[""]
		r.Evidence = append(r.Evidence, bev)
	} else {
		keep, err = c.NewRun("pulled", r.Command, target, "bundle")
		if err != nil {
			return fail(r, err)
		}
		r.RunID, r.StartedAt = keep.RunID, keep.StartedAt
		if err := writeNew(keep, "bundle.tar.gz", data); err != nil {
			return fail(r, err)
		}
		bev, err := keep.Register("bundle.tar.gz", "")
		if err != nil {
			return fail(r, err)
		}
		keep.LandsFile = true
		r.Evidence = append(r.Evidence, bev)
	}
	var must []string // folded into the bundle note
	if want == "" {
		must = append(must, "bundle hash NOT checked (no --sha256)")
	}
	var later []string
	excluded, excludedPID := 0, int64(0)
	var left []envelope.Finding // caused by the collector itself
	var sources []string        // probe each kept finding came from
	mf := b.Manifest
	for _, pe := range mf.Probes {
		p, _ := probe.Get(pe.Name)
		f := b.Files[pe.Name]
		var run *casestore.Run
		var raw envelope.Evidence
		var runID string
		if again {
			runID = stored[p.Name]
			var err error
			if raw, err = evidenceOf("e:" + runID + "/raw.out"); err != nil || raw.SHA256 != pe.RawSHA256 {
				return r.Fail(envelope.StatusRefused, "the stored output of "+p.Name+" does not match this bundle")
			}
		} else {
			var err error
			if run, err = c.NewRun("artifacts", r.Command, target, "bundle"); err != nil {
				return fail(r, err)
			}
			runID = run.RunID
			for name, body := range map[string][]byte{"raw.out": f.Raw, "stderr.txt": f.Stderr, "script.sh": f.Script} {
				if err := writeNew(run, name, body); err != nil {
					return fail(r, err)
				}
			}
			run.Probe, run.ProbeVersion, run.ScriptSHA256, run.LandsFile = p.Name, pe.Version, pe.ScriptSHA256, true
			run.ExitCode, run.Bytes, run.Truncated = pe.ExitCode, pe.Bytes, pe.Truncated || pe.TimedOut
			run.Register("script.sh", "")
			run.Register("stderr.txt", "")
			if raw, err = run.Register("raw.out", ""); err != nil {
				return fail(r, err)
			}
		}
		r.Evidence = append(r.Evidence, raw)
		if local, berr := p.Build(nil); berr != nil || pe.Version != p.Version || bundle.Sum(local) != pe.ScriptSHA256 {
			later = append(later, fmt.Sprintf("probe %s was collected by a different irkit build; its output is read with this build's rules", p.Name))
		}
		parsed, err := probe.Parse(bytes.NewReader(f.Raw))
		if err != nil {
			return fail(r, err)
		}
		sub := envelope.New(r.Command)
		sub.DataQuality.SectionsExpected = len(p.Sections)
		assess(sub, p, parsed, pe.TimedOut, pe.Truncated)
		r.DataQuality.SectionsExpected += sub.DataQuality.SectionsExpected
		r.DataQuality.SectionsSeen += sub.DataQuality.SectionsSeen
		r.DataQuality.SectionsSkipped = append(r.DataQuality.SectionsSkipped, sub.DataQuality.SectionsSkipped...)
		if sub.Status != envelope.StatusOK {
			r.Status = envelope.StatusPartial
			r.DataQuality.Complete = false
			r.DataQuality.Truncated = r.DataQuality.Truncated || sub.DataQuality.Truncated
			for _, n := range sub.DataQuality.Notes {
				later = append(later, p.Name+": "+n)
			}
		}
		res := summarize.Probe(parsed, raw.Ref)
		must = append(must, res.Notes...)
		var kept []envelope.Finding
		for _, fd := range res.Findings {
			if isCollector(fd, mf.CollectorPID, mf.CollectorExe) {
				left = append(left, fd)
				if p, ok := fd.Fields["pid"].(int64); ok {
					excludedPID = p
				}
				continue
			}
			kept = append(kept, fd)
			sources = append(sources, p.Name)
		}
		for _, code := range sortedKeys(res.Dropped) {
			later = append(later, fmt.Sprintf("%s: %d more %s findings were not listed (per-code cap); see the evidence file", p.Name, res.Dropped[code], code))
		}
		r.Findings = append(r.Findings, kept...)
		if !again {
			if err := c.SaveFindings(runID, kept); err != nil {
				a.diag("irkit: could not index findings: " + err.Error())
			}
			if res.Hostname != "" || res.MachineID != "" {
				c.UpsertHost(target, res.Hostname, res.MachineID)
			}
		}
		r.Rows = append(r.Rows, map[string]any{"probe": p.Name, "run_id": runID, "status": sub.Status, "collected_at": pe.StartedAt,
			"sections_seen": sub.DataQuality.SectionsSeen, "sections_expected": sub.DataQuality.SectionsExpected})
		if !again {
			if err := run.Finish(sub.Status); err != nil {
				return fail(r, err)
			}
		}
	}
	if again {
		later = append(later, "this bundle was already in the case; nothing was written, the stored runs are shown again")
	}
	// Two probes that share a section report the same thing twice; show it once (ENV-22).
	// The left-out count uses the same merged view, so it matches what the reader sees.
	r.Findings = envelope.Merge(r.Findings, sources)
	excluded = len(envelope.Merge(left, nil))
	if excluded > 0 {
		must = append(must, fmt.Sprintf("%d findings caused by the collector itself (pid %d and its binary) left out, raw output keeps them", excluded, excludedPID))
	}
	second := BundleNote
	if len(must) > 0 {
		second += " | " + strings.Join(must, " | ")
	}
	r.DataQuality.Notes = append(append([]string{TrustNote, second}, later...), r.DataQuality.Notes...)
	shown := 0
	for _, fd := range r.Findings {
		if fd.Severity != envelope.Info && fd.Evidence != nil && fd.Evidence.Lines != "" && shown < 4 {
			r.Next = append(r.Next, fmt.Sprintf("irkit show %s --lines %s", fd.Evidence.Ref, fd.Evidence.Lines))
			shown++
		}
	}
	if !again {
		if err := keep.Finish(r.Status); err != nil {
			return fail(r, err)
		}
	}
	return r
}

// isCollector matches only the exact pid and path recorded in the bundle.
// Process findings carry "exe | cmdline"; everything else must be the path
// itself, so a finding that lists several paths is never dropped.
func isCollector(f envelope.Finding, pid int64, exe string) bool {
	if p, ok := f.Fields["pid"].(int64); ok && pid > 0 && p == pid {
		return true
	}
	if exe == "" {
		return false
	}
	if strings.HasPrefix(f.Code, "proc.") {
		return f.UntrustedText == exe || strings.HasPrefix(f.UntrustedText, exe+" | ")
	}
	return f.UntrustedText == exe
}

func writeNew(run *casestore.Run, name string, data []byte) error {
	f, err := run.Create(name)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
