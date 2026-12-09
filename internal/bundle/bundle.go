// Package bundle reads and writes the collection bundle produced by
// `irkit collect` on a target and consumed by `irkit import`.
//
// A bundle comes from a host that may be compromised. Read treats every byte
// as untrusted: entry names come from a fixed whitelist, sizes are capped, and
// nothing is ever extracted to a path taken from the archive.
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

const (
	Schema     = "irkit.bundle/1"
	MaxEntries = 64
	MaxEntry   = 64 << 20
	MaxTotal   = 256 << 20
)

var (
	// ErrFormat: the input is not a bundle at all (usage error).
	ErrFormat = errors.New("not an irkit bundle")
	// ErrRefused: it is a bundle, but it breaks a rule and is not imported.
	ErrRefused = errors.New("bundle refused")
)

type Probe struct {
	Name         string `json:"name"`
	Version      int    `json:"version"`
	ScriptSHA256 string `json:"script_sha256"`
	RawSHA256    string `json:"raw_sha256"`
	Bytes        int64  `json:"bytes"`
	ExitCode     int    `json:"exit_code"`
	Truncated    bool   `json:"truncated"`
	TimedOut     bool   `json:"timed_out"`
	StartedAt    string `json:"started_at"`
	DurationMS   int64  `json:"duration_ms"`
}

type Manifest struct {
	Schema       string  `json:"schema"`
	IrkitVersion string  `json:"irkit_version"`
	CollectedAt  string  `json:"collected_at"`
	CollectorPID int64   `json:"collector_pid"`
	CollectorExe string  `json:"collector_exe"` // untrusted text
	Probes       []Probe `json:"probes"`
}

type Files struct{ Raw, Stderr, Script []byte }

type Bundle struct {
	Manifest Manifest
	Files    map[string]*Files // by probe name
}

func Sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Write serialises b as a gzip-compressed tar.
func Write(w io.Writer, b *Bundle) error {
	zw := gzip.NewWriter(w)
	tw := tar.NewWriter(zw)
	add := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	m, err := json.MarshalIndent(b.Manifest, "", " ")
	if err != nil {
		return err
	}
	if err := add("manifest.json", m); err != nil {
		return err
	}
	for _, p := range b.Manifest.Probes {
		f := b.Files[p.Name]
		if f == nil {
			return fmt.Errorf("no files for probe %s", p.Name)
		}
		for _, e := range []struct {
			n string
			d []byte
		}{{"raw.out", f.Raw}, {"stderr.txt", f.Stderr}, {"script.sh", f.Script}} {
			if err := add(p.Name+"/"+e.n, e.d); err != nil {
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

var (
	entryRe = regexp.MustCompile(`^([a-z0-9_]{1,48})/(raw\.out|stderr\.txt|script\.sh)$`)
	hexRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	timeRe  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	verRe   = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,40}$`)
)

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

// Read parses and validates a bundle held in memory. known reports whether a
// probe name exists in this build. On any error nothing usable is returned.
func Read(data []byte, known func(string) bool) (*Bundle, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: not gzip data", ErrFormat)
	}
	tr := tar.NewReader(zr)
	b := &Bundle{Files: map[string]*Files{}}
	var manifest []byte
	var total int64
	seen := map[string]bool{}
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if n == 0 {
				return nil, fmt.Errorf("%w: not a tar archive", ErrFormat)
			}
			return nil, refuse("damaged archive")
		}
		if n >= MaxEntries {
			return nil, refuse("more than %d entries", MaxEntries)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, refuse("entry %d is not a regular file", n+1)
		}
		m := entryRe.FindStringSubmatch(h.Name)
		if h.Name != "manifest.json" && m == nil {
			return nil, refuse("entry %d has a name outside the bundle layout", n+1)
		}
		if seen[h.Name] {
			return nil, refuse("entry %d repeats a name", n+1)
		}
		seen[h.Name] = true
		if h.Size < 0 || h.Size > MaxEntry {
			return nil, refuse("entry %d is larger than %d bytes", n+1, MaxEntry)
		}
		// Read with a hard cap of our own: the header size is not trusted.
		body, err := io.ReadAll(io.LimitReader(tr, MaxEntry+1))
		if err != nil {
			return nil, refuse("damaged archive")
		}
		if len(body) > MaxEntry {
			return nil, refuse("entry %d is larger than %d bytes", n+1, MaxEntry)
		}
		if total += int64(len(body)); total > MaxTotal {
			return nil, refuse("contents exceed %d bytes", MaxTotal)
		}
		if m == nil {
			manifest = body
			continue
		}
		if !known(m[1]) {
			return nil, refuse("entry %d belongs to a probe this irkit does not have", n+1)
		}
		f := b.Files[m[1]]
		if f == nil {
			f = &Files{}
			b.Files[m[1]] = f
		}
		switch m[2] {
		case "raw.out":
			f.Raw = body
		case "stderr.txt":
			f.Stderr = body
		case "script.sh":
			f.Script = body
		}
	}
	if manifest == nil {
		return nil, fmt.Errorf("%w: no manifest", ErrFormat)
	}
	dec := json.NewDecoder(bytes.NewReader(manifest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b.Manifest); err != nil {
		return nil, fmt.Errorf("%w: the manifest is not valid", ErrFormat)
	}
	mf := &b.Manifest
	if mf.Schema != Schema {
		return nil, fmt.Errorf("%w: unknown bundle schema", ErrFormat)
	}
	if !verRe.MatchString(mf.IrkitVersion) || !timeRe.MatchString(mf.CollectedAt) || mf.CollectorPID < 0 || mf.CollectorPID > 1<<22 ||
		len(mf.CollectorExe) > 4096 || strings.ContainsRune(mf.CollectorExe, 0) {
		return nil, refuse("the manifest has an invalid field")
	}
	if len(mf.Probes) == 0 || len(mf.Probes) > MaxEntries {
		return nil, refuse("the manifest lists no probes, or too many")
	}
	listed := map[string]bool{}
	for _, p := range mf.Probes {
		if !known(p.Name) || listed[p.Name] {
			return nil, refuse("the manifest lists an unknown or repeated probe")
		}
		listed[p.Name] = true
		if p.Version < 1 || p.Version > 1<<16 || !hexRe.MatchString(p.ScriptSHA256) || !hexRe.MatchString(p.RawSHA256) || !timeRe.MatchString(p.StartedAt) ||
			p.Bytes < 0 || p.DurationMS < 0 || p.ExitCode < -1 || p.ExitCode > 255 {
			return nil, refuse("the manifest entry for %s has an invalid field", p.Name)
		}
		f := b.Files[p.Name]
		if f == nil || !seen[p.Name+"/raw.out"] {
			return nil, refuse("the output of %s is missing", p.Name)
		}
		if Sum(f.Raw) != p.RawSHA256 {
			return nil, refuse("the output of %s does not match its recorded hash", p.Name)
		}
	}
	for name := range b.Files {
		if !listed[name] {
			return nil, refuse("files for a probe the manifest does not list")
		}
	}
	return b, nil
}
