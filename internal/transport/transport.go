// Package transport implements docs/contracts/transport.md: run a script on
// a target and pull a file from it. It never retries and never sees credentials.
package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	// ErrTransport: connection or execution failed (exit code 3).
	ErrTransport = errors.New("transport error")
	// ErrDoNotRetry: the transport reported a lockout or an authentication failure (exit code 6).
	ErrDoNotRetry = errors.New("do not retry")
	// ErrUsage: invalid target, path or transport name.
	ErrUsage = errors.New("usage")
)

const (
	DefaultTimeout  = 120 * time.Second
	DefaultMaxBytes = 4 << 20
	// RemoteShell is how every transport starts the probe (PRB-10).
	RemoteShell = "LC_ALL=C HISTFILE=/dev/null sh -s"
)

type ExecOptions struct {
	Timeout  time.Duration
	MaxBytes int64
}

type ExecResult struct {
	ExitCode  int
	Bytes     int64
	Truncated bool // output cap reached
	TimedOut  bool
}

type Transport interface {
	Name() string
	// LandsFile reports whether running a script leaves a file on the target, even briefly (TRN-32).
	LandsFile() bool
	// MaxScript is the largest script accepted, 0 for no limit (TRN-31).
	MaxScript() int
	Exec(ctx context.Context, target string, script []byte, out, errOut io.Writer, opt ExecOptions) (ExecResult, error)
	Pull(ctx context.Context, target, remote, local string, errOut io.Writer) error
}

var (
	targetRe = regexp.MustCompile(`^[A-Za-z0-9\[][A-Za-z0-9@._:\[\]-]{0,252}$`)
	pluginRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// ValidTarget enforces CLI-30. A leading "-" is rejected so a target can
// never be read as an option by ssh or a plugin.
func ValidTarget(t string) bool { return targetRe.MatchString(t) }

// ValidRemotePath: absolute, no control characters, cannot be an option.
func ValidRemotePath(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > 4096 {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Get returns the transport for name (CLI-31).
func Get(name string) (Transport, error) {
	switch name {
	case "":
		return nil, fmt.Errorf("%w: --via is required (local, ssh or a plugin name)", ErrUsage)
	case "local":
		return localT{}, nil
	case "ssh":
		return sshT{}, nil
	}
	if !pluginRe.MatchString(name) {
		return nil, fmt.Errorf("%w: invalid transport name", ErrUsage)
	}
	return loadPlugin(name)
}

// capWriter forwards at most max bytes and cancels the command when the cap is hit (TRN-03).
type capWriter struct {
	w      io.Writer
	max    int64
	n      int64
	hit    bool
	cancel context.CancelFunc
	mu     sync.Mutex
}

func (c *capWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hit {
		return len(p), nil
	}
	room := c.max - c.n
	if int64(len(p)) > room {
		if room > 0 {
			c.w.Write(p[:room])
			c.n += room
		}
		c.hit = true
		c.cancel()
		return len(p), nil
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// tailWriter keeps the last bytes written, for classifying a failure.
type tailWriter struct {
	w   io.Writer
	buf []byte
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 4096 {
		t.buf = t.buf[len(t.buf)-4096:]
	}
	return t.w.Write(p)
}

// run executes argv with the script on stdin, applying the time and byte limits.
func run(ctx context.Context, argv []string, env []string, script []byte, out, errOut io.Writer, opt ExecOptions) (ExecResult, []byte, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultMaxBytes
	}
	tctx, cancelT := context.WithTimeout(ctx, opt.Timeout)
	defer cancelT()
	cctx, cancel := context.WithCancel(tctx)
	defer cancel()
	cw := &capWriter{w: out, max: opt.MaxBytes, cancel: cancel}
	tw := &tailWriter{w: errOut}
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(script)
	cmd.Stdout = cw
	cmd.Stderr = tw
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second
	setProcGroup(cmd)
	err := cmd.Run()
	res := ExecResult{Bytes: cw.n, Truncated: cw.hit, TimedOut: tctx.Err() == context.DeadlineExceeded && !cw.hit}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	} else {
		res.ExitCode = -1
	}
	if res.Truncated || res.TimedOut {
		return res, tw.buf, nil // partial output is reported by the caller, not as a transport error
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return res, tw.buf, fmt.Errorf("%w: cannot start %s", ErrTransport, argv[0])
	}
	return res, tw.buf, nil
}

// --- local ---

type localT struct{}

func (localT) Name() string    { return "local" }
func (localT) LandsFile() bool { return false }
func (localT) MaxScript() int  { return 0 }

func (localT) Exec(ctx context.Context, target string, script []byte, out, errOut io.Writer, opt ExecOptions) (ExecResult, error) {
	if target != "local" {
		return ExecResult{}, fmt.Errorf("%w: the local transport only accepts the target \"local\"", ErrUsage)
	}
	env := append(os.Environ(), "LC_ALL=C", "HISTFILE=/dev/null")
	res, _, err := run(ctx, []string{"sh", "-s"}, env, script, out, errOut, opt)
	return res, err
}

func (localT) Pull(ctx context.Context, target, remote, local string, errOut io.Writer) error {
	if target != "local" {
		return fmt.Errorf("%w: the local transport only accepts the target \"local\"", ErrUsage)
	}
	st, err := os.Stat(remote)
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("%w: source is not a readable regular file", ErrTransport)
	}
	in, err := os.Open(remote)
	if err != nil {
		return fmt.Errorf("%w: cannot open source", ErrTransport)
	}
	defer in.Close()
	dst, err := os.OpenFile(local, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, in); err != nil {
		dst.Close()
		return fmt.Errorf("%w: copy failed", ErrTransport)
	}
	return dst.Close()
}

// --- ssh ---

type sshT struct{}

func (sshT) Name() string    { return "ssh" }
func (sshT) LandsFile() bool { return false }
func (sshT) MaxScript() int  { return 0 }

// splitTarget parses [user@]host[:port], with [v6]:port for IPv6.
func splitTarget(t string) (userHost, host, port string, err error) {
	user := ""
	rest := t
	if i := strings.LastIndex(t, "@"); i >= 0 {
		user, rest = t[:i+1], t[i+1:]
	}
	switch {
	case strings.HasPrefix(rest, "["):
		j := strings.Index(rest, "]")
		if j < 0 {
			return "", "", "", fmt.Errorf("%w: unbalanced [ in target", ErrUsage)
		}
		host = rest[1:j]
		if tail := rest[j+1:]; strings.HasPrefix(tail, ":") {
			port = tail[1:]
		} else if tail != "" {
			return "", "", "", fmt.Errorf("%w: invalid target", ErrUsage)
		}
	case strings.Count(rest, ":") == 1:
		i := strings.Index(rest, ":")
		host, port = rest[:i], rest[i+1:]
	default:
		host = rest // plain host, or bare IPv6
	}
	if host == "" || strings.HasPrefix(host, "-") || (port != "" && !regexp.MustCompile(`^[0-9]{1,5}$`).MatchString(port)) {
		return "", "", "", fmt.Errorf("%w: invalid target", ErrUsage)
	}
	return user + host, host, port, nil
}

func bin(env, def string) string {
	if v := os.Getenv(env); v != "" {
		return v
	}
	return def
}

func sshFailure(res ExecResult, tail []byte) error {
	if res.ExitCode != 255 {
		return nil
	}
	s := string(tail)
	for _, m := range []string{"Permission denied", "Too many authentication failures", "Authentication failed", "account is locked"} {
		if strings.Contains(s, m) {
			return fmt.Errorf("%w: ssh authentication failed", ErrDoNotRetry)
		}
	}
	return fmt.Errorf("%w: ssh could not connect or the session was lost", ErrTransport)
}

func (sshT) Exec(ctx context.Context, target string, script []byte, out, errOut io.Writer, opt ExecOptions) (ExecResult, error) {
	uh, _, port, err := splitTarget(target)
	if err != nil {
		return ExecResult{}, err
	}
	argv := []string{bin("IRKIT_SSH", "ssh"), "-o", "BatchMode=yes", "-T"}
	if port != "" {
		argv = append(argv, "-p", port)
	}
	argv = append(argv, "--", uh, RemoteShell)
	res, tail, err := run(ctx, argv, os.Environ(), script, out, errOut, opt)
	if err != nil {
		return res, err
	}
	if !res.Truncated && !res.TimedOut {
		if ferr := sshFailure(res, tail); ferr != nil {
			return res, ferr
		}
	}
	return res, nil
}

func (sshT) Pull(ctx context.Context, target, remote, local string, errOut io.Writer) error {
	uh, host, port, err := splitTarget(target)
	if err != nil {
		return err
	}
	if strings.Contains(host, ":") { // IPv6 needs brackets in the sftp source form
		uh = strings.TrimSuffix(uh, host) + "[" + host + "]"
	}
	argv := []string{bin("IRKIT_SFTP", "sftp"), "-q", "-o", "BatchMode=yes"}
	if port != "" {
		argv = append(argv, "-P", port)
	}
	argv = append(argv, "--", uh+":"+remote, local)
	res, tail, err := run(ctx, argv, os.Environ(), nil, io.Discard, errOut, ExecOptions{Timeout: 30 * time.Minute, MaxBytes: 1 << 20})
	if err != nil {
		return err
	}
	if ferr := sshFailure(res, tail); ferr != nil {
		return ferr
	}
	if res.ExitCode != 0 || res.TimedOut {
		return fmt.Errorf("%w: sftp failed", ErrTransport)
	}
	return nil
}
