package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

type pluginT struct {
	name string
	path string
	caps pluginCaps
}

type pluginCaps struct {
	Protocol       int  `json:"protocol"`
	Exec           bool `json:"exec"`
	Pull           bool `json:"pull"`
	MaxScriptBytes int  `json:"max_script_bytes"`
	LandsFile      bool `json:"lands_file_on_target"`
}

// findPlugin looks for irkit-transport-<name>. When IRKIT_PLUGIN_DIR is set
// it is the only place searched, so tests never touch PATH or the home directory.
func findPlugin(name string) (string, error) {
	exe := "irkit-transport-" + name
	if dir := os.Getenv("IRKIT_PLUGIN_DIR"); dir != "" {
		p := filepath.Join(dir, exe)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
		return "", fmt.Errorf("%w: transport plugin %q not found in IRKIT_PLUGIN_DIR", ErrUsage, name)
	}
	if p, err := exec.LookPath(exe); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, ".irkit", "plugins", exe)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: transport plugin %q not found (looked for %s in PATH and ~/.irkit/plugins)", ErrUsage, name, exe)
}

func loadPlugin(name string) (Transport, error) {
	path, err := findPlugin(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "capabilities").Output()
	if err != nil {
		return nil, fmt.Errorf("%w: plugin %q did not answer `capabilities`", ErrTransport, name)
	}
	var c pluginCaps
	if len(out) > 4096 || json.Unmarshal(out, &c) != nil || c.Protocol != 1 {
		return nil, fmt.Errorf("%w: plugin %q returned an unsupported capabilities document (need protocol 1)", ErrTransport, name)
	}
	return &pluginT{name: name, path: path, caps: c}, nil
}

func (p *pluginT) Name() string    { return p.name }
func (p *pluginT) LandsFile() bool { return p.caps.LandsFile }
func (p *pluginT) MaxScript() int  { return p.caps.MaxScriptBytes }

func pluginFailure(code int) error {
	switch code {
	case 0:
		return nil
	case 6:
		return fmt.Errorf("%w: the transport plugin reported a lockout or authentication failure", ErrDoNotRetry)
	}
	return fmt.Errorf("%w: the transport plugin exited with code %d", ErrTransport, code)
}

func (p *pluginT) Exec(ctx context.Context, target string, script []byte, out, errOut io.Writer, opt ExecOptions) (ExecResult, error) {
	if !p.caps.Exec {
		return ExecResult{}, fmt.Errorf("%w: plugin %q cannot execute scripts", ErrUsage, p.name)
	}
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultMaxBytes
	}
	argv := []string{p.path, "exec", "--target", target, "--timeout", strconv.Itoa(int(opt.Timeout.Seconds())), "--max-bytes", strconv.FormatInt(opt.MaxBytes, 10)}
	// The plugin gets a grace period on top of the remote timeout it was told about.
	res, _, err := run(ctx, argv, os.Environ(), script, out, errOut, ExecOptions{Timeout: opt.Timeout + 15*time.Second, MaxBytes: opt.MaxBytes})
	if err != nil {
		return res, err
	}
	if !res.Truncated && !res.TimedOut {
		if ferr := pluginFailure(res.ExitCode); ferr != nil {
			return res, ferr
		}
	}
	return res, nil
}

func (p *pluginT) Pull(ctx context.Context, target, remote, local string, errOut io.Writer) error {
	if !p.caps.Pull {
		return fmt.Errorf("%w: plugin %q cannot pull files", ErrUsage, p.name)
	}
	argv := []string{p.path, "pull", "--target", target, "--remote", remote, "--local", local}
	res, _, err := run(ctx, argv, os.Environ(), nil, io.Discard, errOut, ExecOptions{Timeout: 30 * time.Minute, MaxBytes: 1 << 20})
	if err != nil {
		return err
	}
	if res.TimedOut {
		return fmt.Errorf("%w: plugin pull timed out", ErrTransport)
	}
	return pluginFailure(res.ExitCode)
}
