//go:build !windows

package transport

import (
	"os/exec"
	"syscall"
)

// setProcGroup makes cancellation kill the whole process group, so a probe's
// children do not outlive a timeout.
func setProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
