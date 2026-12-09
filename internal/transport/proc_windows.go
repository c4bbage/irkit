//go:build windows

package transport

import "os/exec"

func setProcGroup(cmd *exec.Cmd) {}
