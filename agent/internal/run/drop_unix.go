//go:build !windows

package run

import (
	"os/exec"
	"syscall"
)

func dropRoot(c *exec.Cmd) {
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: Nobody, Gid: Nobody}}
}
