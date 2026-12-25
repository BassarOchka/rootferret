//go:build !windows

package checks

import "syscall"

func pidExists(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

const nonblock = syscall.O_NONBLOCK
