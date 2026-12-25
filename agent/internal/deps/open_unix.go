//go:build !windows

package deps

import "syscall"

const nonblock = syscall.O_NONBLOCK
