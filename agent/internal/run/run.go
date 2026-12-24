// Package run executes read-only helper commands with a hard timeout, so a
// hung subprocess can never wedge the agent.
package run

import (
	"context"
	"os"
	"os/exec"
	"time"
)

// Cmd returns stdout, the exit code (-1 if it never ran) and any error.
func Cmd(timeout time.Duration, name string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), "LC_ALL=C") // stable, parseable output
	c.WaitDelay = 2 * time.Second
	out, err := c.Output()
	code := -1
	if c.ProcessState != nil {
		code = c.ProcessState.ExitCode()
	}
	return string(out), code, err
}

func Exists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// PowerShell runs a script and forces UTF-8 output (the console default is an
// OEM code page, which mangles non-English Windows).
func PowerShell(timeout time.Duration, script string) (string, error) {
	out, _, err := Cmd(timeout, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; "+script)
	return out, err
}
