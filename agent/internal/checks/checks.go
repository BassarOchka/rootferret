// Package checks runs cheap security heuristics. Findings are leads to
// investigate, not proof of compromise.
//
// Hard rule: report WHERE a problem is, never secret VALUES. No password
// hash, key or file body is ever sent to the dashboard.
package checks

import (
	"fmt"
	"runtime"
	"strings"
)

type Severity string

const (
	Info Severity = "info"
	Warn Severity = "warn"
	Crit Severity = "crit"
)

type Finding struct {
	Check    string   `json:"check"`
	Category string   `json:"category"` // rootkit | malware | sqli | accounts | exposure
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
	Paths    []string `json:"paths"`  // what exactly was found
	Verify   []string `json:"verify"` // read-only commands to check it by hand
}

const maxPaths = 50

func newFinding(category, check string, sev Severity, detail string, paths []string, verify ...string) Finding {
	if len(paths) > maxPaths {
		detail += fmt.Sprintf(" (first %d of %d shown)", maxPaths, len(paths))
		paths = paths[:maxPaths]
	}
	if paths == nil {
		paths = []string{}
	}
	if verify == nil {
		verify = []string{}
	}
	return Finding{check, category, sev, detail, paths, verify}
}

// q shell-quotes a path, so a hostile file name can't turn a copy-pasted
// verify command into something else.
func q(p string) string { return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'" }

func each(paths []string, format string) []string {
	var out []string
	for i, p := range paths {
		if i == 5 {
			break
		}
		out = append(out, fmt.Sprintf(format, q(p)))
	}
	return out
}

// Fast runs on every cycle.
func Fast(pkgManager string) []Finding {
	if runtime.GOOS == "windows" {
		return windowsChecks()
	}
	return []Finding{
		hiddenProcesses(), ldPreload(), kernelTaint(), iocModules(), iocPaths(), promiscInterfaces(),
		unpackagedSUID(pkgManager), worldWritablePath(), tempProcesses(),
		duplicateUIDZero("/etc/passwd"), emptyPasswords("/etc/shadow"), sshdConfig(), exposedSecrets(),
	}
}
