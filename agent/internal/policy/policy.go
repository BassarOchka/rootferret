// Package policy decides which modules of the agent run on this machine.
package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"rootferret-agent/internal/config"
	"rootferret-agent/internal/deps"
	"rootferret-agent/internal/run"
)

// Modules in the order the dashboard shows them. The package inventory and its
// CVEs are not a module: they are always on.
const (
	System     = "system" // rootkits, accounts, exposed files
	Config     = "config" // changes of configuration files
	WebLogs    = "web_logs"
	Webshells  = "webshells"
	Apps       = "apps"
	Containers = "containers"
	Images     = "images"
	Antivirus  = "antivirus"
)

var All = []string{System, Config, WebLogs, Webshells, Apps, Containers, Images, Antivirus}

const (
	Auto = "auto" // on if this machine has something to look at
	On   = "on"
	Off  = "off"
)

// Policy is everything the dashboard can set: switches and the scan interval.
// It has no field for a path or a command.
type Policy struct {
	Name      string            `json:"name"`
	Modules   map[string]string `json:"modules"`
	ScanHours int               `json:"scan_hours"`
}

type Status struct {
	Module string `json:"module"`
	Mode   string `json:"mode"`
	Active bool   `json:"active"`
	Reason string `json:"reason,omitempty"` // why it doesn't run
}

// Clean drops whatever this version doesn't know.
func Clean(p Policy) Policy {
	out := Policy{Name: p.Name, Modules: map[string]string{}, ScanHours: p.ScanHours}
	for _, m := range All {
		switch v := p.Modules[m]; v {
		case On, Off:
			out.Modules[m] = v
		default:
			out.Modules[m] = Auto
		}
	}
	if out.ScanHours < 0 || out.ScanHours > 24*30 {
		out.ScanHours = 24
	}
	return out
}

func Same(a, b Policy) bool {
	if a.ScanHours != b.ScanHours {
		return false
	}
	for _, m := range All {
		if a.Modules[m] != b.Modules[m] {
			return false
		}
	}
	return true
}

// Evaluate combines the policy with agent.conf. The file can only switch
// modules off, so the owner of a server has the last word on what is read.
func Evaluate(p Policy, c *config.Config) []Status {
	var out []Status
	for _, m := range All {
		s := Status{Module: m, Mode: p.Modules[m], Active: true}
		if s.Mode == "" {
			s.Mode = Auto
		}
		switch {
		case c.ModulesOff[m]:
			s.Active, s.Reason = false, "switched off in agent.conf"
		case s.Mode == Off:
			s.Active, s.Reason = false, "switched off by the policy"
		case !supported(m):
			s.Active, s.Reason = false, "not available on this system"
		default: // switched on, it runs anyway, and the dashboard shows the reason
			s.Reason = missing(m, c)
			s.Active = s.Mode == On || s.Reason == ""
		}
		out = append(out, s)
	}
	return out
}

func supported(m string) bool {
	return runtime.GOOS == "linux" || (m != Containers && m != Images)
}

// missing says why a module set to auto has nothing to do here.
func missing(m string, c *config.Config) string {
	switch m {
	case WebLogs:
		for _, g := range c.WebLogs {
			if f, _ := filepath.Glob(g); len(f) > 0 {
				return ""
			}
		}
		return "no web server logs found"
	case Webshells:
		if !anyExists(c.WebRoots) {
			return "no web roots found"
		}
	case Apps:
		if !anyExists(c.AppPaths) {
			return "none of the app_paths exist"
		}
	case Containers:
		if !deps.HasContainers() {
			return "no containers found"
		}
	case Images:
		if !deps.HasEngine() {
			return "no Docker or Podman found"
		}
	case Antivirus:
		if runtime.GOOS == "linux" && !run.Exists("clamscan") {
			return "ClamAV is not installed"
		}
	}
	return ""
}

func anyExists(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func Active(st []Status, m string) bool {
	for _, s := range st {
		if s.Module == m {
			return s.Active
		}
	}
	return false
}

// ActiveList is for the log.
func ActiveList(st []Status) string {
	var on []string
	for _, s := range st {
		if s.Active {
			on = append(on, s.Module)
		}
	}
	return strings.Join(on, ", ")
}

func Interval(p Policy, c *config.Config) time.Duration {
	if c.ScanIntervalSet {
		return c.ScanInterval
	}
	return time.Duration(p.ScanHours) * time.Hour
}
