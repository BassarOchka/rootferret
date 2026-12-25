// Package config loads the agent's settings: "key = value" lines in
// agent.conf, plus the secret token from agent.env in the same directory.
package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ServerURL        string
	EnrollToken      string
	Interval         time.Duration
	InsecureTLS      bool
	HostnameOverride string

	ScanInterval    time.Duration // cadence of the slow scan; 0 disables it
	ScanIntervalSet bool          // set here, so the policy doesn't change it
	LocalPolicy     bool          // ignore the policy of the dashboard
	ModulesOff      map[string]bool
	ScanPaths       []string
	AppPaths        []string // searched for application dependencies
	WebRoots        []string // searched for webshells
	WebLogs         []string // globs of access logs searched for SQL injection
	WatchFiles      []string // extra globs for config-change detection
}

func DefaultPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "rootferret", "agent.conf")
	}
	return "/etc/rootferret/agent.conf"
}

func defaults() *Config {
	c := &Config{Interval: 5 * time.Minute, ScanInterval: 24 * time.Hour, ModulesOff: map[string]bool{}}
	if runtime.GOOS == "windows" {
		c.AppPaths = []string{`C:\inetpub`}
		c.WebRoots = []string{`C:\inetpub\wwwroot`}
		c.WebLogs = []string{`C:\inetpub\logs\LogFiles\W3SVC*\*.log`}
		return c
	}
	c.ScanPaths = []string{"/tmp", "/var/tmp", "/dev/shm", "/var/www", "/srv", "/home", "/root", "/usr/local/bin"}
	c.AppPaths = []string{"/opt", "/srv", "/var/www", "/app", "/home", "/root", "/usr/local"}
	c.WebRoots = []string{"/var/www", "/srv", "/usr/share/nginx/html"}
	c.WebLogs = []string{
		"/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log",
		"/var/log/httpd/*access*log", "/var/log/caddy/*.log",
	}
	return c
}

func list(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func readPairs(path string, fn func(k, v string)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			fn(strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`))
		}
	}
}

func (c *Config) setEnv(k, v string) {
	if v == "" {
		return
	}
	switch k {
	case "ROOTFERRET_SERVER_URL":
		c.ServerURL = v
	case "ROOTFERRET_ENROLL_TOKEN":
		c.EnrollToken = v
	case "ROOTFERRET_INSECURE_TLS":
		c.InsecureTLS = v == "true" || v == "1"
	}
}

// Load applies, in increasing priority: defaults, agent.conf, agent.env,
// process environment. agent.env is read directly (not only by systemd) so
// running the binary by hand behaves the same as the service.
func Load(path string) (*Config, error) {
	if path == "" {
		path = DefaultPath()
	}
	c := defaults()
	readPairs(path, func(k, v string) {
		switch k {
		case "server_url":
			c.ServerURL = v
		case "enroll_token":
			c.EnrollToken = v
		case "interval_seconds":
			if n, err := strconv.Atoi(v); err == nil && n >= 10 {
				c.Interval = time.Duration(n) * time.Second
			}
		case "insecure_tls":
			c.InsecureTLS = v == "true" || v == "1"
		case "hostname_override":
			c.HostnameOverride = v
		case "scan_interval_hours":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				c.ScanInterval, c.ScanIntervalSet = time.Duration(n)*time.Hour, true
			}
		case "scan_paths":
			c.ScanPaths = list(v)
		case "app_paths":
			c.AppPaths = list(v)
		case "scan_containers":
			if v == "false" || v == "0" { // before 0.6
				c.ModulesOff["containers"], c.ModulesOff["images"] = true, true
			}
		case "policy":
			c.LocalPolicy = v == "local"
		case "modules_off":
			for _, m := range list(v) {
				c.ModulesOff[m] = true
			}
		case "web_roots":
			c.WebRoots = list(v)
		case "web_logs":
			c.WebLogs = list(v)
		case "watch_files":
			c.WatchFiles = list(v)
		}
	})
	envFile := filepath.Join(filepath.Dir(path), "agent.env")
	readPairs(envFile, c.setEnv)
	for _, k := range []string{"ROOTFERRET_SERVER_URL", "ROOTFERRET_ENROLL_TOKEN", "ROOTFERRET_INSECURE_TLS"} {
		c.setEnv(k, os.Getenv(k))
	}
	c.ServerURL = strings.TrimRight(c.ServerURL, "/")

	var missing []string
	if c.ServerURL == "" {
		missing = append(missing, "server_url (in "+path+")")
	}
	if c.EnrollToken == "" {
		missing = append(missing, "ROOTFERRET_ENROLL_TOKEN (in "+envFile+")")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing %s; are you running as root/Administrator?", strings.Join(missing, " and "))
	}
	return c, nil
}
