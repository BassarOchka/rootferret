// Package antivirus runs ClamAV outside the agent's own process.
//
// clamscan needs over 1 GB of memory for its signatures. Under systemd it runs
// in a service of its own with its own limits: the agent leaves a request
// file, a path unit starts the service, and the result comes back as a file.
// The agent needs no right to start anything. Between scans nothing stays in
// memory.
package antivirus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"rootferret-agent/internal/checks"
	"rootferret-agent/internal/run"
)

const (
	unit    = "/etc/systemd/system/rootferret-clamav.path"
	timeout = 6 * time.Hour
	needMB  = 1500
)

type Result struct {
	Started  time.Time      `json:"started"`
	Finished time.Time      `json:"finished"` // zero while running
	Finding  checks.Finding `json:"finding"`
}

type Scanner struct {
	Dir        string // shared with the service
	ConfigPath string
	requested  time.Time
}

func (s *Scanner) file(name string) string { return filepath.Join(s.Dir, name) }

func write(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err = os.WriteFile(path+".new", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

func (s *Scanner) read() (Result, bool) {
	var r Result
	b, err := os.ReadFile(s.file("clamav.json"))
	return r, err == nil && json.Unmarshal(b, &r) == nil
}

func service() bool {
	_, a := os.Stat(unit)
	_, b := os.Stat("/run/systemd/system")
	return a == nil && b == nil
}

// Start asks for a scan and returns at once.
func (s *Scanner) Start() error {
	if s.Running() {
		return nil
	}
	s.requested = time.Now()
	if service() {
		return os.WriteFile(s.file("clamav.request"), nil, 0o600)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"-clamav", "-dir", s.Dir}
	if s.ConfigPath != "" {
		args = append(args, "-config", s.ConfigPath)
	}
	go func() {
		_, _, err := run.Cmd(timeout+time.Minute, exe, args...)
		result := "success"
		if err != nil {
			result = "exit-code"
		}
		End(s.Dir, result)
	}()
	return nil
}

// Running: a scan was asked for and has not finished yet.
func (s *Scanner) Running() bool {
	if s.requested.IsZero() || time.Since(s.requested) > timeout+10*time.Minute {
		return false
	}
	// the service removes the request first of all, so it never started
	if _, err := os.Stat(s.file("clamav.request")); err == nil && time.Since(s.requested) > 2*time.Minute {
		return false
	}
	r, ok := s.read()
	return !ok || r.Finished.Before(s.requested)
}

// Latest is the finding of the last finished scan, also one from before a
// restart of the agent.
func (s *Scanner) Latest() (checks.Finding, bool) {
	if !s.requested.IsZero() && !s.Running() {
		if r, ok := s.read(); !ok || r.Finished.Before(s.requested) {
			return checks.AVFinding(checks.Warn, "the ClamAV scan never reported back", nil, "systemctl status rootferret-clamav.path rootferret-clamav"), true
		}
	}
	r, ok := s.read()
	return r.Finding, ok && !r.Finished.IsZero() && r.Finding.Check != ""
}

// Finished is the time of the last finished scan.
func (s *Scanner) Finished() time.Time { r, _ := s.read(); return r.Finished }

// Scan is the whole job of the service.
func Scan(dir string, paths []string) error {
	_ = os.Remove(filepath.Join(dir, "clamav.request")) // first of all, or a failure would start it again
	prev, _ := (&Scanner{Dir: dir}).read()
	r := Result{Started: time.Now(), Finding: prev.Finding}
	out := filepath.Join(dir, "clamav.json")
	if err := write(out, r); err != nil {
		return err
	}
	r.Finding = scan(dir, paths)
	r.Finished = time.Now()
	return write(out, r)
}

// End records a scan that was killed. systemd calls it with $SERVICE_RESULT.
func End(dir, result string) {
	r, ok := (&Scanner{Dir: dir}).read()
	if !ok || !r.Finished.IsZero() {
		return
	}
	why := "it was stopped (" + result + ")"
	switch result {
	case "oom-kill":
		why = "it needed more memory than its limit allows"
	case "timeout":
		why = "it took longer than 6 hours"
	}
	r.Finding = checks.AVFinding(checks.Warn, "the ClamAV scan did not finish: "+why, nil,
		"sudo journalctl -u rootferret-clamav -n 30", "# to change its limits: sudo systemctl edit rootferret-clamav")
	r.Finished = time.Now()
	_ = write(filepath.Join(dir, "clamav.json"), r)
	os.RemoveAll(filepath.Join(dir, "clamtmp"))
}

func availableMB() int {
	b, _ := os.ReadFile("/proc/meminfo")
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "MemAvailable:" {
			kb, _ := strconv.Atoi(f[1])
			return kb / 1024
		}
	}
	return needMB
}

var gone = regexp.MustCompile(`(?i)no such file|can't access file|can't open file|not supported file type|failed to open file|^$`)

func scan(dir string, paths []string) checks.Finding {
	const install = "sudo apt install clamav   # RHEL: dnf install clamav clamav-update; Arch: pacman -S clamav"
	if !run.Exists("clamscan") {
		return checks.AVFinding(checks.Warn, "ClamAV is not installed, so files are not checked against virus signatures", nil, install, "sudo freshclam")
	}
	sigs := 0
	for _, g := range []string{"*.cvd", "*.cld", "*.cud", "*.hdb", "*.ndb"} {
		f, _ := filepath.Glob("/var/lib/clamav/" + g)
		sigs += len(f)
	}
	if sigs == 0 {
		return checks.AVFinding(checks.Warn, "ClamAV has no virus signatures yet", nil, "sudo freshclam", "systemctl status clamav-freshclam")
	}
	if mb := availableMB(); mb < needMB {
		return checks.AVFinding(checks.Warn, fmt.Sprintf("the ClamAV scan was skipped: it needs about %d MB of free memory, this machine has %d MB", needMB, mb), nil, "free -m")
	}
	var targets []string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			targets = append(targets, p)
		}
	}
	if len(targets) == 0 {
		return checks.AVFinding(checks.Warn, "none of the configured scan_paths exist", nil)
	}
	tmp := filepath.Join(dir, "clamtmp")
	os.RemoveAll(tmp)
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return checks.AVFinding(checks.Warn, "the ClamAV scan could not start: "+err.Error(), nil)
	}
	defer os.RemoveAll(tmp)
	args := append([]string{"--recursive", "--infected", "--no-summary", "--stdout", "--tempdir=" + tmp, "--exclude-dir=^/(proc|sys)/", "--"}, targets...)
	var stdout, stderr bytes.Buffer
	c := exec.Command("clamscan", args...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	c.Stdout, c.Stderr = &stdout, &stderr
	err := c.Run()
	code := -1
	var ee *exec.ExitError
	if err == nil {
		code = 0
	} else if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	verify := "sudo clamscan --recursive --infected " + strings.Join(targets, " ")
	hits, names := checks.ParseClam(stdout.String())
	if code < 0 && err != nil && strings.Contains(err.Error(), "killed") {
		err = errors.New("it was killed, most likely for using more memory than allowed: free -m; sudo systemctl edit rootferret-clamav")
	}
	if len(hits) > 0 {
		f := checks.AVHits(hits, names, verify)
		if code < 0 {
			f.Detail += "; the scan did not finish, there may be more"
		}
		return f
	}
	if code == 2 { // also returned when a file vanished during the scan
		bad := ""
		for _, l := range strings.Split(stdout.String()+"\n"+stderr.String(), "\n") {
			if !gone.MatchString(strings.TrimSpace(l)) {
				bad = strings.TrimSpace(l)
			}
		}
		if bad == "" {
			code = 0
		} else {
			err = errors.New(bad)
		}
	}
	if code != 0 {
		return checks.AVFinding(checks.Warn, fmt.Sprintf("the ClamAV scan did not complete (%v)", err), nil, "sudo journalctl -u rootferret-clamav -n 30", verify)
	}
	return checks.AVFinding(checks.Info, "ClamAV found nothing in "+strings.Join(targets, ", "), nil, verify)
}
