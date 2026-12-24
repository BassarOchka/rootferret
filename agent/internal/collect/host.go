// Package collect gathers host facts, the package inventory, basic metrics
// and hashes of security-relevant config files. Everything is read-only.
package collect

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"rootferret-agent/internal/run"
)

type HostFacts struct {
	Hostname   string `json:"hostname"`
	OSID       string `json:"os_id"`      // os-release ID, or "windows"
	OSVersion  string `json:"os_version"` // VERSION_ID; full build on Windows, e.g. 10.0.20348.2966
	PrettyName string `json:"pretty_name"`
	Kernel     string `json:"kernel"`
	Arch       string `json:"arch"`
	UptimeSecs int64  `json:"uptime_seconds"`
	PkgManager string `json:"pkg_manager"` // apt | pacman | rpm | apk | windows | ""
}

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Vulnerability databases are usually keyed by SOURCE package, whose name
	// and version can both differ from the installed binary package.
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// Host returns facts and packages together: on Windows both come from one
// (slow to start) PowerShell call.
func Host(hostnameOverride string) (HostFacts, []Package, error) {
	var f HostFacts
	var pkgs []Package
	var err error
	if runtime.GOOS == "windows" {
		f, pkgs, err = windowsHost()
	} else {
		f = linuxFacts()
		pkgs, err = linuxPackages(f.PkgManager)
	}
	f.Arch = runtime.GOARCH
	if h, e := os.Hostname(); e == nil {
		f.Hostname = h
	}
	if hostnameOverride != "" {
		f.Hostname = hostnameOverride
	}
	return f, pkgs, err
}

func parseOSRelease(r io.Reader, f *HostFacts) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			f.OSID = v
		case "VERSION_ID":
			f.OSVersion = v
		case "PRETTY_NAME":
			f.PrettyName = v
		}
	}
	if f.OSVersion == "" {
		f.OSVersion = "rolling"
	}
}

func ParseOSRelease(s string) HostFacts {
	var f HostFacts
	parseOSRelease(strings.NewReader(s), &f)
	return f
}

func linuxFacts() HostFacts {
	var f HostFacts
	if rel, err := os.Open("/etc/os-release"); err == nil {
		parseOSRelease(rel, &f)
		rel.Close()
	}
	if kv, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		f.Kernel = strings.TrimSpace(string(kv))
	}
	if up, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(up)); len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				f.UptimeSecs = int64(v)
			}
		}
	}
	f.PkgManager = pkgManager(f.OSID)
	return f
}

// pkgManager prefers the distro's own tool: having e.g. `rpm` installed on
// Debian must not make the agent read an empty rpm database.
func pkgManager(osID string) string {
	switch osID {
	case "debian", "ubuntu", "linuxmint", "raspbian", "kali":
		return "apt"
	case "arch", "manjaro", "endeavouros", "cachyos":
		return "pacman"
	case "alpine", "wolfi":
		return "apk"
	case "rhel", "rocky", "almalinux", "centos", "ol", "amzn", "fedora", "sles", "sled", "opensuse-leap", "opensuse-tumbleweed":
		return "rpm"
	}
	for _, c := range [][2]string{{"dpkg-query", "apt"}, {"pacman", "pacman"}, {"apk", "apk"}, {"rpm", "rpm"}} {
		if run.Exists(c[0]) {
			return c[1]
		}
	}
	return ""
}

// RpmQuery are the arguments whose output ParseRpm understands.
var RpmQuery = []string{"-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n`}

func linuxPackages(mgr string) ([]Package, error) {
	const t = 60 * time.Second
	switch mgr {
	case "apt":
		out, _, err := run.Cmd(t, "dpkg-query", "-W",
			"-f=${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n")
		return parseDpkg(out), err
	case "pacman":
		out, _, err := run.Cmd(t, "pacman", "-Q")
		return parsePacman(out), err
	case "rpm":
		out, _, err := run.Cmd(t, "rpm", RpmQuery...)
		return ParseRpm(out), err
	case "apk":
		for _, p := range []string{"/lib/apk/db/installed", "/usr/lib/apk/db/installed"} {
			if data, err := os.ReadFile(p); err == nil {
				return ParseApk(string(data)), nil
			}
		}
		return nil, fmt.Errorf("apk database not found")
	}
	return nil, fmt.Errorf("unsupported distribution: no known package manager")
}

func parseDpkg(out string) (pkgs []Package) {
	for _, line := range strings.Split(out, "\n") {
		p := strings.Split(line, "\t")
		if len(p) == 5 && p[4] == "installed" {
			pkgs = append(pkgs, Package{p[0], p[1], p[2], p[3]})
		}
	}
	return
}

// ParseDpkgStatus reads /var/lib/dpkg/status directly, for containers.
func ParseDpkgStatus(db string) (pkgs []Package) {
	for _, block := range strings.Split(strings.ReplaceAll(db, "\r", ""), "\n\n") {
		kv := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, ": "); ok && !strings.HasPrefix(line, " ") {
				kv[k] = v
			}
		}
		if kv["Package"] == "" || kv["Version"] == "" || (kv["Status"] != "" && !strings.HasSuffix(kv["Status"], " installed")) {
			continue
		}
		p := Package{Name: kv["Package"], Version: kv["Version"], Source: kv["Package"], SourceVersion: kv["Version"]}
		if src := kv["Source"]; src != "" { // "openssl" or "openssl (3.0.11-1)"
			name, ver, has := strings.Cut(src, " (")
			p.Source = name
			if has {
				p.SourceVersion = strings.TrimSuffix(ver, ")")
			}
		}
		pkgs = append(pkgs, p)
	}
	return
}

func parsePacman(out string) (pkgs []Package) {
	for _, line := range strings.Split(out, "\n") {
		if name, ver, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			pkgs = append(pkgs, Package{Name: name, Version: ver})
		}
	}
	return
}

func ParseRpm(out string) (pkgs []Package) {
	for _, line := range strings.Split(out, "\n") {
		p := strings.Split(line, "\t")
		if len(p) != 3 || p[0] == "gpg-pubkey" {
			continue
		}
		pkgs = append(pkgs, Package{Name: p[0], Version: p[1], Source: srpmName(p[2])})
	}
	return
}

// srpmName: "openssl-3.0.7-27.el9.src.rpm" -> "openssl"
func srpmName(s string) string {
	for i := 0; i < 2; i++ {
		j := strings.LastIndexByte(s, '-')
		if j < 0 {
			return ""
		}
		s = s[:j]
	}
	return s
}

func ParseApk(db string) (pkgs []Package) {
	var p Package
	flush := func() {
		if p.Name != "" {
			pkgs = append(pkgs, p)
		}
		p = Package{}
	}
	for _, line := range strings.Split(db, "\n") {
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "P:"):
			p.Name = line[2:]
		case strings.HasPrefix(line, "V:"):
			p.Version = line[2:]
		case strings.HasPrefix(line, "o:"):
			p.Source = line[2:]
		}
	}
	flush()
	return
}
