package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"rootferret-agent/internal/run"
)

type Listener struct {
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	Process string `json:"process"`
}

type Metrics struct {
	Load1          float64    `json:"load1"`
	MemUsedPct     int        `json:"mem_used_pct"`
	DiskUsedPct    int        `json:"disk_used_pct"`
	RebootRequired bool       `json:"reboot_required"`
	Listeners      []Listener `json:"listeners"`
}

const windowsMetricsScript = `
$os = Get-CimInstance Win32_OperatingSystem
$d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
$cpu = (Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average
$l = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ addr="$($_.LocalAddress)"; port=[int]$_.LocalPort; process="$((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)" } })
[pscustomobject]@{
  load1 = [double]$cpu
  mem_used_pct = [int](100 - 100*$os.FreePhysicalMemory/$os.TotalVisibleMemorySize)
  disk_used_pct = [int](100 - 100*$d.FreeSpace/$d.Size)
  reboot_required = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
  listeners = $l
} | ConvertTo-Json -Depth 4 -Compress`

func CollectMetrics() Metrics {
	m := Metrics{Listeners: []Listener{}}
	if runtime.GOOS == "windows" {
		if out, err := run.PowerShell(time.Minute, windowsMetricsScript); err == nil {
			_ = json.Unmarshal([]byte(strings.TrimSpace(out)), &m)
		}
		return m
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			m.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		kv := map[string]float64{}
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 {
				kv[f[0]], _ = strconv.ParseFloat(f[1], 64)
			}
		}
		if t := kv["MemTotal:"]; t > 0 {
			m.MemUsedPct = int(100 * (t - kv["MemAvailable:"]) / t)
		}
	}
	if out, _, err := run.Cmd(10*time.Second, "df", "-P", "/"); err == nil {
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if f := strings.Fields(lines[len(lines)-1]); len(f) >= 5 {
			m.DiskUsedPct, _ = strconv.Atoi(strings.TrimSuffix(f[4], "%"))
		}
	}
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		m.RebootRequired = true
	}
	m.Listeners = linuxListeners()
	return m
}

func linuxListeners() []Listener {
	inodes := map[string]Listener{}
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, _ := os.ReadFile(p)
		for inode, l := range parseProcNet(string(b)) {
			inodes[inode] = l
		}
	}
	links, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range links {
		t, err := os.Readlink(fd)
		if err != nil || !strings.HasPrefix(t, "socket:[") {
			continue
		}
		inode := strings.TrimSuffix(t[8:], "]")
		if l, ok := inodes[inode]; ok && l.Process == "" {
			comm, _ := os.ReadFile("/proc/" + strings.Split(fd, "/")[2] + "/comm")
			l.Process = strings.TrimSpace(string(comm))
			inodes[inode] = l
		}
	}
	seen := map[Listener]bool{}
	out := []Listener{}
	for _, l := range inodes {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Addr < out[j].Addr
	})
	return out
}

// parseProcNet returns listening sockets keyed by inode.
func parseProcNet(s string) map[string]Listener {
	out := map[string]Listener{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		ipHex, portHex, ok := strings.Cut(f[1], ":")
		port, err := strconv.ParseInt(portHex, 16, 32)
		raw, err2 := hex.DecodeString(ipHex)
		if !ok || err != nil || err2 != nil || len(raw)%4 != 0 {
			continue
		}
		for i := 0; i+3 < len(raw); i += 4 { // each 32-bit word is little-endian
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		out[f[9]] = Listener{Addr: net.IP(raw).String(), Port: int(port)}
	}
	return out
}

var linuxWatch = []string{
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
	"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*",
	"/etc/pam.d/*", "/etc/ld.so.preload", "/etc/hosts", "/etc/resolv.conf", "/etc/systemd/system/*.service",
}

var windowsWatch = []string{
	`C:\Windows\System32\drivers\etc\hosts`, `C:\ProgramData\ssh\sshd_config`,
	`C:\ProgramData\ssh\administrators_authorized_keys`, `C:\Windows\System32\inetsrv\config\applicationHost.config`,
}

// ConfigHashes lets the dashboard notice THAT a file changed. Contents never
// leave the host.
func ConfigHashes(extra []string) map[string]string {
	globs := linuxWatch
	if runtime.GOOS == "windows" {
		globs = windowsWatch
	}
	out := map[string]string{}
	for _, g := range append(append([]string{}, globs...), extra...) {
		files, _ := filepath.Glob(g)
		for _, p := range files {
			if len(out) >= 500 {
				return out
			}
			if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() || st.Size() > 10<<20 {
				continue
			}
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			h := sha256.New()
			_, err = io.Copy(h, f)
			f.Close()
			if err == nil {
				out[p] = hex.EncodeToString(h.Sum(nil))
			}
		}
	}
	return out
}
