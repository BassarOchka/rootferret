package collect

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"rootferret-agent/internal/run"
)

const windowsHostScript = `
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$sw = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } |
  ForEach-Object { [pscustomobject]@{ name="$($_.DisplayName)"; version="$($_.DisplayVersion)" } })
$hf = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ name="$($_.HotFixID)"; version="$($_.Description)" } })
[pscustomobject]@{
  caption = "$($os.Caption)"
  build   = "$($os.Version).$($cv.UBR)"
  uptime  = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds
  packages = @($sw + $hf)
} | ConvertTo-Json -Depth 4 -Compress`

func windowsHost() (HostFacts, []Package, error) {
	out, err := run.PowerShell(2*time.Minute, windowsHostScript)
	if err != nil {
		return HostFacts{OSID: "windows", PkgManager: "windows"}, nil, fmt.Errorf("powershell inventory: %w", err)
	}
	return parseWindowsHost(out)
}

func parseWindowsHost(out string) (HostFacts, []Package, error) {
	f := HostFacts{OSID: "windows", PkgManager: "windows"}
	var d struct {
		Caption  string    `json:"caption"`
		Build    string    `json:"build"`
		Uptime   int64     `json:"uptime"`
		Packages []Package `json:"packages"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(out, "\ufeff"))), &d); err != nil {
		return f, nil, fmt.Errorf("parse windows inventory: %w", err)
	}
	f.PrettyName, f.OSVersion, f.Kernel, f.UptimeSecs = strings.TrimSpace(d.Caption), d.Build, d.Build, d.Uptime
	return f, d.Packages, nil
}
