package checks

import (
	"encoding/json"
	"strings"
	"time"

	"rootferret-agent/internal/run"
)

// One PowerShell process gathers everything: starting it is the slow part.
const windowsScript = `
$r = @()
function F($c,$cat,$s,$d,$p,$v){ $script:r += [pscustomobject]@{ check=$c; category=$cat; severity=$s; detail="$d"; paths=@($p | Where-Object {$_} | ForEach-Object {"$_"}); verify=@($v) } }
$bad = '\\(Temp|Tmp|AppData|Downloads|Users\\Public|\$Recycle\.Bin)\\'

$m = Get-MpComputerStatus -ErrorAction SilentlyContinue
if (-not $m) { F 'defender_status' 'malware' 'warn' 'Microsoft Defender status is unavailable: it is not installed, or another antivirus is in use' $null 'Get-MpComputerStatus' }
elseif (-not $m.RealTimeProtectionEnabled) { F 'defender_status' 'malware' 'crit' 'Defender real-time protection is OFF' $null 'Get-MpComputerStatus | fl *Enabled*' }
elseif ($m.AntivirusSignatureAge -gt 7) { F 'defender_status' 'malware' 'warn' "Defender signatures are $($m.AntivirusSignatureAge) days old" $null 'Update-MpSignature' }
else { F 'defender_status' 'malware' 'info' 'Defender is on and its signatures are current' $null 'Get-MpComputerStatus' }

$t = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-30) })
if ($t) { F 'defender_threats' 'malware' 'crit' "Defender detected $($t.Count) threat(s) in the last 30 days" ($t.Resources | Select-Object -Unique) @('Get-MpThreatDetection','Get-MpThreat') }
else { F 'defender_threats' 'malware' 'info' 'no Defender detections in the last 30 days' $null 'Get-MpThreatDetection' }

$s = @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -match $bad })
if ($s) { F 'service_from_user_path' 'rootkit' 'crit' "service(s) start from a temp or user-writable path: $($s.Name -join ', ')" $s.PathName 'Get-CimInstance Win32_Service | select Name,PathName,StartName' }
else { F 'service_from_user_path' 'rootkit' 'info' 'no services start from temp or user paths' $null 'Get-CimInstance Win32_Service | select Name,PathName' }

$j = @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $k=$_; $k.Actions | Where-Object { "$($_.Execute) $($_.Arguments)" -match ($bad + '|-enc|downloadstring|frombase64') } | ForEach-Object { "$($k.TaskPath)$($k.TaskName): $($_.Execute) $($_.Arguments)" } })
if ($j) { F 'suspicious_tasks' 'rootkit' 'warn' 'scheduled task(s) run from a user path or use encoded commands' $j 'Get-ScheduledTask | select TaskPath,TaskName -Expand Actions' }
else { F 'suspicious_tasks' 'rootkit' 'info' 'no suspicious scheduled tasks' $null 'Get-ScheduledTask' }

$w = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'SCM Event Log Filter','BVTFilter' })
if ($w) { F 'wmi_persistence' 'rootkit' 'warn' 'non-default WMI event subscription(s), a known stealth persistence method' $w.Name 'Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding' }
else { F 'wmi_persistence' 'rootkit' 'info' 'no non-default WMI event subscriptions' $null 'Get-CimInstance -Namespace root\subscription -ClassName __EventFilter' }

$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$ifeo = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('Debugger') } | ForEach-Object { "$($_.PSChildName) -> $($_.GetValue('Debugger'))" })
$h = @()
if ($wl.Shell -and $wl.Shell -ne 'explorer.exe') { $h += "Winlogon Shell = $($wl.Shell)" }
if ($wl.Userinit -and $wl.Userinit.Trim().TrimEnd(',') -ne "$($env:SystemRoot)\system32\userinit.exe") { $h += "Winlogon Userinit = $($wl.Userinit)" }
$h += $ifeo
if ($h) { F 'logon_hijack' 'rootkit' 'crit' 'logon or program-start settings are redirected' $h "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'" }
else { F 'logon_hijack' 'rootkit' 'info' 'Winlogon and IFEO settings are default' $null "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'" }

$x = @(Get-Process | Where-Object { $_.Path -match '\\(Temp|Tmp|Users\\Public)\\' })
if ($x) { F 'process_from_temp' 'malware' 'warn' 'process(es) running from a temp directory' ($x | ForEach-Object { "$($_.Path) (pid $($_.Id))" }) 'Get-Process | select Id,Path' }
else { F 'process_from_temp' 'malware' 'info' 'no processes running from temp directories' $null 'Get-Process | select Id,Path' }

$g = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID -like '*-501' -and $_.Enabled }
$n = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
if ($g -or $n) { F 'weak_accounts' 'accounts' 'warn' 'enabled Guest account, or accounts that do not require a password' (@($g)+$n | ForEach-Object { "user:$($_.Name)" }) 'Get-LocalUser | select Name,Enabled,PasswordRequired' }
else { F 'weak_accounts' 'accounts' 'info' 'Guest is disabled and all enabled local accounts require a password' $null 'Get-LocalUser' }

$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -ne 'True' })
if ($fw) { F 'firewall' 'exposure' 'warn' "Windows Firewall is off for: $($fw.Name -join ', ')" $null 'Get-NetFirewallProfile | select Name,Enabled' }
else { F 'firewall' 'exposure' 'info' 'Windows Firewall is on for all profiles' $null 'Get-NetFirewallProfile' }

$smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
if ($smb.EnableSMB1Protocol) { F 'smb1' 'exposure' 'crit' 'SMBv1 is enabled (the protocol exploited by WannaCry)' $null 'Get-SmbServerConfiguration | select EnableSMB1Protocol' }
$rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue).UserAuthentication
if ($rdp -eq 0 -and $nla -ne 1) { F 'rdp_nla' 'exposure' 'warn' 'RDP is enabled without Network Level Authentication' $null "Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication" }
ConvertTo-Json -InputObject @($r) -Depth 4 -Compress`

func windowsChecks() []Finding {
	out, err := run.PowerShell(3*time.Minute, windowsScript)
	f, perr := parseWindowsFindings(out)
	if err != nil || perr != nil {
		return []Finding{newFinding("rootkit", "windows_checks", Warn, "the PowerShell checks failed; run the agent as Administrator/SYSTEM", nil)}
	}
	return f
}

func parseWindowsFindings(out string) ([]Finding, error) {
	var raw []Finding
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(out, "\ufeff"))), &raw); err != nil {
		return nil, err
	}
	for i, f := range raw {
		raw[i] = newFinding(f.Category, f.Check, f.Severity, f.Detail, f.Paths, f.Verify...)
	}
	return raw, nil
}

func defenderScan() Finding {
	if _, err := run.PowerShell(3*time.Hour, "Start-MpScan -ScanType QuickScan -ErrorAction Stop"); err != nil {
		return mw("antivirus", Warn, "Defender quick scan did not run", nil, "Start-MpScan -ScanType QuickScan", "Get-MpComputerStatus")
	}
	return mw("antivirus", Info, "Defender quick scan finished; anything it found is listed under defender_threats", nil, "Get-MpThreatDetection")
}
