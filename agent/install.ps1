# Run in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerUrl http://HOST:8081 -Token TOKEN
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
param([string]$ServerUrl, [string]$Token, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in PowerShell opened as Administrator.' }

$task = 'rootferret-agent'
$bin  = Join-Path $env:ProgramFiles 'rootferret'
$conf = Join-Path $env:ProgramData 'rootferret'
$exe  = Join-Path $bin 'rootferret-agent.exe'

if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $task
  Unregister-ScheduledTask -TaskName $task -Confirm:$false
}
Get-Process rootferret-agent -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
if ($Uninstall) { Remove-Item $bin, $conf -Recurse -Force -ErrorAction SilentlyContinue; 'removed'; exit 0 }
if ($ServerUrl -notmatch '^https?://' -or -not $Token) { throw 'Usage: install.ps1 -ServerUrl http(s)://HOST -Token TOKEN' }

# Any user can create folders in ProgramData. One made in advance by somebody
# else would stay under their control, token included.
if (Test-Path $conf) {
  $owner = (Get-Acl $conf).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($owner -notin 'S-1-5-18', 'S-1-5-32-544', $me.Identity.User.Value) { throw "$conf belongs to another account ($owner). Check its contents, delete it and run this again." }
}
New-Item -ItemType Directory -Force $bin, $conf | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'dist\rootferret-agent-windows-amd64.exe') $exe -Force

# Only SYSTEM and Administrators may read the token (SIDs work on any Windows language).
icacls $conf /setowner '*S-1-5-32-544' | Out-Null
icacls $conf /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$cf = Join-Path $conf 'agent.conf'
$keep = @(if (Test-Path $cf) { Get-Content $cf | Where-Object { $_ -notmatch '^\s*server_url\s*=' } } else { 'interval_seconds = 300' })
$keep + "server_url = $ServerUrl" | Set-Content $cf -Encoding ASCII
"ROOTFERRET_ENROLL_TOKEN=$Token" | Set-Content (Join-Path $conf 'agent.env') -Encoding ASCII

# A SYSTEM task that starts at boot and restarts on failure, with no time limit.
$action    = New-ScheduledTaskAction -Execute $exe
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
Start-ScheduledTask -TaskName $task
Start-Sleep 3
"Task state: $((Get-ScheduledTask -TaskName $task).State)"
& $exe -check
if ($LASTEXITCODE) { "The agent is installed and keeps trying. After fixing the cause, check again:  & '$exe' -check"; exit 1 }
'The first scan has started. Watch it on this server''s page in the dashboard.'
