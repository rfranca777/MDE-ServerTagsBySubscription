#Requires -Version 5.1
<#
.SYNOPSIS
    Install-ScheduledTask.ps1 — Windows Task Scheduler installer for daily MDE tag sync.

.DESCRIPTION
    Creates a Windows Scheduled Task that runs Run-ServerTagSync.ps1 daily at a
    configurable time. Task runs as SYSTEM or a specified service account.

    The task:
    - Runs daily at the configured time (default: 02:00)
    - Uses PowerShell 5.1 or higher
    - Logs output to .\reports\TaskOutput-<date>.log
    - Can be configured for REPORT-ONLY (safe) or LIVE (tag-changing) mode

.PARAMETER TaskName
    Windows Scheduled Task name. Default: "MDE-ServerTagsBySubscription-DailySync"

.PARAMETER TaskPath
    Task folder in Windows Task Scheduler. Default: "\MDE-Automation\"

.PARAMETER RunTime
    Daily execution time (HH:mm format). Default: "02:00"

.PARAMETER ProjectRoot
    Absolute path to the project root directory.
    Default: the parent directory of this script.

.PARAMETER TenantId
    Azure AD Tenant ID passed to the wrapper script.

.PARAMETER AppId
    App Registration Client ID.

.PARAMETER AppSecret
    App Registration Client Secret (stored in task definition — use service account).

.PARAMETER ReportOnly
    Configure task in report-only mode. Default: $true

.PARAMETER RunAsUser
    User account for the task. Default: "SYSTEM"

.PARAMETER Uninstall
    When specified, removes the scheduled task instead of creating it.

.NOTES
    Version    : 3.0.0
    Requires   : Administrator privileges to create scheduled tasks
    GitHub     : https://github.com/rfranca777/MDE-ServerTagsBySubscription
#>
[CmdletBinding()]
param (
    [string]$TaskName    = "MDE-ServerTagsBySubscription-DailySync",
    [string]$TaskPath    = "\MDE-Automation\",
    [string]$RunTime     = "02:00",

    [string]$ProjectRoot = (Split-Path $PSScriptRoot -Parent),

    [Parameter(Mandatory = $false)]
    [string]$TenantId    = "",

    [Parameter(Mandatory = $false)]
    [string]$AppId       = "",

    [Parameter(Mandatory = $false)]
    [string]$AppSecret   = "",

    [bool]$ReportOnly    = $true,
    [string]$RunAsUser   = "SYSTEM",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

# ── Check admin ────────────────────────────────────────────────────────────────
$currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator to manage scheduled tasks."
    exit 1
}

$fullTaskPath = "$TaskPath$TaskName"

# ── Uninstall mode ────────────────────────────────────────────────────────────
if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
    if ($existing) {
        Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Confirm:$false
        Write-Host "[OK] Scheduled task '$fullTaskPath' removed." -ForegroundColor Green
    }
    else {
        Write-Host "[INFO] Scheduled task '$fullTaskPath' not found." -ForegroundColor Yellow
    }
    exit 0
}

# ── Build PowerShell argument string ─────────────────────────────────────────
$wrapperScript = Join-Path $ProjectRoot "03-Scheduler\Run-ServerTagSync.ps1"

if (-not (Test-Path $wrapperScript)) {
    Write-Error "Wrapper script not found: $wrapperScript"
    exit 1
}

# Build argument list (omit secrets from task definition if using env vars)
$args = "-NonInteractive -ExecutionPolicy Bypass -File `"$wrapperScript`""
if ($TenantId)   { $args += " -TenantId `"$TenantId`""   }
if ($AppId)      { $args += " -AppId `"$AppId`""         }
if ($AppSecret)  { $args += " -AppSecret `"$AppSecret`"" }
$args += " -ReportOnly `$$ReportOnly"

# ── Action ────────────────────────────────────────────────────────────────────
$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument $args `
    -WorkingDirectory $ProjectRoot

# ── Trigger (daily at RunTime) ─────────────────────────────────────────────────
$triggerTime = [datetime]::Today.Add([timespan]::Parse($RunTime))
if ($triggerTime -lt (Get-Date)) { $triggerTime = $triggerTime.AddDays(1) }
$trigger = New-ScheduledTaskTrigger -Daily -At $triggerTime

# ── Settings ──────────────────────────────────────────────────────────────────
$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit (New-TimeSpan -Hours 2) `
    -StartWhenAvailable `
    -RunOnlyIfNetworkAvailable `
    -MultipleInstances IgnoreNew

# ── Principal ─────────────────────────────────────────────────────────────────
$principal = if ($RunAsUser -eq "SYSTEM") {
    New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest -LogonType ServiceAccount
}
else {
    New-ScheduledTaskPrincipal -UserId $RunAsUser -RunLevel Highest -LogonType Password
}

# ── Register / Update ─────────────────────────────────────────────────────────
$existing = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
if ($existing) {
    Set-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath `
        -Action $action -Trigger $trigger -Settings $settings | Out-Null
    Write-Host "[OK] Scheduled task '$fullTaskPath' updated." -ForegroundColor Green
}
else {
    # Create task path folder if needed
    try {
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        $rootFolder = $scheduler.GetFolder("\")
        try { $rootFolder.GetFolder($TaskPath.TrimEnd('\')) } catch {
            $rootFolder.CreateFolder($TaskPath.TrimEnd('\')) | Out-Null
        }
    } catch { <# Task Scheduler COM may not support folder creation on all OS versions #> }

    Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath `
        -Action $action -Trigger $trigger -Settings $settings -Principal $principal | Out-Null
    Write-Host "[OK] Scheduled task '$fullTaskPath' created." -ForegroundColor Green
}

Write-Host ""
Write-Host "  Task Name    : $fullTaskPath" -ForegroundColor White
Write-Host "  Run Time     : Daily at $RunTime" -ForegroundColor White
Write-Host "  Script       : $wrapperScript" -ForegroundColor White
Write-Host "  Report-Only  : $ReportOnly" -ForegroundColor White
Write-Host "  Run As       : $RunAsUser" -ForegroundColor White
Write-Host ""
Write-Host "  To run immediately: Start-ScheduledTask -TaskName '$TaskName' -TaskPath '$TaskPath'" -ForegroundColor Cyan
Write-Host "  To remove task    : .\Install-ScheduledTask.ps1 -Uninstall" -ForegroundColor DarkGray
