#Requires -Version 5.1
<#
.SYNOPSIS
    Run-ServerTagSync.ps1 — Daily orchestration wrapper for MDE-ServerTagsBySubscription.

.DESCRIPTION
    Wrapper script for daily scheduled execution of Sync-MDE-ServerTagsBySubscription.ps1.
    Reads credentials from a local encrypted config or environment variables.
    Generates execution log with timestamps, success/fail tracking, and email summary.

    Use Install-ScheduledTask.ps1 to register this as a Windows Scheduled Task.

.PARAMETER ConfigPath
    Path to encrypted credential file or plain-text config.json.
    Default: ".\config.json"

.PARAMETER TenantId
    Override: Azure AD Tenant ID (overrides config.json value).

.PARAMETER AppId
    Override: App Registration Client ID.

.PARAMETER AppSecret
    Override: App Registration Client Secret.

.PARAMETER ReportOnly
    Run in simulation mode. Default: $true

.PARAMETER DryRun
    Alias for -ReportOnly.

.PARAMETER InactiveDaysThreshold
    Days threshold for EPHEMERAL_INACTIVE. Default: 30

.PARAMETER ImpairedDaysThreshold
    Days threshold for IMPAIRED_COMMUNICATION. Default: 7

.PARAMETER CoreScriptPath
    Path to main script. Default: ".\01-Core\Sync-MDE-ServerTagsBySubscription.ps1"

.NOTES
    Version : 3.0.0
    GitHub  : https://github.com/rfranca777/MDE-ServerTagsBySubscription
#>
[CmdletBinding()]
param (
    [string]$ConfigPath            = ".\config.json",

    [string]$TenantId              = "",
    [string]$AppId                 = "",
    [string]$AppSecret             = "",

    [bool]$ReportOnly              = $true,
    [switch]$DryRun,

    [ValidateRange(1, 365)]
    [int]$InactiveDaysThreshold    = 30,

    [ValidateRange(1, 180)]
    [int]$ImpairedDaysThreshold    = 7,

    [string]$CoreScriptPath        = ".\01-Core\Sync-MDE-ServerTagsBySubscription.ps1"
)

$ErrorActionPreference = "Continue"
if ($DryRun) { $ReportOnly = $true }

$script:RunDate = Get-Date -Format "yyyy-MM-dd_HH-mm"
$script:LogPath = ".\reports\DailyRun-$($script:RunDate).log"

function Write-RunLog {
    param ([string]$Msg, [string]$Level = "INFO")
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [$Level] $Msg"
    Add-Content -Path $script:LogPath -Value $line -ErrorAction SilentlyContinue
    Write-Host $line -ForegroundColor $(switch ($Level) {
        "OK"    { "Green" }
        "WARN"  { "Yellow" }
        "ERROR" { "Red" }
        default { "Cyan" }
    })
}

# Ensure reports directory
if (-not (Test-Path ".\reports")) { New-Item -ItemType Directory -Path ".\reports" -Force | Out-Null }

Write-RunLog "=== Daily MDE Server Tag Sync starting ===" -Level INFO
Write-RunLog "ReportOnly: $ReportOnly | InactiveDays: $InactiveDaysThreshold | ImpairedDays: $ImpairedDaysThreshold"

# ── Load config if credentials not provided ──────────────────────────────────
if ((-not $TenantId -or -not $AppId -or -not $AppSecret) -and (Test-Path $ConfigPath)) {
    try {
        $cfg = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        if (-not $TenantId  -and $cfg.Authentication.TenantId  -notmatch '<') { $TenantId  = $cfg.Authentication.TenantId }
        if (-not $AppId     -and $cfg.Authentication.AppId     -notmatch '<') { $AppId     = $cfg.Authentication.AppId }
        Write-RunLog "Config loaded from: $ConfigPath"
    }
    catch {
        Write-RunLog "Warning: Could not load config.json: $($_.Exception.Message)" -Level WARN
    }
}

# ── Try environment variables as fallback ────────────────────────────────────
if (-not $TenantId  -and $env:MDE_TENANT_ID)   { $TenantId  = $env:MDE_TENANT_ID }
if (-not $AppId     -and $env:MDE_APP_ID)       { $AppId     = $env:MDE_APP_ID }
if (-not $AppSecret -and $env:MDE_APP_SECRET)   { $AppSecret = $env:MDE_APP_SECRET }

# ── Validate ─────────────────────────────────────────────────────────────────
if ([string]::IsNullOrWhiteSpace($TenantId) -or
    [string]::IsNullOrWhiteSpace($AppId) -or
    [string]::IsNullOrWhiteSpace($AppSecret)) {
    Write-RunLog "FATAL: TenantId, AppId, and AppSecret are required." -Level ERROR
    Write-RunLog "Set them via parameters, config.json, or environment variables:" -Level ERROR
    Write-RunLog "  env:MDE_TENANT_ID | env:MDE_APP_ID | env:MDE_APP_SECRET" -Level ERROR
    exit 1
}

# ── Validate core script ──────────────────────────────────────────────────────
if (-not (Test-Path $CoreScriptPath)) {
    Write-RunLog "FATAL: Core script not found: $CoreScriptPath" -Level ERROR
    exit 1
}

# ── Execute ───────────────────────────────────────────────────────────────────
$startTime   = Get-Date
$exitCode    = 0

try {
    Write-RunLog "Calling: $CoreScriptPath"
    & $CoreScriptPath `
        -tenantId                $TenantId `
        -appId                   $AppId `
        -appSecret               $AppSecret `
        -reportOnly              $ReportOnly `
        -InactiveDaysThreshold   $InactiveDaysThreshold `
        -ImpairedDaysThreshold   $ImpairedDaysThreshold `
        -autoDiscoverSubscriptions $true `
        -saveDiscoveredCsv       $true `
        -GenerateHygieneReport   $true

    Write-RunLog "Core script completed successfully" -Level OK
}
catch {
    Write-RunLog "FATAL: Core script failed: $($_.Exception.Message)" -Level ERROR
    $exitCode = 1
}

$elapsed = (Get-Date) - $startTime
Write-RunLog "Total execution time: $($elapsed.ToString('hh\:mm\:ss'))" -Level OK
Write-RunLog "=== Daily run finished. Exit code: $exitCode ===" -Level $(if ($exitCode -eq 0) { "OK" } else { "ERROR" })

exit $exitCode
