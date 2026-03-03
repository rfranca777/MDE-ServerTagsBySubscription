#Requires -Version 5.1
<#
.SYNOPSIS
    Deploy-AA-Infrastructure.ps1 — Azure Automation Account + Runbook deployer
    for MDE-ServerTagsBySubscription v3.0.0

.DESCRIPTION
    10-stage deployment of the complete Azure Automation infrastructure:
    Stage 01  Resource Group creation / validation
    Stage 02  Automation Account provisioning
    Stage 03  System-assigned Managed Identity enablement
    Stage 04  RBAC role assignments (Contributor + MDE Reader scopes)
    Stage 05  Required PowerShell modules import (Az.Accounts, Az.Resources)
    Stage 06  Automation variables (TenantId, AppId, AppSecret, thresholds)
    Stage 07  Runbook import from local file
    Stage 08  Runbook publication
    Stage 09  Schedule creation (daily 02:00 UTC by default)
    Stage 10  Schedule -> Runbook link

.PARAMETER ResourceGroup
    Resource group name for the Automation Account. Default: "rg-mde-servertagsbysub"

.PARAMETER AutomationAccountName
    Automation Account name. Default: "aa-mde-servertagsbysub"

.PARAMETER Location
    Azure region. Default: "eastus"

.PARAMETER TenantId
    Azure AD Tenant ID (GUID).

.PARAMETER AppId
    App Registration Client ID with Machine.ReadWrite.All.

.PARAMETER AppSecret
    App Registration Client Secret. Stored as encrypted AA variable.

.PARAMETER SubscriptionId
    Azure Subscription ID to deploy into.

.PARAMETER RunbookPath
    Path to Runbook-SyncServerTags.ps1. Default: .\02-Automation\Runbook-SyncServerTags.ps1

.PARAMETER ScheduleTime
    Daily run time (UTC). Default: "02:00:00"

.PARAMETER InactiveDaysThreshold
    Threshold forwarded to runbook variable. Default: 30

.PARAMETER ImpairedDaysThreshold
    Threshold forwarded to runbook variable. Default: 7

.PARAMETER ReportOnly
    When $true, configures runbook in report-only mode. Default: $true

.PARAMETER WhatIf
    Dry-run — shows all steps without executing any Azure operations.

.NOTES
    Version  : 3.0.0
    Requires : Az PowerShell module (Install-Module Az)
    GitHub   : https://github.com/rfranca777/MDE-ServerTagsBySubscription
#>
[CmdletBinding(SupportsShouldProcess)]
param (
    [string]$ResourceGroup          = "rg-mde-servertagsbysub",
    [string]$AutomationAccountName  = "aa-mde-servertagsbysub",
    [string]$Location               = "eastus",

    [Parameter(Mandatory = $true)]
    [string]$TenantId,

    [Parameter(Mandatory = $true)]
    [string]$AppId,

    [Parameter(Mandatory = $true)]
    [string]$AppSecret,

    [Parameter(Mandatory = $true)]
    [string]$SubscriptionId,

    [string]$RunbookPath            = ".\02-Automation\Runbook-SyncServerTags.ps1",
    [string]$ScheduleTime           = "02:00:00",

    [ValidateRange(1, 365)]
    [int]$InactiveDaysThreshold     = 30,

    [ValidateRange(1, 180)]
    [int]$ImpairedDaysThreshold     = 7,

    [bool]$ReportOnly               = $true
)

$ErrorActionPreference = "Stop"
$script:Stage          = 0
$script:Errors         = 0

function Write-Stage {
    param ([string]$Name, [int]$Num)
    $script:Stage = $Num
    Write-Host ""
    Write-Host "  [$Num/10] $Name" -ForegroundColor Cyan
    Write-Host "  $('─' * 60)" -ForegroundColor DarkGray
}

function Write-OK   { param ([string]$Msg) Write-Host "  [OK]   $Msg" -ForegroundColor Green }
function Write-WARN { param ([string]$Msg) Write-Host "  [WARN] $Msg" -ForegroundColor Yellow }
function Write-FAIL { param ([string]$Msg) Write-Host "  [FAIL] $Msg" -ForegroundColor Red; $script:Errors++ }

# ── Check prerequisites ──────────────────────────────────────────────────────
Write-Host ""
Write-Host "  ╔═══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║  Deploy-AA-Infrastructure.ps1 v3.0.0                     ║" -ForegroundColor Cyan
Write-Host "  ║  MDE-ServerTagsBySubscription — Azure Automation Deployer ║" -ForegroundColor Cyan
Write-Host "  ╚═══════════════════════════════════════════════════════════╝" -ForegroundColor Cyan

if (-not (Get-Module -ListAvailable -Name "Az.Accounts")) {
    Write-FAIL "Az PowerShell module not found. Run: Install-Module Az -Scope CurrentUser"
    exit 1
}

if (-not (Test-Path $RunbookPath)) {
    Write-FAIL "Runbook file not found: $RunbookPath"
    exit 1
}

try {
    # ── Stage 1: Resource Group ──────────────────────────────────────────────
    Write-Stage -Num 1 -Name "Resource Group"
    if ($PSCmdlet.ShouldProcess("ResourceGroup $ResourceGroup", "Create/Validate")) {
        Set-AzContext -Subscription $SubscriptionId -ErrorAction Stop | Out-Null

        $rg = Get-AzResourceGroup -Name $ResourceGroup -ErrorAction SilentlyContinue
        if (-not $rg) {
            New-AzResourceGroup -Name $ResourceGroup -Location $Location -ErrorAction Stop | Out-Null
            Write-OK "Resource group '$ResourceGroup' created in $Location"
        }
        else {
            Write-OK "Resource group '$ResourceGroup' already exists — skipping"
        }
    }

    # ── Stage 2: Automation Account ──────────────────────────────────────────
    Write-Stage -Num 2 -Name "Automation Account"
    if ($PSCmdlet.ShouldProcess("AutomationAccount $AutomationAccountName", "Create/Validate")) {
        $aa = Get-AzAutomationAccount -ResourceGroupName $ResourceGroup -Name $AutomationAccountName -ErrorAction SilentlyContinue
        if (-not $aa) {
            New-AzAutomationAccount -ResourceGroupName $ResourceGroup `
                -Name $AutomationAccountName `
                -Location $Location `
                -AssignSystemIdentity `
                -ErrorAction Stop | Out-Null
            Write-OK "Automation Account '$AutomationAccountName' created"
        }
        else {
            Write-OK "Automation Account '$AutomationAccountName' already exists — skipping"
        }
    }

    # ── Stage 3: Managed Identity ─────────────────────────────────────────────
    Write-Stage -Num 3 -Name "Managed Identity"
    if ($PSCmdlet.ShouldProcess("ManagedIdentity", "Enable system-assigned")) {
        $aa = Get-AzAutomationAccount -ResourceGroupName $ResourceGroup -Name $AutomationAccountName -ErrorAction Stop
        if ($aa.Identity.Type -notlike "*SystemAssigned*") {
            Set-AzAutomationAccount -ResourceGroupName $ResourceGroup `
                -Name $AutomationAccountName `
                -AssignSystemIdentity `
                -ErrorAction Stop | Out-Null
            Write-OK "System-assigned Managed Identity enabled"
        }
        else {
            Write-OK "System-assigned Managed Identity already enabled"
        }
    }

    # ── Stage 4: RBAC Assignment ──────────────────────────────────────────────
    Write-Stage -Num 4 -Name "RBAC Role Assignments"
    if ($PSCmdlet.ShouldProcess("RBAC", "Assign Reader on subscription")) {
        $aa     = Get-AzAutomationAccount -ResourceGroupName $ResourceGroup -Name $AutomationAccountName
        $miId   = $aa.Identity.PrincipalId
        $scope  = "/subscriptions/$SubscriptionId"

        if ($miId) {
            $existing = Get-AzRoleAssignment -ObjectId $miId -RoleDefinitionName "Reader" -Scope $scope -ErrorAction SilentlyContinue
            if (-not $existing) {
                New-AzRoleAssignment -ObjectId $miId -RoleDefinitionName "Reader" -Scope $scope -ErrorAction Stop | Out-Null
                Write-OK "Reader role assigned to Managed Identity on subscription scope"
            }
            else {
                Write-OK "Reader role already assigned — skipping"
            }
        }
        else {
            Write-WARN "Could not retrieve Managed Identity Principal ID — RBAC assignment skipped"
        }
    }

    # ── Stage 5: Module Import ────────────────────────────────────────────────
    Write-Stage -Num 5 -Name "PowerShell Modules"
    if ($PSCmdlet.ShouldProcess("Modules", "Import Az.Accounts")) {
        $moduleUri = "https://www.powershellgallery.com/packages/Az.Accounts"
        $existing  = Get-AzAutomationModule -ResourceGroupName $ResourceGroup `
            -AutomationAccountName $AutomationAccountName `
            -Name "Az.Accounts" -ErrorAction SilentlyContinue

        if (-not $existing) {
            New-AzAutomationModule -ResourceGroupName $ResourceGroup `
                -AutomationAccountName $AutomationAccountName `
                -Name "Az.Accounts" `
                -ContentLinkUri $moduleUri `
                -ErrorAction Stop | Out-Null
            Write-OK "Module Az.Accounts import queued"
        }
        else {
            Write-OK "Module Az.Accounts already present — skipping"
        }
    }

    # ── Stage 6: Automation Variables ────────────────────────────────────────
    Write-Stage -Num 6 -Name "Automation Variables"
    if ($PSCmdlet.ShouldProcess("Variables", "Create/update automation variables")) {
        $variables = @(
            @{ Name = "MDE_TenantId";              Value = $TenantId;               Encrypted = $false }
            @{ Name = "MDE_AppId";                 Value = $AppId;                  Encrypted = $false }
            @{ Name = "MDE_AppSecret";             Value = $AppSecret;              Encrypted = $true  }
            @{ Name = "MDE_InactiveDaysThreshold"; Value = "$InactiveDaysThreshold"; Encrypted = $false }
            @{ Name = "MDE_ImpairedDaysThreshold"; Value = "$ImpairedDaysThreshold"; Encrypted = $false }
            @{ Name = "MDE_ReportOnly";            Value = "$ReportOnly";            Encrypted = $false }
        )

        foreach ($v in $variables) {
            $existing = Get-AzAutomationVariable -ResourceGroupName $ResourceGroup `
                -AutomationAccountName $AutomationAccountName `
                -Name $v.Name -ErrorAction SilentlyContinue

            if ($existing) {
                Set-AzAutomationVariable -ResourceGroupName $ResourceGroup `
                    -AutomationAccountName $AutomationAccountName `
                    -Name $v.Name -Value $v.Value -Encrypted $v.Encrypted | Out-Null
                Write-OK "Variable '$($v.Name)' updated"
            }
            else {
                New-AzAutomationVariable -ResourceGroupName $ResourceGroup `
                    -AutomationAccountName $AutomationAccountName `
                    -Name $v.Name -Value $v.Value -Encrypted $v.Encrypted | Out-Null
                Write-OK "Variable '$($v.Name)' created"
            }
        }
    }

    # ── Stage 7: Runbook Import ───────────────────────────────────────────────
    Write-Stage -Num 7 -Name "Runbook Import"
    if ($PSCmdlet.ShouldProcess("Runbook", "Import from $RunbookPath")) {
        $rbName = "Sync-MDE-ServerTagsBySubscription"
        Import-AzAutomationRunbook -ResourceGroupName $ResourceGroup `
            -AutomationAccountName $AutomationAccountName `
            -Name $rbName `
            -Path (Resolve-Path $RunbookPath).Path `
            -Type PowerShell `
            -Force `
            -ErrorAction Stop | Out-Null
        Write-OK "Runbook '$rbName' imported from $RunbookPath"
    }

    # ── Stage 8: Runbook Publication ─────────────────────────────────────────
    Write-Stage -Num 8 -Name "Runbook Publication"
    if ($PSCmdlet.ShouldProcess("Runbook", "Publish")) {
        Publish-AzAutomationRunbook -ResourceGroupName $ResourceGroup `
            -AutomationAccountName $AutomationAccountName `
            -Name "Sync-MDE-ServerTagsBySubscription" `
            -ErrorAction Stop | Out-Null
        Write-OK "Runbook published successfully"
    }

    # ── Stage 9: Schedule Creation ────────────────────────────────────────────
    Write-Stage -Num 9 -Name "Schedule Creation"
    if ($PSCmdlet.ShouldProcess("Schedule", "Create daily schedule at $ScheduleTime UTC")) {
        $scheduleName   = "Daily-MDE-ServerTags-Sync"
        $scheduleStart  = [datetime]::Today.AddDays(1).Add([timespan]::Parse($ScheduleTime))

        $existingSched = Get-AzAutomationSchedule -ResourceGroupName $ResourceGroup `
            -AutomationAccountName $AutomationAccountName `
            -Name $scheduleName -ErrorAction SilentlyContinue

        if (-not $existingSched) {
            New-AzAutomationSchedule -ResourceGroupName $ResourceGroup `
                -AutomationAccountName $AutomationAccountName `
                -Name $scheduleName `
                -StartTime $scheduleStart `
                -DayInterval 1 `
                -TimeZone "UTC" `
                -ErrorAction Stop | Out-Null
            Write-OK "Daily schedule '$scheduleName' created (start: $scheduleStart UTC)"
        }
        else {
            Write-OK "Schedule '$scheduleName' already exists — skipping"
        }
    }

    # ── Stage 10: Schedule Link ───────────────────────────────────────────────
    Write-Stage -Num 10 -Name "Schedule -> Runbook Link"
    if ($PSCmdlet.ShouldProcess("ScheduleLink", "Register schedule to runbook")) {
        Register-AzAutomationScheduledRunbook -ResourceGroupName $ResourceGroup `
            -AutomationAccountName $AutomationAccountName `
            -RunbookName "Sync-MDE-ServerTagsBySubscription" `
            -ScheduleName "Daily-MDE-ServerTags-Sync" `
            -ErrorAction Stop | Out-Null
        Write-OK "Runbook linked to daily schedule"
    }

    # ── Summary ───────────────────────────────────────────────────────────────
    Write-Host ""
    Write-Host "  ┌──────────────────────────────────────────────────────────┐" -ForegroundColor Green
    Write-Host "  │  Deployment complete — 10/10 stages processed            │" -ForegroundColor Green
    Write-Host "  │  Errors: $("{0,3}" -f $script:Errors)                                       │" -ForegroundColor $(if ($script:Errors -gt 0) { "Red" } else { "Green" })
    Write-Host "  │                                                          │" -ForegroundColor Green
    Write-Host "  │  Automation Account : $AutomationAccountName" -ForegroundColor White
    Write-Host "  │  Resource Group     : $ResourceGroup" -ForegroundColor White
    Write-Host "  │  Schedule           : Daily at $ScheduleTime UTC" -ForegroundColor White
    Write-Host "  │  ReportOnly Mode    : $ReportOnly" -ForegroundColor White
    Write-Host "  └──────────────────────────────────────────────────────────┘" -ForegroundColor Green
}
catch {
    Write-Host ""
    Write-Host "  [FATAL] Stage $($script:Stage): $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  Stack : $($_.ScriptStackTrace)" -ForegroundColor DarkRed
    throw
}
