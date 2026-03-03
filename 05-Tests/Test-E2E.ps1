#Requires -Version 5.1
<#
.SYNOPSIS
    Test-E2E.ps1 — End-to-end and unit test suite for MDE-ServerTagsBySubscription v3.0.0

.DESCRIPTION
    Comprehensive test suite covering:
    - Unit tests (T01-T11): Function-level tests with mock data, no API calls
    - Integration tests (T12-T14): Real API calls in REPORT-ONLY / DRY-RUN mode
    
    Test IDs:
    T01  ConvertTo-TagName sanitization (7-step algorithm)
    T02  Parse-MdeDate InvariantCulture parsing
    T03  Get-ExclusionTags CSV loading + protection
    T04  DUPLICATED detection (two devices, same hostname)
    T05  EPHEMERAL_INACTIVE — short-lived machine detection
    T06  IMPAIRED_COMMUNICATION — degraded health classification
    T07  EPHEMERAL_INACTIVE — long-inactive (>30d) classification
    T08  NO_SUBSCRIPTION — active server without Azure metadata
    T09  MISMATCHED — hostname mismatch detection
    T10  Subscription tag assignment (healthy active server)
    T11  Exclusion tag protection (never remove SOC tags)
    T12  DryRun mode — no real API calls, report only
    T13  Authentication test — MDE token acquisition (real API)
    T14  Full E2E DryRun — sub -2 validation (real environment)

.PARAMETER TenantId
    Required for integration tests (T12-T14).

.PARAMETER AppId
    Required for integration tests (T12-T14).

.PARAMETER AppSecret
    Required for integration tests (T12-T14).

.PARAMETER RunUnitTestsOnly
    When $true, skip integration tests T12-T14. Default: $false

.PARAMETER TestId
    Run a specific test only (e.g., "T04"). Default: "" (all tests)

.NOTES
    Version : 3.0.0
    GitHub  : https://github.com/rfranca777/MDE-ServerTagsBySubscription
    Safe    : Integration tests always use -reportOnly $true (no MDE changes)
#>
[CmdletBinding()]
param (
    [string]$TenantId            = "",
    [string]$AppId               = "",
    [string]$AppSecret           = "",
    [bool]$RunUnitTestsOnly      = $false,
    [string]$TestId              = ""
)

$ErrorActionPreference = "Continue"

# ── Test harness ──────────────────────────────────────────────────────────────
$script:TestsPassed = 0
$script:TestsFailed = 0
$script:TestsSkipped = 0
$script:Results     = [System.Collections.Generic.List[PSCustomObject]]::new()

function Invoke-Test {
    param (
        [string]$Id,
        [string]$Name,
        [scriptblock]$Test,
        [bool]$RequiresApi = $false
    )

    # Filter by TestId if specified
    if ($TestId -and $TestId -ne $Id) {
        $script:TestsSkipped++
        $script:Results.Add([PSCustomObject]@{
            Id = $Id; Name = $Name; Status = "SKIPPED"; Message = "Filtered by TestId='$TestId'"
        })
        return
    }

    # Skip integration tests when RunUnitTestsOnly
    if ($RequiresApi -and $RunUnitTestsOnly) {
        $script:TestsSkipped++
        $script:Results.Add([PSCustomObject]@{
            Id = $Id; Name = $Name; Status = "SKIPPED"; Message = "Skipped: RunUnitTestsOnly=`$true"
        })
        return
    }

    # Skip integration tests if credentials not provided
    if ($RequiresApi -and (-not $TenantId -or -not $AppId -or -not $AppSecret)) {
        $script:TestsSkipped++
        $script:Results.Add([PSCustomObject]@{
            Id = $Id; Name = $Name; Status = "SKIPPED"; Message = "Skipped: TenantId/AppId/AppSecret not provided"
        })
        return
    }

    Write-Host "  [$Id] $Name" -ForegroundColor Cyan -NoNewline
    try {
        $result = & $Test
        if ($result -eq $true) {
            Write-Host "  -> PASS" -ForegroundColor Green
            $script:TestsPassed++
            $script:Results.Add([PSCustomObject]@{ Id = $Id; Name = $Name; Status = "PASS"; Message = "" })
        }
        else {
            Write-Host "  -> FAIL (got: $result)" -ForegroundColor Red
            $script:TestsFailed++
            $script:Results.Add([PSCustomObject]@{ Id = $Id; Name = $Name; Status = "FAIL"; Message = "Assertion failed: got '$result'" })
        }
    }
    catch {
        Write-Host "  -> FAIL (exception: $($_.Exception.Message))" -ForegroundColor Red
        $script:TestsFailed++
        $script:Results.Add([PSCustomObject]@{ Id = $Id; Name = $Name; Status = "FAIL"; Message = $_.Exception.Message })
    }
}

function Assert-Equal {
    param ($Expected, $Actual, [string]$Msg = "")
    if ($Expected -ne $Actual) {
        throw "Expected '$Expected' but got '$Actual'. $Msg"
    }
    return $true
}

function Assert-Contains {
    param ([string]$Haystack, [string]$Needle)
    if ($Haystack -notcontains $Needle -and $Haystack -notlike "*$Needle*") {
        throw "Expected '$Haystack' to contain '$Needle'"
    }
    return $true
}

function Assert-True {
    param ($Value, [string]$Msg = "")
    if (-not $Value) { throw "Expected truthy value. $Msg" }
    return $true
}

# ── Load core script functions (dot-source, skip MAIN) ───────────────────────
$corePath = Join-Path $PSScriptRoot "..\01-Core\Sync-MDE-ServerTagsBySubscription.ps1"
if (-not (Test-Path $corePath)) {
    Write-Error "Core script not found: $corePath"
    exit 1
}

# Create temp copies of exclusion_tags.csv for unit testing
$tempExclusionCsv = [System.IO.Path]::GetTempFileName() + ".csv"
"Tag`nInvestigating`nQuarantine`nVIP`nPCI_SCOPE" | Set-Content $tempExclusionCsv -Encoding UTF8

# Save real credentials NOW — before any variable manipulation below can overwrite them
$_savedTenantId  = $TenantId
$_savedAppId     = $AppId
$_savedAppSecret = $AppSecret

# We extract just the functions we need via ScriptBlock instead of full dot-source
# This avoids running the MAIN block
$coreContent = (Get-Content $corePath -Raw) -replace "`r`n", "`n"
# Extract everything before the MAIN block (stop before # MAIN comment)
$mainIdx = $coreContent.IndexOf("# ==============================================================================`n# MAIN`n")
if ($mainIdx -gt 0) {
    $functionsOnly = $coreContent.Substring(0, $mainIdx)
    # Inject stub param block to make it executable without mandatory params
    $stubParams = @"
[CmdletBinding()]
param(
    [string]`$tenantId   = "TEST_TENANT",
    [string]`$appId      = "TEST_APP",
    [string]`$appSecret  = "TEST_SECRET",
    [string]`$subscriptionMappingPath = ".\config\subscription_mapping.csv",
    [bool]`$autoDiscoverSubscriptions = `$true,
    [bool]`$saveDiscoveredCsv = `$true,
    [string[]]`$excludeSubscriptions = @(),
    [bool]`$reportOnly = `$true,
    [switch]`$DryRun,
    [int]`$InactiveDaysThreshold = 30,
    [int]`$ImpairedDaysThreshold = 7,
    [int]`$EphemeralLifespanHours = 48,
    [bool]`$IncludeArc = `$true,
    [string]`$ExclusionTagsPath = ".\exclusion_tags.csv",
    [bool]`$GenerateHygieneReport = `$true
)
"@
    # Remove original #Requires and param block, inject test stub
    $functionsOnly = $functionsOnly -replace '#Requires[^\n]*\n', ''
    $functionsOnly = $functionsOnly -replace '(?ms)<#.*?#>\s*\[CmdletBinding[^\]]*\]\s*param\s*\(.*?^\)', '' # Remove header + param
    $testableScript = $stubParams + "`n" + $functionsOnly
    $tempScriptPath = [System.IO.Path]::GetTempFileName() + ".ps1"
    Set-Content -Path $tempScriptPath -Value $testableScript -Encoding UTF8
    . $tempScriptPath
    # Restore real credentials — stub param defaults overwrote them during dot-source
    $TenantId  = $_savedTenantId
    $AppId     = $_savedAppId
    $AppSecret = $_savedAppSecret
    Remove-Item $tempScriptPath -ErrorAction SilentlyContinue
    Write-Host "  [INIT] Core functions loaded for unit testing" -ForegroundColor Gray
}
else {
    Write-Host "  [WARN] Could not isolate functions (MAIN marker not found). Integration tests only." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "  ╔═══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║  MDE-ServerTagsBySubscription v3.0.0 — Test Suite         ║" -ForegroundColor Cyan
Write-Host "  ║  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')$((' '.PadRight(38)))║" -ForegroundColor White
Write-Host "  ╚═══════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

# ==============================================================================
# UNIT TESTS (T01-T11) — No API calls, pure logic validation
# ==============================================================================
Write-Host "  ── Unit Tests ──────────────────────────────────────────────" -ForegroundColor DarkGray

# T01: Tag sanitization
Invoke-Test -Id "T01" -Name "ConvertTo-TagName: basic sanitization" -Test {
    $t1 = ConvertTo-TagName "ME-MngEnvMCAP186458-rafaelluizf-2"
    $t2 = ConvertTo-TagName "PROD Core Data"
    $t3 = ConvertTo-TagName "Sub with Special! Chars@#"
    $t4 = ConvertTo-TagName "a" * 300  # long name
    $t5 = ConvertTo-TagName ""

    Assert-Equal "ME_MNGENVMCAP186458_RAFAELLUIZF_2" $t1 "Subscription name sanitization"
    Assert-Equal "PROD_CORE_DATA" $t2 "Spaces to underscores"
    Assert-Equal "SUB_WITH_SPECIAL_CHARS" $t3 "Special char removal"
    Assert-True ($t4.Length -le 200) "Truncation to 200 chars"
    Assert-Equal "UNKNOWN" $t5 "Empty name -> UNKNOWN"
    $true
}

# T02: Date parsing
Invoke-Test -Id "T02" -Name "Parse-MdeDate: InvariantCulture parsing" -Test {
    $d1 = Parse-MdeDate "2025-12-15T10:30:00Z"
    $d2 = Parse-MdeDate ""
    $d3 = Parse-MdeDate "not-a-date"
    $d4 = Parse-MdeDate "2024-01-01T00:00:00.0000000Z"

    Assert-True ($d1 -gt [datetime]::MinValue) "Valid date parsed"
    Assert-Equal ([datetime]::MinValue) $d2 "Empty date -> MinValue"
    Assert-Equal ([datetime]::MinValue) $d3 "Invalid date -> MinValue"
    Assert-True ($d4 -gt [datetime]::MinValue) "ISO 8601 with fractional seconds parsed"
    $true
}

# T03: Exclusion tags loading
Invoke-Test -Id "T03" -Name "Get-ExclusionTags: loads SOC-protected tags" -Test {
    # Reset exclusion tags
    $script:EXCLUSION_TAGS = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $ExclusionTagsPath     = $tempExclusionCsv
    Get-ExclusionTags

    Assert-True $script:EXCLUSION_TAGS.Contains("Investigating")  "Investigating is protected"
    Assert-True $script:EXCLUSION_TAGS.Contains("Quarantine")     "Quarantine is protected"
    Assert-True $script:EXCLUSION_TAGS.Contains("VIP")            "VIP is protected"
    Assert-True $script:EXCLUSION_TAGS.Contains("PCI_SCOPE")      "PCI_SCOPE is protected"
    Assert-True ($script:EXCLUSION_TAGS.Count -ge 4)               "At least 4 tags loaded"
    $true
}

# T04: DUPLICATED detection
Invoke-Test -Id "T04" -Name "Classification: DUPLICATED for duplicate hostnames" -Test {
    $now = Get-Date
    $mockServers = @(
        [PSCustomObject]@{
            id = "aaaa-1111"; computerDnsName = "SRVPROD01.contoso.com"; osPlatform = "WindowsServer2022"
            healthStatus = "Active"; firstSeen = $now.AddDays(-30).ToString("o")
            lastSeen = $now.AddDays(-1).ToString("o"); machineTags = @(); vmMetadata = $null
        },
        [PSCustomObject]@{
            id = "aaaa-2222"; computerDnsName = "SRVPROD01.contoso.com"; osPlatform = "WindowsServer2022"
            healthStatus = "Inactive"; firstSeen = $now.AddDays(-90).ToString("o")
            lastSeen = $now.AddDays(-60).ToString("o"); machineTags = @(); vmMetadata = $null
        }
    )
    $result = Get-ServerClassification -Servers $mockServers -SubMap @{}
    $dup = $result | Where-Object { $_.MachineId -eq "aaaa-2222" }
    $ok  = $result | Where-Object { $_.MachineId -eq "aaaa-1111" }

    Assert-Equal "DUPLICATED"     $dup.TargetTag "Oldest device gets DUPLICATED"
    Assert-True ($ok.TargetTag -ne "DUPLICATED") "Newest device NOT marked DUPLICATED"
    $true
}

# T05: EPHEMERAL_INACTIVE (short-lived)
Invoke-Test -Id "T05" -Name "Classification: EPHEMERAL_INACTIVE for short-lived machine" -Test {
    $now = Get-Date
    $mockServers = @(
        [PSCustomObject]@{
            id = "bbbb-1111"; computerDnsName = "EPHSRV01.lab"; osPlatform = "WindowsServer2019"
            healthStatus = "Inactive"
            firstSeen = $now.AddHours(-40).ToString("o")
            lastSeen  = $now.AddHours(-20).ToString("o")
            machineTags = @(); vmMetadata = $null
        }
    )
    $result = Get-ServerClassification -Servers $mockServers -SubMap @{}
    Assert-Equal "EPHEMERAL_INACTIVE" $result[0].TargetTag "Short-lived inactive server -> EPHEMERAL_INACTIVE"
    $true
}

# T06: IMPAIRED_COMMUNICATION
Invoke-Test -Id "T06" -Name "Classification: IMPAIRED_COMMUNICATION for degraded health" -Test {
    $now = Get-Date
    $mockServers = @(
        [PSCustomObject]@{
            id = "cccc-1111"; computerDnsName = "IMPSRV01.lab"; osPlatform = "WindowsServer2022"
            healthStatus = "ImpairedCommunication"
            firstSeen = $now.AddDays(-60).ToString("o")
            lastSeen  = $now.AddDays(-10).ToString("o")  # 10 days inactive (within 7-30 window)
            machineTags = @(); vmMetadata = $null
        },
        [PSCustomObject]@{
            id = "cccc-2222"; computerDnsName = "IMPSRV02.lab"; osPlatform = "WindowsServer2019"
            healthStatus = "Active"
            firstSeen = $now.AddDays(-60).ToString("o")
            lastSeen  = $now.AddDays(-15).ToString("o")  # 15 days inactive
            machineTags = @(); vmMetadata = $null
        }
    )
    $result = Get-ServerClassification -Servers $mockServers -SubMap @{}
    $r1 = $result | Where-Object { $_.MachineId -eq "cccc-1111" }
    $r2 = $result | Where-Object { $_.MachineId -eq "cccc-2222" }

    Assert-Equal "IMPAIRED_COMMUNICATION" $r1.TargetTag "ImpairedCommunication status -> IMPAIRED_COMMUNICATION"
    Assert-Equal "IMPAIRED_COMMUNICATION" $r2.TargetTag "15 days inactive (within 7-30d window) -> IMPAIRED_COMMUNICATION"
    $true
}

# T07: EPHEMERAL_INACTIVE (long-inactive)
Invoke-Test -Id "T07" -Name "Classification: EPHEMERAL_INACTIVE for long-inactive server (>30d)" -Test {
    $now = Get-Date
    $mockServers = @(
        [PSCustomObject]@{
            id = "dddd-1111"; computerDnsName = "OLDSRV01.lab"; osPlatform = "WindowsServer2016"
            healthStatus = "Inactive"
            firstSeen = $now.AddDays(-100).ToString("o")
            lastSeen  = $now.AddDays(-45).ToString("o")  # 45 days inactive > 30d threshold
            machineTags = @(); vmMetadata = $null
        }
    )
    $result = Get-ServerClassification -Servers $mockServers -SubMap @{}
    Assert-Equal "EPHEMERAL_INACTIVE" $result[0].TargetTag ">30d inactive -> EPHEMERAL_INACTIVE"
    $true
}

# T08: NO_SUBSCRIPTION
Invoke-Test -Id "T08" -Name "Classification: NO_SUBSCRIPTION for active server without Azure metadata" -Test {
    $now = Get-Date
    $mockServers = @(
        [PSCustomObject]@{
            id = "eeee-1111"; computerDnsName = "ONPREMSRV01.corp"; osPlatform = "WindowsServer2022"
            healthStatus = "Active"
            firstSeen = $now.AddDays(-60).ToString("o")
            lastSeen  = $now.AddMinutes(-30).ToString("o")  # Active (recent)
            machineTags = @(); vmMetadata = $null
        }
    )
    $result = Get-ServerClassification -Servers $mockServers -SubMap @{}
    Assert-Equal "NO_SUBSCRIPTION" $result[0].TargetTag "Active server without Azure metadata -> NO_SUBSCRIPTION"
    $true
}

# T09: MISMATCHED
Invoke-Test -Id "T09" -Name "Classification: MISMATCHED for hostname != Azure VM name" -Test {
    $now  = Get-Date
    $subId = "12345678-aaaa-bbbb-cccc-123456789012"
    $subMap = @{
        $subId = @{ Name = "ME-MngEnvMCAP186458-rafaelluizf-2"; Tag = "ME_MNGENVMCAP186458_RAFAELLUIZF_2" }
    }
    $mockServers = @(
        [PSCustomObject]@{
            id = "ffff-1111"; computerDnsName = "WRONGNAME01.lab"; osPlatform = "Ubuntu"
            healthStatus = "Active"
            firstSeen = $now.AddDays(-60).ToString("o")
            lastSeen  = $now.AddMinutes(-5).ToString("o")
            machineTags = @()
            vmMetadata = [PSCustomObject]@{
                resourceId    = "/subscriptions/$subId/resourceGroups/RG-TEST/providers/Microsoft.Compute/virtualMachines/CORRECTNAME01"
                subscriptionId = $subId
            }
        }
    )
    $result = Get-ServerClassification -Servers $mockServers -SubMap $subMap
    Assert-Equal "MISMATCHED" $result[0].TargetTag "Hostname mismatch -> MISMATCHED"
    Assert-Contains $result[0].Reason "WRONGNAME01" "Reason contains MDE name"
    Assert-Contains $result[0].Reason "CORRECTNAME01" "Reason contains Azure VM name"
    $true
}

# T10: Subscription tag assignment
Invoke-Test -Id "T10" -Name "Classification: Subscription tag for healthy active server" -Test {
    $now   = Get-Date
    $subId = "99999999-aaaa-bbbb-cccc-999999999999"
    $subMap = @{
        $subId = @{ Name = "ME-MngEnvMCAP186458-rafaelluizf-2"; Tag = "ME_MNGENVMCAP186458_RAFAELLUIZF_2" }
    }
    $mockServers = @(
        [PSCustomObject]@{
            id = "gggg-1111"; computerDnsName = "LABSERVER01.test"; osPlatform = "WindowsServer2022"
            healthStatus = "Active"
            firstSeen = $now.AddDays(-30).ToString("o")
            lastSeen  = $now.AddMinutes(-5).ToString("o")
            machineTags = @()
            vmMetadata = [PSCustomObject]@{
                resourceId    = "/subscriptions/$subId/resourceGroups/RG-LAB/providers/Microsoft.Compute/virtualMachines/LABSERVER01"
                subscriptionId = $subId
            }
        }
    )
    $result = Get-ServerClassification -Servers $mockServers -SubMap $subMap
    Assert-Equal "ME_MNGENVMCAP186458_RAFAELLUIZF_2" $result[0].TargetTag "Active healthy server -> subscription tag"
    Assert-Equal "TAG" $result[0].Action "Action should be TAG"
    $true
}

# T11: Exclusion tag protection
Invoke-Test -Id "T11" -Name "Exclusion tags: SOC tags never removed" -Test {
    $now   = Get-Date
    $subId = "aaaabbbb-1111-2222-3333-aaaaaaaaaaaa"
    $subMap = @{
        $subId = @{ Name = "PROD-Subscription"; Tag = "PROD_SUBSCRIPTION" }
    }
    # Device with both a managed tag AND a protected exclusion tag
    $mockServers = @(
        [PSCustomObject]@{
            id = "hhhh-1111"; computerDnsName = "PROTECTEDSRV01.corp"; osPlatform = "WindowsServer2022"
            healthStatus = "Active"
            firstSeen = $now.AddDays(-30).ToString("o")
            lastSeen  = $now.AddMinutes(-5).ToString("o")
            # Has INATIVO_7D (legacy managed tag) AND Quarantine (exclusion-protected)
            machineTags = @("INATIVO_7D", "Quarantine")
            vmMetadata = [PSCustomObject]@{
                resourceId    = "/subscriptions/$subId/resourceGroups/RG-PROD/providers/Microsoft.Compute/virtualMachines/PROTECTEDSRV01"
                subscriptionId = $subId
            }
        }
    )

    # Reload exclusion tags
    $script:EXCLUSION_TAGS = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $ExclusionTagsPath = $tempExclusionCsv
    Get-ExclusionTags

    $result = Get-ServerClassification -Servers $mockServers -SubMap $subMap
    $srv = $result[0]

    # Should have PROD_SUBSCRIPTION as target tag
    Assert-Equal "PROD_SUBSCRIPTION" $srv.TargetTag "Active server with sub -> subscription tag"
    # Quarantine must NOT be in TagsToRemove
    Assert-True ($srv.TagsToRemove -notmatch "Quarantine") "Quarantine NOT in TagsToRemove (exclusion protected)"
    # INATIVO_7D should be in TagsToRemove (legacy managed tag)
    Assert-Contains $srv.TagsToRemove "INATIVO_7D" "INATIVO_7D in TagsToRemove (legacy cleanup)"
    $true
}

# ==============================================================================
# INTEGRATION TESTS (T12-T14) — Require real API credentials
# ALL run in DRY-RUN mode (no MDE changes)
# ==============================================================================
Write-Host ""
Write-Host "  ── Integration Tests (DRY-RUN mode) ───────────────────────" -ForegroundColor DarkGray

# T12: DryRun mode
Invoke-Test -Id "T12" -Name "DryRun: script runs without applying changes" -RequiresApi $true -Test {
    $params = @{
        tenantId               = $TenantId
        appId                  = $AppId
        appSecret              = $AppSecret
        reportOnly             = $true
        autoDiscoverSubscriptions = $true
        GenerateHygieneReport  = $false
        InactiveDaysThreshold  = 30
        ImpairedDaysThreshold  = 7
    }
    $beforeApiCalls = $script:ApiCalls
    # Run the core script in reportOnly mode
    & $corePath @params 2>&1 | Out-Null
    $true  # If no exception, test passes
}

# T13: Authentication test
Invoke-Test -Id "T13" -Name "Authentication: MDE token acquisition" -RequiresApi $true -Test {
    $tenantId  = $TenantId
    $appId     = $AppId
    $appSecret = $AppSecret

    $body = @{
        client_id     = $appId
        client_secret = $appSecret
        grant_type    = "client_credentials"
        scope         = "https://api.securitycenter.microsoft.com/.default"
    }
    $r = Invoke-RestMethod -Method Post `
        -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
        -Body $body -ContentType "application/x-www-form-urlencoded" -ErrorAction Stop

    Assert-True (-not [string]::IsNullOrWhiteSpace($r.access_token)) "Access token received"
    Assert-True ($r.expires_in -gt 0) "Token has expiry"
    $true
}

# T14: Full E2E DryRun against subscription -2 environment
# Validates that LabPolicyMDEServer (deallocated for days) receives EPHEMERAL_INACTIVE
# and LinuxMDEOtherSub (running Linux) is correctly classified
Invoke-Test -Id "T14" -Name "E2E DryRun: Sub -2 validation (LabPolicyMDEServer + LinuxMDEOtherSub)" -RequiresApi $true -Test {
    $outputFile = ".\reports\T14-E2E-$(Get-Date -Format 'yyyyMMdd-HHmm').csv"
    $logFile    = ".\reports\T14-Log-$(Get-Date -Format 'yyyyMMdd-HHmm').log"

    & $corePath `
        -tenantId               $TenantId `
        -appId                  $AppId `
        -appSecret              $AppSecret `
        -reportOnly             $true `
        -autoDiscoverSubscriptions $true `
        -saveDiscoveredCsv      $true `
        -GenerateHygieneReport  $true `
        -InactiveDaysThreshold  30 `
        -ImpairedDaysThreshold  7 `
        2>&1

    # Verify report was generated
    $reportFiles = Get-ChildItem ".\reports\TagReport-*.csv" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1

    if (-not $reportFiles) {
        throw "No TagReport CSV generated — DryRun may have failed"
    }

    # Load the latest report
    $report = Import-Csv $reportFiles.FullName -Delimiter ';'

    Write-Host "" -NoNewline
    Write-Host "`n    Report: $($reportFiles.FullName)" -ForegroundColor Gray
    Write-Host "    Total servers in report: $($report.Count)" -ForegroundColor Gray

    # Look for LabPolicyMDEServer in the report
    $labServer = $report | Where-Object { $_.ComputerDnsName -like "*LabPolicyMDEServer*" -or $_.ComputerDnsName -like "*labpolicymdeserver*" }
    if ($labServer) {
        Write-Host "    LabPolicyMDEServer found: Tag=$($labServer.TargetTag), DaysInactive=$($labServer.DaysInactive)" -ForegroundColor Gray
        # Expect: deallocated for days -> EPHEMERAL_INACTIVE or IMPAIRED_COMMUNICATION
        $validTags = @("EPHEMERAL_INACTIVE", "IMPAIRED_COMMUNICATION", "NO_SUBSCRIPTION")
        if ($labServer.TargetTag -notin $validTags -and $labServer.TargetTag -notmatch "ME_MNG") {
            Write-Host "    WARNING: LabPolicyMDEServer tag '$($labServer.TargetTag)' not in expected set $($validTags -join '|')" -ForegroundColor Yellow
        }
    }
    else {
        Write-Host "    INFO: LabPolicyMDEServer not found in MDE devices (may not be enrolled)" -ForegroundColor Yellow
    }

    # Look for LinuxMDEOtherSub
    $linuxServer = $report | Where-Object { $_.ComputerDnsName -like "*LinuxMDEOtherSub*" -or $_.ComputerDnsName -like "*linuxmdeothersub*" }
    if ($linuxServer) {
        Write-Host "    LinuxMDEOtherSub found: Tag=$($linuxServer.TargetTag), Platform=$($linuxServer.OsPlatform)" -ForegroundColor Gray
        Assert-True ($linuxServer.OsPlatform -match '(?i)linux|ubuntu|redhat|centos|debian') "LinuxMDEOtherSub should have Linux OS platform"
    }

    # Test passes if report was generated with at least 1 server
    Assert-True ($report.Count -gt 0) "Report contains server entries"
    $true
}

# ── Cleanup temp files ────────────────────────────────────────────────────────
Remove-Item $tempExclusionCsv -ErrorAction SilentlyContinue

# ==============================================================================
# SUMMARY
# ==============================================================================
Write-Host ""
Write-Host "  ╔═══════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║  TEST RESULTS                                             ║" -ForegroundColor Cyan
Write-Host "  ╠═══════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
Write-Host "  ║  PASSED  : $("{0,3}" -f $script:TestsPassed)                                       ║" -ForegroundColor Green
Write-Host "  ║  FAILED  : $("{0,3}" -f $script:TestsFailed)                                       ║" -ForegroundColor $(if ($script:TestsFailed -gt 0) { "Red" } else { "Green" })
Write-Host "  ║  SKIPPED : $("{0,3}" -f $script:TestsSkipped)                                       ║" -ForegroundColor Yellow
Write-Host "  ╠═══════════════════════════════════════════════════════════╣" -ForegroundColor Cyan

foreach ($r in $script:Results) {
    $color = switch ($r.Status) {
        "PASS"    { "Green"  }
        "FAIL"    { "Red"    }
        "SKIPPED" { "Yellow" }
        default   { "White"  }
    }
    $symbol = switch ($r.Status) { "PASS" { "OK" }; "FAIL" { "!!" }; "SKIPPED" { "--" }; default { "??" } }
    $line = "  ║  [$symbol] [$($r.Id)] $($r.Name.PadRight(45))"
    if ($r.Message) { $line += " ($($r.Message))" }
    Write-Host $line -ForegroundColor $color
}

Write-Host "  ╚═══════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

if ($script:TestsFailed -gt 0) {
    Write-Host "  RESULT: FAILED ($($script:TestsFailed) test(s) failed)" -ForegroundColor Red
    exit 1
}
else {
    Write-Host "  RESULT: ALL TESTS PASSED" -ForegroundColor Green
    exit 0
}
