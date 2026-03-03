#Requires -Version 5.1
<#
.SYNOPSIS
    MDE-ServerTagsBySubscription v3.0.0 — Server Hygiene and Subscription Tagging Engine.

.DESCRIPTION
    Server-only scoped MDE tagging engine. Assigns exactly ONE managed tag per Windows Server
    or Linux VM registered in Microsoft Defender for Endpoint, based on its Azure Subscription
    affiliation and communication health.

    TAG TAXONOMY v3.0
    ─────────────────────────────────────────────────────────────────────────────
    {SUBSCRIPTION_NAME}      Active, healthy server — tag = sanitized subscription name
    DUPLICATED               Same hostname, multiple machineIds — oldest/stale copy
    EPHEMERAL_INACTIVE       Short-lived machine (<=48h) OR inactive >= InactiveDaysThreshold
    IMPAIRED_COMMUNICATION   Degraded health or no-comm in [ImpairedDays, InactiveDays) range
    NO_SUBSCRIPTION          Active server with no Azure subscription metadata
    MISMATCHED               Active server with sub metadata but hostname != Azure VM name
    ─────────────────────────────────────────────────────────────────────────────

    IMPROVEMENTS VS v2.2.0 (Sync-MDE-ServerTags-BySubscription.ps1)
    [+] New spec-aligned tag taxonomy: DUPLICATED, EPHEMERAL_INACTIVE, IMPAIRED_COMMUNICATION,
        NO_SUBSCRIPTION, MISMATCHED
    [+] exclusion_tags.csv: SOC-protected tags (Quarantine, VIP, etc.) NEVER removed
    [+] -DryRun switch (alias for -reportOnly)
    [+] -InactiveDaysThreshold parameter (default: 30 days)
    [+] -ImpairedDaysThreshold parameter (default: 7 days)
    [+] -EphemeralLifespanHours parameter (default: 48 hours)
    [+] Exponential backoff on 429 rate-limit (30s, 60s, 120s, 240s, max 300s)
    [+] Monthly hygiene report (CSV + ASCII summary)
    [+] MISMATCHED detection (Azure VM name vs MDE computerDnsName)
    [+] NO_SUBSCRIPTION tag for servers without Azure linkage
    [+] Legacy tag cleanup (removes v2.x tags: DUPLICADA_EXCLUIR, EFEMERO, INATIVO_40D, INATIVO_7D)
    [+] VMSS auto-exclusion from duplicate detection
    [=] Preserved: 4-level subscription discovery (CSV->ARM->AzCLI->MDE metadata)
    [=] Preserved: Bulk API with 25-device batches + individual fallback
    [=] Preserved: Full pagination support (nextLink)
    [=] Preserved: All v2.2 parameter names (backward compatible additions only)

    CLASSIFICATION PRIORITY TREE
    P1  DUPLICATED            Same hostname, multiple MDE records -> oldest by lastSeen
    P2  EPHEMERAL_INACTIVE    lifespanHours <= EphemeralLifespanHours AND inactive AND no sub
    P3  IMPAIRED_COMMUNICATION HealthStatus=ImpairedCommunication OR daysInactive in [7d, 30d)
    P4  EPHEMERAL_INACTIVE    daysInactive >= InactiveDaysThreshold (long-inactive)
    P5a {SUBSCRIPTION_NAME}   Active, sub mapped, hostname matches Azure VM name
    P5b MISMATCHED            Active, sub found in metadata, hostname != Azure VM name
    P5c NO_SUBSCRIPTION       Active, no Azure subscription metadata at all

    PERMISSIONS REQUIRED
    - Machine.ReadWrite.All   (MDE API — read devices, apply tags)
    - SecurityRecommendations.Read.All  (optional — advanced health checks)
    - Reader RBAC on Azure subscriptions  (optional — ARM discovery, ARM token)
    - Device.Read.All   (optional — Entra/Graph enrichment)

.PARAMETER tenantId
    Azure AD Tenant ID (GUID).

.PARAMETER appId
    App Registration Client ID with Machine.ReadWrite.All and MDE permissions.

.PARAMETER appSecret
    App Registration Client Secret.

.PARAMETER subscriptionMappingPath
    Path to subscription_mapping.csv (columns: subscriptionId;subscriptionName).
    Auto-created on first run when autoDiscoverSubscriptions=$true.
    Default: .\config\subscription_mapping.csv

.PARAMETER autoDiscoverSubscriptions
    Auto-discover subscriptions via 4-level cascade:
    Level 1: CSV file -> Level 2: ARM API -> Level 3: Azure CLI -> Level 4: MDE metadata.
    Default: $true

.PARAMETER saveDiscoveredCsv
    Persist discovered subscriptions to subscriptionMappingPath for future runs. Default: $true

.PARAMETER excludeSubscriptions
    Array of subscription GUIDs to exclude from all processing.

.PARAMETER reportOnly
    SIMULATION mode: analyze tags and generate reports, but apply NO changes to MDE.
    Default: $true (safe default — always verify with reportOnly first).

.PARAMETER DryRun
    Switch alias for -reportOnly. When specified, enables simulation mode regardless of
    the -reportOnly parameter value.

.PARAMETER InactiveDaysThreshold
    Days of inactivity that trigger EPHEMERAL_INACTIVE classification (long-inactive variant).
    Servers inactive >= this threshold are tagged EPHEMERAL_INACTIVE.
    Default: 30 days.

.PARAMETER ImpairedDaysThreshold
    Days of inactivity that trigger IMPAIRED_COMMUNICATION classification.
    Servers inactive in [ImpairedDaysThreshold, InactiveDaysThreshold) range get this tag.
    Default: 7 days.

.PARAMETER EphemeralLifespanHours
    Maximum total lifespan (hours, from firstSeen to lastSeen) to classify a machine as
    short-lived EPHEMERAL_INACTIVE. Only applies when machine is also inactive.
    Default: 48 hours.

.PARAMETER IncludeArc
    Include Azure Arc-connected servers in the classification pipeline.
    When $false, Arc servers without vmMetadata.resourceId are excluded.
    Default: $true

.PARAMETER ExclusionTagsPath
    Path to CSV file with Tag column containing SOC-protected tag names.
    These tags are NEVER removed, regardless of classification outcome.
    Default: .\exclusion_tags.csv

.PARAMETER GenerateHygieneReport
    Generate monthly hygiene report CSV and ASCII summary after classification.
    Reports are written to .\reports\ directory. Default: $true

.EXAMPLE
    # Dry-run simulation — no MDE changes, full report generated
    .\Sync-MDE-ServerTagsBySubscription.ps1 `
        -tenantId  "11111111-aaaa-bbbb-cccc-111111111111" `
        -appId     "22222222-aaaa-bbbb-cccc-222222222222" `
        -appSecret "YOUR_SECRET" `
        -DryRun

.EXAMPLE
    # Live execution with auto-subscription discovery
    .\Sync-MDE-ServerTagsBySubscription.ps1 `
        -tenantId  "11111111-aaaa-bbbb-cccc-111111111111" `
        -appId     "22222222-aaaa-bbbb-cccc-222222222222" `
        -appSecret "YOUR_SECRET" `
        -autoDiscoverSubscriptions $true `
        -reportOnly $false

.EXAMPLE
    # Custom inactivity thresholds — 45-day ephemeral, 14-day impaired
    .\Sync-MDE-ServerTagsBySubscription.ps1 `
        -tenantId  "11111111-aaaa-bbbb-cccc-111111111111" `
        -appId     "22222222-aaaa-bbbb-cccc-222222222222" `
        -appSecret "YOUR_SECRET" `
        -InactiveDaysThreshold 45 `
        -ImpairedDaysThreshold 14 `
        -reportOnly $false

.EXAMPLE
    # Exclude a specific subscription from processing
    .\Sync-MDE-ServerTagsBySubscription.ps1 `
        -tenantId  "11111111-aaaa-bbbb-cccc-111111111111" `
        -appId     "22222222-aaaa-bbbb-cccc-222222222222" `
        -appSecret "YOUR_SECRET" `
        -excludeSubscriptions @("33333333-aaaa-bbbb-cccc-333333333333") `
        -DryRun

.NOTES
    Version     : 3.0.0
    Project     : MDE-ServerTagsBySubscription
    Author      : Rafael Franca
    GitHub      : https://github.com/rfranca777/MDE-ServerTagsBySubscription
    Based on    : Sync-MDE-ServerTags-BySubscription.ps1 v2.2.0 (MDE-ServerTags project)
    Requires    : PowerShell 5.1+
    Safe Mode   : -reportOnly $true (DEFAULT) — generates full analysis without changes
    Last Update : 2026-02-19
#>
[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$tenantId,

    [Parameter(Mandatory = $true)]
    [string]$appId,

    [Parameter(Mandatory = $true)]
    [string]$appSecret,

    [Parameter(Mandatory = $false)]
    [string]$subscriptionMappingPath = ".\config\subscription_mapping.csv",

    [Parameter(Mandatory = $false)]
    [bool]$autoDiscoverSubscriptions = $true,

    [Parameter(Mandatory = $false)]
    [bool]$saveDiscoveredCsv = $true,

    [Parameter(Mandatory = $false)]
    [string[]]$excludeSubscriptions = @(),

    [Parameter(Mandatory = $false)]
    [bool]$reportOnly = $true,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 365)]
    [int]$InactiveDaysThreshold = 30,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 180)]
    [int]$ImpairedDaysThreshold = 7,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 720)]
    [int]$EphemeralLifespanHours = 48,

    [Parameter(Mandatory = $false)]
    [bool]$IncludeArc = $true,

    [Parameter(Mandatory = $false)]
    [string]$ExclusionTagsPath = ".\exclusion_tags.csv",

    [Parameter(Mandatory = $false)]
    [bool]$GenerateHygieneReport = $true
)

# ==============================================================================
# CONFIGURATION
# ==============================================================================
$ErrorActionPreference = "Continue"
$script:Version          = "3.0.0"
$script:RunDate          = Get-Date -Format "yyyy-MM-dd_HH-mm"
$script:RunDateDisplay   = Get-Date -Format "dd/MM/yyyy HH:mm:ss"
$script:ReportDir        = ".\reports"
$script:ReportPath       = "$($script:ReportDir)\TagReport-$($script:RunDate).csv"
$script:HygieneReportPath = "$($script:ReportDir)\HygieneReport-$($script:RunDate).csv"
$script:LogPath          = "$($script:ReportDir)\ServerTags-$($script:RunDate).log"

# Ensure reports directory exists
if (-not (Test-Path $script:ReportDir)) {
    New-Item -ItemType Directory -Path $script:ReportDir -Force | Out-Null
}

# DryRun switch overrides reportOnly
if ($DryRun) { $reportOnly = $true }

# Validate threshold ordering
if ($ImpairedDaysThreshold -ge $InactiveDaysThreshold) {
    Write-Warning "ImpairedDaysThreshold ($ImpairedDaysThreshold) must be < InactiveDaysThreshold ($InactiveDaysThreshold). Adjusting to $([Math]::Max(1, $InactiveDaysThreshold - 1))."
    $ImpairedDaysThreshold = [Math]::Max(1, $InactiveDaysThreshold - 1)
}

# ── Tag constants (v3.0 taxonomy) ──────────────────────────────────────────
$script:TAG_DUPLICATED            = "DUPLICATED"
$script:TAG_EPHEMERAL_INACTIVE    = "EPHEMERAL_INACTIVE"
$script:TAG_IMPAIRED_COMM         = "IMPAIRED_COMMUNICATION"
$script:TAG_NO_SUBSCRIPTION       = "NO_SUBSCRIPTION"
$script:TAG_MISMATCHED            = "MISMATCHED"

# Tags managed by THIS script (v3.0 names — dynamically extended with sub tags)
$script:MANAGED_TAGS = [System.Collections.Generic.List[string]]::new()
$script:MANAGED_TAGS.Add($script:TAG_DUPLICATED)
$script:MANAGED_TAGS.Add($script:TAG_EPHEMERAL_INACTIVE)
$script:MANAGED_TAGS.Add($script:TAG_IMPAIRED_COMM)
$script:MANAGED_TAGS.Add($script:TAG_NO_SUBSCRIPTION)
$script:MANAGED_TAGS.Add($script:TAG_MISMATCHED)

# Legacy tags from v2.x — removed during migration
$script:LEGACY_TAGS = @(
    "DUPLICADA_EXCLUIR",
    "EFEMERO",
    "INATIVO_40D",
    "INATIVO_7D",
    "REVIEW_NEEDED"
)

# SOC-protected exclusion tags (loaded from CSV)
$script:EXCLUSION_TAGS = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

# API counters
$script:ApiCalls    = 0
$script:ApiErrors   = 0
$script:TagsAdded   = 0
$script:TagsRemoved = 0

# Auth tokens
$script:Token            = $null
$script:TokenExpiry      = [datetime]::MinValue
$script:ArmToken         = $null
$script:ArmTokenExpiry   = [datetime]::MinValue
$script:ArmTokenFailed   = $false
$script:SubscriptionSource = "N/A"

# ==============================================================================
# LOGGING
# ==============================================================================
function Write-Log {
    param (
        [string]$Msg,
        [string]$Level = "INFO"
    )
    $ts   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "$ts [$Level] $Msg"
    Add-Content -Path $script:LogPath -Value $line -ErrorAction SilentlyContinue
    switch ($Level) {
        "INFO"  { Write-Host $line -ForegroundColor Cyan }
        "WARN"  { Write-Host $line -ForegroundColor Yellow }
        "ERROR" { Write-Host $line -ForegroundColor Red }
        "OK"    { Write-Host $line -ForegroundColor Green }
        "DEBUG" { Write-Host $line -ForegroundColor DarkGray }
        default { Write-Host $line }
    }
}

# ==============================================================================
# EXCLUSION TAGS — Load SOC-protected tags from CSV
# ==============================================================================
function Get-ExclusionTags {
    if ([string]::IsNullOrWhiteSpace($ExclusionTagsPath) -or -not (Test-Path $ExclusionTagsPath)) {
        Write-Log "exclusion_tags.csv not found at '$ExclusionTagsPath' — no SOC tags protected" -Level WARN
        return
    }
    try {
        $rows = Import-Csv -Path $ExclusionTagsPath -ErrorAction Stop
        foreach ($row in $rows) {
            $tag = $null
            if ($row.PSObject.Properties['Tag'])  { $tag = ($row.Tag  + '').Trim() }
            if ([string]::IsNullOrWhiteSpace($tag)) { continue }
            $null = $script:EXCLUSION_TAGS.Add($tag)
        }
        Write-Log "Exclusion tags loaded: $($script:EXCLUSION_TAGS.Count) protected tags from '$ExclusionTagsPath'" -Level OK
        Write-Log "  Protected: $($script:EXCLUSION_TAGS -join ', ')" -Level DEBUG
    }
    catch {
        Write-Log "Failed to load exclusion_tags.csv: $($_.Exception.Message)" -Level WARN
    }
}

# ==============================================================================
# AUTH — MDE OAuth2 client_credentials
# ==============================================================================
function Get-Token {
    if ($script:Token -and (Get-Date) -lt $script:TokenExpiry) { return $script:Token }

    $body = @{
        client_id     = $appId
        client_secret = $appSecret
        grant_type    = "client_credentials"
        scope         = "https://api.securitycenter.microsoft.com/.default"
    }
    try {
        $r = Invoke-RestMethod -Method Post `
            -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
            -Body $body -ContentType "application/x-www-form-urlencoded" -ErrorAction Stop
        $script:Token       = $r.access_token
        $script:TokenExpiry = (Get-Date).AddSeconds($r.expires_in - 120)
        Write-Log "MDE Token acquired. Expires in $([math]::Round($r.expires_in / 60)) min" -Level OK
        return $script:Token
    }
    catch {
        Write-Log "MDE Auth FAILED: $($_.Exception.Message)" -Level ERROR
        throw
    }
}

# ==============================================================================
# AUTH — Azure Resource Manager (ARM) token — optional, for sub discovery
# ==============================================================================
function Get-ArmToken {
    if ($script:ArmTokenFailed) { return $null }
    if ($script:ArmToken -and (Get-Date) -lt $script:ArmTokenExpiry) { return $script:ArmToken }

    $body = @{
        client_id     = $appId
        client_secret = $appSecret
        grant_type    = "client_credentials"
        scope         = "https://management.azure.com/.default"
    }
    try {
        $r = Invoke-RestMethod -Method Post `
            -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
            -Body $body -ContentType "application/x-www-form-urlencoded" -ErrorAction Stop
        $script:ArmToken       = $r.access_token
        $script:ArmTokenExpiry = (Get-Date).AddSeconds($r.expires_in - 120)
        Write-Log "ARM Token acquired (validity: $([math]::Round($r.expires_in / 60)) min)" -Level OK
        return $script:ArmToken
    }
    catch {
        $script:ArmTokenFailed = $true
        $code = 0
        try { $code = [int]$_.Exception.Response.StatusCode } catch {}
        $hint = if ($code -eq 403 -or $code -eq 401) { " — App Registration needs Reader RBAC on Azure subscriptions" } else { "" }
        Write-Log "ARM Token unavailable (HTTP $code)$hint : $($_.Exception.Message)" -Level WARN
        return $null
    }
}

# ==============================================================================
# API — Generic MDE call with pagination + retry + exponential backoff
# ==============================================================================
function Call-MdeApi {
    param (
        [string]$Uri,
        [string]$Method = "Get",
        [string]$Body   = $null
    )

    $all        = [System.Collections.Generic.List[object]]::new()
    $url        = $Uri
    $retries    = 0
    $maxRetries = 4

    do {
        $headers = @{
            Authorization  = "Bearer $(Get-Token)"
            "Content-Type" = "application/json"
        }
        try {
            $params = @{
                Uri         = $url
                Headers     = $headers
                Method      = $Method
                ErrorAction = "Stop"
            }
            if ($Body) { $params.Body = $Body }

            Write-Log "API $Method $url" -Level DEBUG
            $resp = Invoke-RestMethod @params
            $script:ApiCalls++
            $retries = 0

            if ($null -ne $resp.value) { $all.AddRange([object[]]$resp.value) }
            else                       { $all.Add($resp) }

            $url = $resp.'@odata.nextLink'
        }
        catch {
            $script:ApiErrors++
            $code = 0
            try { $code = [int]$_.Exception.Response.StatusCode } catch {}

            if ($code -eq 401 -and $retries -lt $maxRetries) {
                Write-Log "401 — refreshing MDE token (attempt $($retries+1)/$maxRetries)..." -Level WARN
                $script:Token = $null
                $retries++
                Start-Sleep -Seconds 2
                continue
            }
            elseif ($code -eq 429 -and $retries -lt $maxRetries) {
                # Exponential backoff: 30s, 60s, 120s, 240s (capped at 300s)
                $backoff = [Math]::Min([Math]::Pow(2, $retries) * 30, 300)
                Write-Log "429 — Rate limit. Exponential backoff: ${backoff}s (attempt $($retries+1)/$maxRetries)..." -Level WARN
                Start-Sleep -Seconds $backoff
                $retries++
                continue
            }
            else {
                Write-Log "API Error (HTTP $code): $($_.Exception.Message) — URI: $url" -Level ERROR
                throw
            }
        }
    } while ($url)

    return $all.ToArray()
}

# ==============================================================================
# TAG SANITIZATION — subscription displayName -> valid MDE tag
# 7-step algorithm per spec document:
# 1. Normalize to UPPERCASE
# 2. Replace accented/diacritic chars with ASCII equivalents
# 3. Replace spaces and hyphens with underscore
# 4. Remove all non-[A-Z0-9_-] characters
# 5. Collapse consecutive separators
# 6. Strip leading/trailing separators
# 7. Truncate to 200 characters
# ==============================================================================
function ConvertTo-TagName {
    param ([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return "UNKNOWN" }

    $tag = $Name.ToUpper()

    # Step 2: Replace common diacritic characters
    $replacements = @{
        'A' = '[AÀÁÂÃÄÅ]'; 'E' = '[EÈÉÊË]'; 'I' = '[IÌÍÎÏ]'
        'O' = '[OÒÓÔÕÖ]'; 'U' = '[UÙÚÛÜ]'; 'C' = '[CÇ]'; 'N' = '[NÑ]'
    }
    foreach ($ascii in $replacements.Keys) {
        $tag = [Regex]::Replace($tag, $replacements[$ascii], $ascii)
    }

    # Step 3: Spaces and hyphens -> underscore
    $tag = $tag -replace '[\s\-]+', '_'

    # Step 4: Remove non-[A-Z0-9_] characters
    $tag = $tag -replace '[^A-Z0-9_]', ''

    # Step 5: Collapse multiple underscores
    $tag = $tag -replace '_+', '_'

    # Step 6: Strip leading/trailing underscores
    $tag = $tag.Trim('_')

    # Step 7: Truncate to 200 chars
    if ($tag.Length -gt 200) { $tag = $tag.Substring(0, 200).TrimEnd('_') }

    if ([string]::IsNullOrWhiteSpace($tag)) { return "UNKNOWN" }
    return $tag
}

# ==============================================================================
# AZURE VM INFO EXTRACTION — from vmMetadata.resourceId
# Returns @{ SubscriptionId; ResourceGroup; AzureVmName }
# ==============================================================================
function Get-AzureVmInfo {
    param ($Device)

    $result = @{ SubscriptionId = $null; ResourceGroup = $null; AzureVmName = $null }

    $resourceId = $null
    if ($Device.vmMetadata -and -not [string]::IsNullOrWhiteSpace($Device.vmMetadata.resourceId)) {
        $resourceId = $Device.vmMetadata.resourceId
    }

    if ($resourceId -match '/subscriptions/([0-9a-f\-]{36})/') {
        $result.SubscriptionId = $Matches[1].ToLower()
    }
    elseif ($Device.vmMetadata -and -not [string]::IsNullOrWhiteSpace($Device.vmMetadata.subscriptionId)) {
        $result.SubscriptionId = $Device.vmMetadata.subscriptionId.ToLower()
    }

    if ($resourceId -match '/resourceGroups/([^/]+)/') {
        $result.ResourceGroup = $Matches[1]
    }

    if ($resourceId -match '/virtualMachines/([^/]+)$') {
        $result.AzureVmName = $Matches[1]
    }

    return $result
}

# ==============================================================================
# HOSTNAME MATCH — compare MDE computerDnsName with Azure VM name
# Returns $true if they match (case-insensitive short-name comparison)
# ==============================================================================
function Test-HostnameMatch {
    param (
        [string]$MdeName,
        [string]$AzureName
    )
    if ([string]::IsNullOrWhiteSpace($MdeName) -or [string]::IsNullOrWhiteSpace($AzureName)) {
        return $false
    }
    # Use short hostname (before first dot)
    $mdeShort    = ($MdeName -split '\.')[0].ToLower().Trim()
    $azureShort  = ($AzureName -split '\.')[0].ToLower().Trim()
    return ($mdeShort -eq $azureShort)
}

# ==============================================================================
# SUBSCRIPTION DISCOVERY — Level 2: Azure Resource Manager API
# ==============================================================================
function Get-SubscriptionsFromArm {
    $token = Get-ArmToken
    if (-not $token) { return $null }

    try {
        $headers = @{ Authorization = "Bearer $token"; "Content-Type" = "application/json" }
        $resp = Invoke-RestMethod `
            -Uri "https://management.azure.com/subscriptions?api-version=2020-01-01" `
            -Headers $headers -Method Get -ErrorAction Stop

        $subs = @($resp.value | Where-Object { $_.state -eq 'Enabled' })
        if ($subs.Count -eq 0) {
            Write-Log "ARM: No enabled subscriptions found" -Level WARN
            return $null
        }
        Write-Log "ARM: $($subs.Count) enabled subscription(s) found" -Level OK
        return $subs | ForEach-Object {
            [PSCustomObject]@{ subscriptionId = $_.subscriptionId; subscriptionName = $_.displayName }
        }
    }
    catch {
        $code = 0
        try { $code = [int]$_.Exception.Response.StatusCode } catch {}
        $hint = if ($code -eq 403) { " — App Registration needs Reader role on subscriptions" } else { "" }
        Write-Log "ARM Level 2 error (HTTP $code)$hint : $($_.Exception.Message)" -Level WARN
        $script:ArmTokenFailed = $true
        return $null
    }
}

# ==============================================================================
# SUBSCRIPTION DISCOVERY — Level 3: Azure CLI
# ==============================================================================
function Get-SubscriptionsFromAzCli {
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        Write-Log "AzCLI: 'az' command not found in PATH" -Level WARN
        return $null
    }
    try {
        $json = & az account list `
            --query "[?state=='Enabled'].{subscriptionId:id,subscriptionName:name}" `
            --output json 2>$null

        if ($LASTEXITCODE -ne 0) {
            Write-Log "AzCLI: Exit $LASTEXITCODE — run 'az login' on this machine first" -Level WARN
            return $null
        }
        $subs = $json | ConvertFrom-Json
        if (-not $subs -or $subs.Count -eq 0) {
            Write-Log "AzCLI: No subscriptions returned" -Level WARN
            return $null
        }
        Write-Log "AzCLI: $($subs.Count) subscription(s) found" -Level OK
        return $subs
    }
    catch {
        Write-Log "AzCLI: $($_.Exception.Message)" -Level WARN
        return $null
    }
}

# ==============================================================================
# SUBSCRIPTION DISCOVERY — Level 4: MDE Device Metadata (no extra permissions)
# Extracts subscriptionIds already present in vmMetadata.resourceId fields.
# Called from MAIN after device list is fetched.
# ==============================================================================
function Build-SubscriptionMapFromDevices {
    param ([array]$Devices)

    $subIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($dev in $Devices) {
        $info = Get-AzureVmInfo -Device $dev
        if ($info.SubscriptionId) { $null = $subIds.Add($info.SubscriptionId) }
    }

    if ($subIds.Count -eq 0) {
        Write-Log "MDE-Metadata: No subscriptionIds found in device metadata" -Level WARN
        return $null
    }
    Write-Log "MDE-Metadata: $($subIds.Count) unique subscriptionId(s) extracted from devices" -Level OK

    # Try to enrich names via ARM
    $nameMap = @{}
    if (-not $script:ArmTokenFailed) {
        $armSubs = Get-SubscriptionsFromArm
        if ($armSubs) {
            foreach ($s in $armSubs) { $nameMap[$s.subscriptionId.ToLower()] = $s.subscriptionName }
            Write-Log "MDE-Metadata: Names enriched via ARM API" -Level OK
        }
    }

    $map         = @{}
    $csvRows     = [System.Collections.Generic.List[PSCustomObject]]::new()
    $excludeLower = @($excludeSubscriptions | Where-Object { $_ } | ForEach-Object { $_.ToLower() })

    foreach ($id in $subIds) {
        if ($excludeLower -and $id -in $excludeLower) {
            Write-Log "  Sub $id excluded (exclusion list)" -Level DEBUG
            continue
        }
        $name = if ($nameMap.ContainsKey($id)) { $nameMap[$id] } else { $id }
        $tag  = ConvertTo-TagName -Name $name
        $map[$id] = @{ Name = $name; Tag = $tag }
        if ($tag -notin $script:MANAGED_TAGS) { $script:MANAGED_TAGS.Add($tag) }
        Write-Log "  Sub $id -> Tag '$tag' (MDE-Metadata)" -Level DEBUG
        $csvRows.Add([PSCustomObject]@{ subscriptionId = $id; subscriptionName = $name })
    }

    $script:SubscriptionSource = "MDE-Metadata"
    Write-Log "MDE-Metadata: $($map.Count) subscription(s) mapped" -Level OK

    if ($saveDiscoveredCsv -and $csvRows.Count -gt 0) {
        try {
            $dir = Split-Path $subscriptionMappingPath -Parent
            if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $csvRows | Export-Csv -Path $subscriptionMappingPath -NoTypeInformation -Delimiter ';' -Encoding UTF8
            Write-Log "CSV saved (MDE-Metadata): $subscriptionMappingPath" -Level OK
        }
        catch { Write-Log "Warning: Could not save CSV: $($_.Exception.Message)" -Level WARN }
    }
    return $map
}

# ==============================================================================
# SUBSCRIPTION MAP LOADER — 4-level cascade
# Level 1: CSV -> Level 2: ARM API -> Level 3: Azure CLI -> Level 4: MDE Metadata
# Returns $null when Level 4 is needed (signal for MAIN to call Build-SubscriptionMapFromDevices)
# ==============================================================================
function Get-SubscriptionMap {
    $rawSubs      = $null
    $excludeLower = @($excludeSubscriptions | Where-Object { $_ } | ForEach-Object { $_.ToLower() })

    # ── Level 1: CSV ──────────────────────────────────────────────────────────
    if (-not [string]::IsNullOrWhiteSpace($subscriptionMappingPath) -and
        (Test-Path $subscriptionMappingPath)) {
        Write-Log "Level 1 — CSV found: $subscriptionMappingPath" -Level OK
        $rawSubs = Get-Content $subscriptionMappingPath -Raw | ConvertFrom-Csv -Delimiter ';'
        $script:SubscriptionSource = "CSV"
    }
    elseif ($autoDiscoverSubscriptions) {
        Write-Log "CSV not found — starting auto-discovery cascade..." -Level WARN

        # ── Level 2: ARM API ──────────────────────────────────────────────────
        Write-Log "Level 2 — Azure Resource Manager API..." -Level INFO
        $rawSubs = Get-SubscriptionsFromArm
        if ($rawSubs) { $script:SubscriptionSource = "ARM API" }

        # ── Level 3: Azure CLI ───────────────────────────────────────────────
        if (-not $rawSubs) {
            Write-Log "Level 3 — Azure CLI..." -Level INFO
            $rawSubs = Get-SubscriptionsFromAzCli
            if ($rawSubs) { $script:SubscriptionSource = "Azure CLI" }
        }

        # ── Level 4: MDE Device Metadata (requires device list — done in MAIN) ──
        if (-not $rawSubs) {
            Write-Log "Level 4 — MDE device metadata will run after device fetch." -Level WARN
            return $null  # signal for MAIN to call Build-SubscriptionMapFromDevices
        }

        # Persist to CSV for future runs
        if ($saveDiscoveredCsv) {
            try {
                $dir = Split-Path $subscriptionMappingPath -Parent
                if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
                $rawSubs |
                    Select-Object @{N='subscriptionId';E={$_.subscriptionId}},
                                  @{N='subscriptionName';E={$_.subscriptionName}} |
                    Export-Csv -Path $subscriptionMappingPath -NoTypeInformation -Delimiter ';' -Encoding UTF8
                Write-Log "CSV saved (source: $($script:SubscriptionSource)): $subscriptionMappingPath" -Level OK
            }
            catch { Write-Log "Warning: Could not save CSV: $($_.Exception.Message)" -Level WARN }
        }
    }
    else {
        Write-Log "CSV not found: $subscriptionMappingPath" -Level ERROR
        throw "Subscription mapping not found: '$subscriptionMappingPath'`nCreate the CSV or use: -autoDiscoverSubscriptions `$true"
    }

    # ── Build hashtable ──────────────────────────────────────────────────────
    $map = @{}
    foreach ($row in $rawSubs) {
        $id   = if ($row.PSObject.Properties['subscriptionId'])   { ($row.subscriptionId   + '').Trim().ToLower() } else { $null }
        $name = if ($row.PSObject.Properties['subscriptionName']) { ($row.subscriptionName + '').Trim() }           else { $null }

        if ([string]::IsNullOrWhiteSpace($id)) { continue }
        if ($excludeLower -and $id -in $excludeLower) {
            Write-Log "  Sub $id excluded (exclusion list)" -Level DEBUG
            continue
        }
        if ([string]::IsNullOrWhiteSpace($name)) { $name = $id }

        $tag = ConvertTo-TagName -Name $name
        $map[$id] = @{ Name = $name; Tag = $tag }
        if ($tag -notin $script:MANAGED_TAGS) { $script:MANAGED_TAGS.Add($tag) }
        Write-Log "  Sub $id -> Tag '$tag' ($($script:SubscriptionSource))" -Level DEBUG
    }

    Write-Log "Subscriptions loaded: $($map.Count) (source: $($script:SubscriptionSource))" -Level OK
    return $map
}

# ==============================================================================
# SERVER FILTER — Windows Server + Linux VMs (Azure/Arc)
# Workstations, mobile, IoT explicitly excluded
# ==============================================================================
function Get-Servers {
    param ([array]$AllDevices)

    $linuxDistros = @(
        "Ubuntu", "RedHatEnterpriseLinux", "SuseLinuxEnterpriseServer",
        "OracleLinux", "CentOS", "Debian", "Fedora", "Linux",
        "AmazonLinux", "Mariner", "AlmaLinux", "RockyLinux"
    )

    $servers = $AllDevices | Where-Object {
        $dev = $_
        $isServer = $false

        # Windows Server (any edition: 2008, 2012, 2016, 2019, 2022, 2025)
        if ($dev.osPlatform -like "*Server*") {
            $isServer = $true
        }

        # Linux VMs (MDE returns distro name, not generic "Linux")
        if ($dev.osPlatform -in $linuxDistros -or
            $dev.osPlatform -match '(?i)Linux|Ubuntu|RedHat|SUSE|CentOS|Debian|Oracle|Fedora|Mariner|Alma|Rocky|Amazon') {
            $isServer = $true
        }

        # Arc-connected servers: include only when IncludeArc=$true
        if ($isServer -and -not $IncludeArc) {
            $info = Get-AzureVmInfo -Device $dev
            # If no Azure VM info at all (pure on-prem, no Arc), skip when IncludeArc=$false
            if (-not $info.SubscriptionId -and -not $info.AzureVmName) {
                $isServer = $false
            }
        }

        # Require valid hostname (min 3 chars)
        if ([string]::IsNullOrWhiteSpace($dev.computerDnsName) -or $dev.computerDnsName.Length -lt 3) {
            $isServer = $false
        }

        $isServer
    }

    Write-Log "Server filter: $($servers.Count) servers from $($AllDevices.Count) total devices" -Level OK
    return $servers
}

# ==============================================================================
# DATE PARSER — InvariantCulture-safe
# ==============================================================================
function Parse-MdeDate {
    param ([string]$DateStr)
    if ([string]::IsNullOrWhiteSpace($DateStr)) { return [datetime]::MinValue }
    try {
        return [datetime]::Parse($DateStr, [System.Globalization.CultureInfo]::InvariantCulture)
    }
    catch { return [datetime]::MinValue }
}

# ==============================================================================
# CLASSIFICATION ENGINE v3.0
# Implements the 7-priority decision tree with new tag taxonomy
# ==============================================================================
function Get-ServerClassification {
    param (
        [array]$Servers,
        [hashtable]$SubMap
    )

    $now = Get-Date

    # ── STEP 1: Detect duplicates ──────────────────────────────────────────
    $groups      = $Servers | Group-Object { ($_.computerDnsName -split '\.')[0].ToLower() }
    $duplicateIds = @{}   # machineId -> $true

    foreach ($g in $groups) {
        if ($g.Count -le 1) { continue }

        # VMSS pattern — legitimate scale-set instances (hostname ends in _N, _NNNNNN, etc.)
        if ($g.Name -match '_\d+$|\d{6}$|(?i)vmss|scaleset|scale_set') {
            Write-Log "VMSS detected: '$($g.Name)' ($($g.Count) instances) — all kept" -Level WARN
            continue
        }

        # Keep newest by lastSeen, mark the rest as DUPLICATED
        $sorted = $g.Group | Sort-Object { Parse-MdeDate $_.lastSeen } -Descending
        for ($i = 1; $i -lt $sorted.Count; $i++) {
            $duplicateIds[$sorted[$i].id] = $true
        }
        Write-Log "Duplicate: '$($g.Name)' — keeping MachineId $($sorted[0].id), marking $($g.Count - 1) as $($script:TAG_DUPLICATED)" -Level WARN
    }
    Write-Log "Duplicates detected: $($duplicateIds.Count)" -Level INFO

    # ── STEP 2: Classify each server ───────────────────────────────────────
    $results = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($srv in $Servers) {
        $lastSeen     = Parse-MdeDate $srv.lastSeen
        $firstSeen    = Parse-MdeDate $srv.firstSeen
        $daysInactive = if ($lastSeen -gt [datetime]::MinValue) { ($now - $lastSeen).TotalDays } else { 999 }
        $lifespanHours = if ($firstSeen -gt [datetime]::MinValue -and $lastSeen -gt [datetime]::MinValue) {
            ($lastSeen - $firstSeen).TotalHours
        } else { 999 }

        # Extract Azure metadata
        $azInfo       = Get-AzureVmInfo -Device $srv
        $subId        = $azInfo.SubscriptionId
        $azureVmName  = $azInfo.AzureVmName
        $hasSubMeta   = ($null -ne $subId)

        $tag    = $null
        $action = "SKIP"
        $reason = ""

        # ─── P1: DUPLICATED ──────────────────────────────────────────────
        if ($duplicateIds.ContainsKey($srv.id)) {
            $tag    = $script:TAG_DUPLICATED
            $action = "TAG"
            $reason = "Duplicate hostname — older record (lastSeen: $($srv.lastSeen))"
        }
        # ─── P2: EPHEMERAL_INACTIVE (short-lived) ────────────────────────
        # Only if machine has no active Azure VM link (otherwise classify by subscription)
        elseif ($lifespanHours -le $EphemeralLifespanHours -and
                $srv.healthStatus -in @("Inactive", "NoSensorData")) {

            if ($hasSubMeta -and $subId -and $SubMap.ContainsKey($subId)) {
                # VM exists in Azure with known subscription -> classify by subscription
                $tag    = $SubMap[$subId].Tag
                $action = "TAG"
                $reason = "Short-lived reclassified: Azure VM exists (Sub: $($SubMap[$subId].Name)), lifespan $([math]::Round($lifespanHours,1))h"
            }
            else {
                $tag    = $script:TAG_EPHEMERAL_INACTIVE
                $action = "TAG"
                $reason = "Short-lived ($([math]::Round($lifespanHours,1))h) and inactive — no active Azure link. first=$($srv.firstSeen) last=$($srv.lastSeen)"
            }
        }
        # ─── P3: IMPAIRED_COMMUNICATION ──────────────────────────────────
        elseif ($srv.healthStatus -eq "ImpairedCommunication" -or
                ($daysInactive -ge $ImpairedDaysThreshold -and $daysInactive -lt $InactiveDaysThreshold)) {
            $tag    = $script:TAG_IMPAIRED_COMM
            $action = "TAG"
            if ($srv.healthStatus -eq "ImpairedCommunication") {
                $reason = "ImpairedCommunication health status (days inactive: $([math]::Round($daysInactive,0)))"
            }
            else {
                $reason = "No communication for $([math]::Round($daysInactive,0)) days (impaired window: $ImpairedDaysThreshold-$InactiveDaysThreshold days)"
            }
        }
        # ─── P4: EPHEMERAL_INACTIVE (long-inactive) ──────────────────────
        elseif ($daysInactive -ge $InactiveDaysThreshold) {
            $tag    = $script:TAG_EPHEMERAL_INACTIVE
            $action = "TAG"
            $reason = "Inactive for $([math]::Round($daysInactive,0)) days (threshold: $InactiveDaysThreshold days)"
        }
        # ─── P5: Active server — classify by subscription ─────────────────
        else {
            if ($hasSubMeta -and $subId) {
                if ($SubMap.ContainsKey($subId)) {
                    # Hostname check: SUBSCRIPTION_NAME vs MISMATCHED
                    if ($azureVmName -and -not (Test-HostnameMatch -MdeName $srv.computerDnsName -AzureName $azureVmName)) {
                        $tag    = $script:TAG_MISMATCHED
                        $action = "TAG"
                        $reason = "Hostname mismatch: MDE='$($srv.computerDnsName)' vs Azure='$azureVmName' (Sub: $($SubMap[$subId].Name))"
                    }
                    else {
                        $tag    = $SubMap[$subId].Tag
                        $action = "TAG"
                        $reason = "Subscription: $($SubMap[$subId].Name) ($subId)"
                    }
                }
                else {
                    # Has Azure sub ID but not in our mapping -> treat as NO_SUBSCRIPTION
                    $tag    = $script:TAG_NO_SUBSCRIPTION
                    $action = "TAG"
                    $reason = "Subscription '$subId' not in mapping (CSV/ARM). Add to subscription_mapping.csv"
                }
            }
            else {
                # No Azure metadata at all -> NO_SUBSCRIPTION
                $tag    = $script:TAG_NO_SUBSCRIPTION
                $action = "TAG"
                $reason = "No Azure subscription metadata (on-prem without Arc, or Arc not registered)"
            }
        }

        # ── Current tag analysis ──────────────────────────────────────────
        $currentTags = @()
        if ($srv.machineTags) { $currentTags = @($srv.machineTags) }

        # All tags known to this script (managed + legacy) — candidates for removal
        $allKnownTags = @($script:MANAGED_TAGS) + $script:LEGACY_TAGS

        # Tags to remove: managed/legacy tags that differ from target AND are not exclusion-protected
        $tagsToRemove = @($currentTags | Where-Object {
            $t = $_
            $t -in $allKnownTags -and
            $t -ne $tag -and
            -not $script:EXCLUSION_TAGS.Contains($t)
        })

        # Check if current device has any exclusion-protected tag
        $hasExclusionTag = ($currentTags | Where-Object { $script:EXCLUSION_TAGS.Contains($_) }).Count -gt 0

        $needsAdd    = ($tag -and ($tag -notin $currentTags))
        $needsRemove = ($tagsToRemove.Count -gt 0)

        # Refine action
        if ($tag -and -not $needsAdd -and -not $needsRemove) {
            $action = "OK"
            $reason = "Tag '$tag' already correct"
        }
        elseif ($action -eq "SKIP" -and $needsRemove) {
            $action = "CLEAN"
            $reason = "$reason — cleaning legacy tags: $($tagsToRemove -join ', ')"
        }

        $results.Add([PSCustomObject]@{
            MachineId          = $srv.id
            ComputerDnsName    = $srv.computerDnsName
            OsPlatform         = $srv.osPlatform
            HealthStatus       = $srv.healthStatus
            FirstSeen          = $srv.firstSeen
            LastSeen           = $srv.lastSeen
            DaysInactive       = [math]::Round($daysInactive, 1)
            LifespanHours      = [math]::Round($lifespanHours, 1)
            SubscriptionId     = if ($subId)       { $subId }       else { "" }
            AzureVmName        = if ($azureVmName) { $azureVmName } else { "" }
            HasExclusionTag    = $hasExclusionTag
            CurrentTags        = ($currentTags -join ", ")
            TargetTag          = if ($tag) { $tag } else { "" }
            TagsToRemove       = ($tagsToRemove -join ", ")
            NeedsAdd           = $needsAdd
            NeedsRemove        = $needsRemove
            Action             = $action
            Reason             = $reason
        })
    }

    # Summary
    $tagCount   = @($results | Where-Object Action -eq "TAG").Count
    $okCount    = @($results | Where-Object Action -eq "OK").Count
    $cleanCount = @($results | Where-Object Action -eq "CLEAN").Count
    $skipCount  = @($results | Where-Object Action -eq "SKIP").Count
    Write-Log "Classification: TAG=$tagCount | OK=$okCount | CLEAN=$cleanCount | SKIP=$skipCount" -Level OK

    return $results
}

# ==============================================================================
# TAG APPLICATION — Phase 1: Remove (bulk API, 25/call) -> Phase 2: Add
# Exclusion-protected tags are NEVER removed
# ==============================================================================
function Set-Tags {
    param ([System.Collections.Generic.List[PSCustomObject]]$Results)

    if ($reportOnly) {
        Write-Log "=== REPORT-ONLY / DRY-RUN — no tags will be changed ===" -Level WARN
        return @{ Added = 0; Removed = 0; Errors = 0 }
    }

    Write-Log "=== LIVE EXECUTION — applying tags to MDE ===" -Level WARN

    $removals  = @{}   # tag -> @(machineIds)
    $additions = @{}   # tag -> @(machineIds)

    foreach ($r in $Results) {
        if ($r.Action -notin @("TAG", "CLEAN")) { continue }

        # Removals — only non-exclusion managed/legacy tags
        if ($r.NeedsRemove -and $r.TagsToRemove) {
            foreach ($old in ($r.TagsToRemove -split ',\s*' | Where-Object { $_ })) {
                # Double-check exclusion protection at application time
                if ($script:EXCLUSION_TAGS.Contains($old)) {
                    Write-Log "  PROTECTED: Skipping removal of '$old' on $($r.ComputerDnsName)" -Level WARN
                    continue
                }
                if (-not $removals.ContainsKey($old)) { $removals[$old] = @() }
                $removals[$old] += $r.MachineId
            }
        }

        # Additions (TAG action only)
        if ($r.Action -eq "TAG" -and $r.NeedsAdd -and $r.TargetTag) {
            if (-not $additions.ContainsKey($r.TargetTag)) { $additions[$r.TargetTag] = @() }
            $additions[$r.TargetTag] += $r.MachineId
        }
    }

    $totalRemoved = 0
    $totalAdded   = 0
    $errors       = 0
    $useFallback  = $false
    $bulkUri      = "https://api.securitycenter.microsoft.com/api/machines/AddOrRemoveTagForMultipleMachines"

    # ── PHASE 1: Remove old tags ────────────────────────────────────────────
    if ($removals.Count -gt 0) {
        Write-Log "── PHASE 1: Tag removal ──" -Level INFO
        foreach ($tag in $removals.Keys) {
            $ids = @($removals[$tag])
            Write-Log "Removing '$tag' from $($ids.Count) device(s)..." -Level INFO

            if (-not $useFallback) {
                for ($i = 0; $i -lt $ids.Count; $i += 25) {
                    $end   = [Math]::Min($i + 24, $ids.Count - 1)
                    $chunk = @($ids[$i..$end])
                    $body  = @{ Value = $tag; Action = "Remove"; MachineIds = $chunk } | ConvertTo-Json -Depth 3

                    try {
                        $null = Call-MdeApi -Uri $bulkUri -Method Post -Body $body
                        $totalRemoved += $chunk.Count
                        $script:TagsRemoved += $chunk.Count
                        Write-Log "  OK: Removed '$tag' from $($chunk.Count) (batch $([Math]::Floor($i/25)+1))" -Level OK
                    }
                    catch {
                        if ($_.Exception.Message -match '403|Forbidden') {
                            Write-Log "  Bulk API unavailable (403) — falling back to individual endpoint..." -Level WARN
                            $useFallback = $true
                            foreach ($mid in $chunk) {
                                try {
                                    $sb = @{ Value = $tag; Action = "Remove" } | ConvertTo-Json
                                    $null = Call-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines/$mid/tags" -Method Post -Body $sb
                                    $totalRemoved++; $script:TagsRemoved++
                                } catch { $errors++; Write-Log "    FAIL individual $mid : $($_.Exception.Message)" -Level ERROR }
                                Start-Sleep -Milliseconds 500
                            }
                            for ($j = $i + 25; $j -lt $ids.Count; $j++) {
                                try {
                                    $sb = @{ Value = $tag; Action = "Remove" } | ConvertTo-Json
                                    $null = Call-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines/$($ids[$j])/tags" -Method Post -Body $sb
                                    $totalRemoved++; $script:TagsRemoved++
                                } catch { $errors++; Write-Log "    FAIL individual $($ids[$j]) : $($_.Exception.Message)" -Level ERROR }
                                Start-Sleep -Milliseconds 500
                            }
                            break
                        }
                        $errors++
                        Write-Log "  FAIL removing '$tag': $($_.Exception.Message)" -Level ERROR
                    }
                    Start-Sleep -Seconds 5
                }
            }
            else {
                foreach ($mid in $ids) {
                    try {
                        $sb = @{ Value = $tag; Action = "Remove" } | ConvertTo-Json
                        $null = Call-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines/$mid/tags" -Method Post -Body $sb
                        $totalRemoved++; $script:TagsRemoved++
                    } catch { $errors++; Write-Log "    FAIL $mid : $($_.Exception.Message)" -Level ERROR }
                    Start-Sleep -Milliseconds 500
                }
                Write-Log "  OK: Removed '$tag' from $($ids.Count) (individual)" -Level OK
            }
        }
    }

    # Pause between phases for API consistency
    if ($totalRemoved -gt 0) {
        Write-Log "Pausing 15s between removal and addition phases..." -Level INFO
        Start-Sleep -Seconds 15
    }

    # ── PHASE 2: Add new tags ────────────────────────────────────────────────
    if ($additions.Count -gt 0) {
        Write-Log "── PHASE 2: Tag addition ──" -Level INFO
        foreach ($tag in $additions.Keys) {
            $ids = @($additions[$tag])
            Write-Log "Adding '$tag' to $($ids.Count) device(s)..." -Level INFO

            if (-not $useFallback) {
                for ($i = 0; $i -lt $ids.Count; $i += 25) {
                    $end   = [Math]::Min($i + 24, $ids.Count - 1)
                    $chunk = @($ids[$i..$end])
                    $body  = @{ Value = $tag; Action = "Add"; MachineIds = $chunk } | ConvertTo-Json -Depth 3

                    try {
                        $null = Call-MdeApi -Uri $bulkUri -Method Post -Body $body
                        $totalAdded += $chunk.Count
                        $script:TagsAdded += $chunk.Count
                        Write-Log "  OK: Added '$tag' to $($chunk.Count) (batch $([Math]::Floor($i/25)+1))" -Level OK
                    }
                    catch {
                        if ($_.Exception.Message -match '403|Forbidden') {
                            Write-Log "  Bulk API unavailable (403) — falling back to individual endpoint..." -Level WARN
                            $useFallback = $true
                            foreach ($mid in $chunk) {
                                try {
                                    $sb = @{ Value = $tag; Action = "Add" } | ConvertTo-Json
                                    $null = Call-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines/$mid/tags" -Method Post -Body $sb
                                    $totalAdded++; $script:TagsAdded++
                                } catch { $errors++; Write-Log "    FAIL individual $mid : $($_.Exception.Message)" -Level ERROR }
                                Start-Sleep -Milliseconds 500
                            }
                            for ($j = $i + 25; $j -lt $ids.Count; $j++) {
                                try {
                                    $sb = @{ Value = $tag; Action = "Add" } | ConvertTo-Json
                                    $null = Call-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines/$($ids[$j])/tags" -Method Post -Body $sb
                                    $totalAdded++; $script:TagsAdded++
                                } catch { $errors++; Write-Log "    FAIL individual $($ids[$j]) : $($_.Exception.Message)" -Level ERROR }
                                Start-Sleep -Milliseconds 500
                            }
                            break
                        }
                        $errors++
                        Write-Log "  FAIL adding '$tag': $($_.Exception.Message)" -Level ERROR
                    }
                    Start-Sleep -Seconds 5
                }
            }
            else {
                foreach ($mid in $ids) {
                    try {
                        $sb = @{ Value = $tag; Action = "Add" } | ConvertTo-Json
                        $null = Call-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines/$mid/tags" -Method Post -Body $sb
                        $totalAdded++; $script:TagsAdded++
                    } catch { $errors++; Write-Log "    FAIL $mid : $($_.Exception.Message)" -Level ERROR }
                    Start-Sleep -Milliseconds 500
                }
                Write-Log "  OK: Added '$tag' to $($ids.Count) (individual)" -Level OK
            }
        }
    }

    Write-Log "Tags applied: +$totalAdded added, -$totalRemoved removed, $errors errors" -Level $(if ($errors -gt 0) { "WARN" } else { "OK" })
    return @{ Added = $totalAdded; Removed = $totalRemoved; Errors = $errors }
}

# ==============================================================================
# HYGIENE REPORT — Monthly CSV + ASCII summary
# ==============================================================================
function Export-HygieneReport {
    param ([System.Collections.Generic.List[PSCustomObject]]$Results)

    if (-not $GenerateHygieneReport) { return }

    # ── Per-subscription breakdown ──────────────────────────────────────────
    $subBreakdown = $Results |
        Where-Object { $_.TargetTag -and
                       $_.TargetTag -notin @($script:TAG_DUPLICATED, $script:TAG_EPHEMERAL_INACTIVE,
                                             $script:TAG_IMPAIRED_COMM, $script:TAG_NO_SUBSCRIPTION,
                                             $script:TAG_MISMATCHED) } |
        Group-Object TargetTag |
        Sort-Object Count -Descending

    # ── Hygiene CSV ──────────────────────────────────────────────────────────
    try {
        $hygiene = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($r in $Results) {
            $hygiene.Add([PSCustomObject]@{
                RunDate        = $script:RunDateDisplay
                MachineId      = $r.MachineId
                ComputerDnsName = $r.ComputerDnsName
                OsPlatform     = $r.OsPlatform
                HealthStatus   = $r.HealthStatus
                DaysInactive   = $r.DaysInactive
                LifespanHours  = $r.LifespanHours
                SubscriptionId = $r.SubscriptionId
                AzureVmName    = $r.AzureVmName
                PreviousTags   = $r.CurrentTags
                AssignedTag    = $r.TargetTag
                TagsRemoved    = $r.TagsToRemove
                Action         = $r.Action
                HasProtectedTag = $r.HasExclusionTag
                ClassificationReason = $r.Reason
            })
        }
        $hygiene | Export-Csv -Path $script:HygieneReportPath -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        Write-Log "Hygiene report CSV: $($script:HygieneReportPath)" -Level OK
    }
    catch {
        Write-Log "Warning: Could not write hygiene report: $($_.Exception.Message)" -Level WARN
    }

    # ── Hygiene ASCII box ────────────────────────────────────────────────────
    $total        = $Results.Count
    $duplicated   = @($Results | Where-Object TargetTag -eq $script:TAG_DUPLICATED).Count
    $ephemeral    = @($Results | Where-Object TargetTag -eq $script:TAG_EPHEMERAL_INACTIVE).Count
    $impaired     = @($Results | Where-Object TargetTag -eq $script:TAG_IMPAIRED_COMM).Count
    $noSub        = @($Results | Where-Object TargetTag -eq $script:TAG_NO_SUBSCRIPTION).Count
    $mismatched   = @($Results | Where-Object TargetTag -eq $script:TAG_MISMATCHED).Count
    $withTag      = @($Results | Where-Object { $_.TargetTag -and $_.TargetTag -notin @(
        $script:TAG_DUPLICATED, $script:TAG_EPHEMERAL_INACTIVE, $script:TAG_IMPAIRED_COMM,
        $script:TAG_NO_SUBSCRIPTION, $script:TAG_MISMATCHED) }).Count
    $protected    = @($Results | Where-Object HasExclusionTag -eq $true).Count
    $uniqueSubs   = $subBreakdown.Count

    Write-Host ""
    Write-Host "  ╔════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "  ║     MDE-ServerTagsBySubscription v$($script:Version) — Hygiene Report  ║" -ForegroundColor Cyan
    Write-Host "  ╠════════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    $modeStr = if ($reportOnly) { "DRY-RUN (simulation)" } else { "LIVE (tags applied)" }
    Write-Host "  ║  Mode       : $($modeStr.PadRight(46))║" -ForegroundColor $(if ($reportOnly) { "Green" } else { "Yellow" })
    Write-Host "  ║  Run Date   : $($script:RunDateDisplay.PadRight(46))║" -ForegroundColor White
    Write-Host "  ║  Sub Source : $($script:SubscriptionSource.PadRight(46))║" -ForegroundColor Gray
    Write-Host "  ║  Thresholds : Impaired=$($ImpairedDaysThreshold)d / Ephemeral=$($InactiveDaysThreshold)d$(' '.PadRight(46 - "Impaired=$($ImpairedDaysThreshold)d / Ephemeral=$($InactiveDaysThreshold)d".Length))║" -ForegroundColor Gray
    Write-Host "  ╠════════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    Write-Host "  ║  INVENTORY                                                 ║" -ForegroundColor Cyan
    Write-Host "  ║    Total servers analyzed  : $("{0,6}" -f $total)                         ║" -ForegroundColor White
    Write-Host "  ║    Unique subscriptions    : $("{0,6}" -f $uniqueSubs)                         ║" -ForegroundColor White
    Write-Host "  ║    Active + subscribed     : $("{0,6}" -f $withTag)                         ║" -ForegroundColor Green
    Write-Host "  ╠════════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    Write-Host "  ║  HYGIENE FLAGS                                             ║" -ForegroundColor Cyan
    Write-Host "  ║    DUPLICATED              : $("{0,6}" -f $duplicated)                         ║" -ForegroundColor Red
    Write-Host "  ║    EPHEMERAL_INACTIVE      : $("{0,6}" -f $ephemeral)                         ║" -ForegroundColor Yellow
    Write-Host "  ║    IMPAIRED_COMMUNICATION  : $("{0,6}" -f $impaired)                         ║" -ForegroundColor Yellow
    Write-Host "  ║    NO_SUBSCRIPTION         : $("{0,6}" -f $noSub)                         ║" -ForegroundColor DarkYellow
    Write-Host "  ║    MISMATCHED              : $("{0,6}" -f $mismatched)                         ║" -ForegroundColor DarkYellow
    Write-Host "  ║    Has SOC-protected tag   : $("{0,6}" -f $protected)                         ║" -ForegroundColor Cyan
    Write-Host "  ╠════════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    Write-Host "  ║  BY SUBSCRIPTION TAG                                       ║" -ForegroundColor Cyan
    foreach ($g in $subBreakdown | Select-Object -First 10) {
        $name = $g.Name; if ($name.Length -gt 38) { $name = $name.Substring(0, 35) + "..." }
        Write-Host "  ║    $("{0,-40}" -f $name)$("{0,4}" -f $g.Count) srvs  ║" -ForegroundColor White
    }
    if ($subBreakdown.Count -gt 10) {
        Write-Host "  ║    ... ($($subBreakdown.Count - 10) more subscriptions)$(' '.PadRight(21))║" -ForegroundColor DarkGray
    }
    Write-Host "  ╠════════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    Write-Host "  ║  API CALLS                                                 ║" -ForegroundColor Cyan
    Write-Host "  ║    Total API calls         : $("{0,6}" -f $script:ApiCalls)                         ║" -ForegroundColor White
    Write-Host "  ║    API errors              : $("{0,6}" -f $script:ApiErrors)                         ║" -ForegroundColor $(if ($script:ApiErrors -gt 0) { "Red" } else { "Green" })
    if (-not $reportOnly) {
        Write-Host "  ║    Tags added              : $("{0,6}" -f $script:TagsAdded)                         ║" -ForegroundColor Green
        Write-Host "  ║    Tags removed            : $("{0,6}" -f $script:TagsRemoved)                         ║" -ForegroundColor Yellow
    }
    Write-Host "  ╠════════════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    Write-Host "  ║  OUTPUT FILES                                              ║" -ForegroundColor Cyan
    Write-Host "  ║  Log  : $($script:LogPath.PadRight(51))║" -ForegroundColor Gray
    Write-Host "  ║  Tags : $($script:ReportPath.PadRight(51))║" -ForegroundColor Gray
    Write-Host "  ║  Hygiene: $($script:HygieneReportPath.PadRight(49))║" -ForegroundColor Gray
    Write-Host "  ╚════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
    Write-Host ""
}

# ==============================================================================
# TAG REPORT — Classification CSV
# ==============================================================================
function Export-TagReport {
    param (
        [System.Collections.Generic.List[PSCustomObject]]$Results,
        [hashtable]$Stats
    )

    try {
        $Results | Select-Object MachineId, ComputerDnsName, OsPlatform, HealthStatus,
            FirstSeen, LastSeen, DaysInactive, LifespanHours,
            SubscriptionId, AzureVmName, HasExclusionTag,
            CurrentTags, TargetTag, TagsToRemove, Action, Reason |
            Export-Csv -Path $script:ReportPath -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        Write-Log "Tag report CSV: $($script:ReportPath)" -Level OK
    }
    catch {
        Write-Log "Warning: Could not write tag report: $($_.Exception.Message)" -Level WARN
    }
}

# ==============================================================================
# MAIN
# ==============================================================================
try {
    Write-Host ""
    Write-Host "  ╔═══════════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "  ║  MDE-ServerTagsBySubscription v$($script:Version)         ║" -ForegroundColor Cyan
    Write-Host "  ║  Server Hygiene + Subscription Tagging Engine ║" -ForegroundColor Cyan
    Write-Host "  ╚═══════════════════════════════════════════════╝" -ForegroundColor Cyan
    if ($reportOnly) {
        Write-Host "  [DRY-RUN / REPORT-ONLY] No MDE changes will be made." -ForegroundColor Green
    }
    else {
        Write-Host "  [LIVE EXECUTION] Tags WILL be applied to MDE!" -ForegroundColor Yellow
    }
    Write-Host "  Thresholds: Impaired=$($ImpairedDaysThreshold)d | Ephemeral=$($InactiveDaysThreshold)d | ShortLived=$($EphemeralLifespanHours)h" -ForegroundColor Gray
    Write-Host ""

    # ── Step 1: Load exclusion (SOC-protected) tags ──────────────────────────
    Write-Log "=== STEP 1/7: Loading exclusion tags ===" -Level INFO
    Get-ExclusionTags

    # ── Step 2: Authentication ───────────────────────────────────────────────
    Write-Log "=== STEP 2/7: Authentication ===" -Level INFO
    $null = Get-Token

    # ── Step 3: Subscription map ─────────────────────────────────────────────
    Write-Log "=== STEP 3/7: Loading subscription mapping ===" -Level INFO
    $subMap = Get-SubscriptionMap

    # ── Step 4: Fetch all MDE devices ────────────────────────────────────────
    Write-Log "=== STEP 4/7: Fetching MDE devices ===" -Level INFO
    $allDevices = Call-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines"
    Write-Log "Total MDE devices: $($allDevices.Count)" -Level INFO

    # Level 4 discovery: MDE metadata (only when ARM and CLI failed)
    if ($null -eq $subMap -and $autoDiscoverSubscriptions) {
        Write-Log "=== STEP 4b: Level-4 subscription discovery via MDE metadata ===" -Level INFO
        $subMap = Build-SubscriptionMapFromDevices -Devices $allDevices
    }

    if ($null -eq $subMap) {
        Write-Log "WARNING: No subscription mapping available. Active servers will receive NO_SUBSCRIPTION." -Level WARN
        $subMap = @{}
    }

    # ── Step 5: Filter servers (Windows Server + Linux) ──────────────────────
    Write-Log "=== STEP 5/7: Filtering servers ===" -Level INFO
    $servers = Get-Servers -AllDevices $allDevices
    if ($servers.Count -eq 0) {
        Write-Log "No servers found! Verify MDE enrollment and device types in your tenant." -Level ERROR
        throw "No servers found in MDE."
    }

    # ── Step 6: Classify servers ─────────────────────────────────────────────
    Write-Log "=== STEP 6/7: Classifying servers ===" -Level INFO
    $results = Get-ServerClassification -Servers $servers -SubMap $subMap

    # ── Step 7: Apply tags (or report-only) ──────────────────────────────────
    Write-Log "=== STEP 7/7: $(if ($reportOnly) { 'Generating reports' } else { 'Applying tags' }) ===" -Level INFO
    $stats = Set-Tags -Results $results

    # ── Reports ───────────────────────────────────────────────────────────────
    Export-TagReport -Results $results -Stats $stats
    Export-HygieneReport -Results $results

    Write-Log "Script completed successfully!" -Level OK
}
catch {
    Write-Log "FATAL ERROR: $($_.Exception.Message)" -Level ERROR
    Write-Log "Stack trace: $($_.ScriptStackTrace)" -Level ERROR
    throw
}
finally {
    Write-Host "### Completed — $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ###" -ForegroundColor Green
}
