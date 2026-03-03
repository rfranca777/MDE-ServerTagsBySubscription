#Requires -Version 5.1
<#
.SYNOPSIS
    Runbook-SyncServerTags.ps1 — Azure Automation runbook wrapper
    for MDE-ServerTagsBySubscription v3.0.0

.DESCRIPTION
    Azure Automation Account native runbook. Reads all configuration from
    Automation Account variables, then calls the core classification logic inline.
    Designed for System-assigned Managed Identity authentication (preferred)
    with fallback to stored App Registration credentials.

    Required Automation Variables:
        MDE_TenantId              — Azure AD Tenant ID
        MDE_AppId                 — App Registration Client ID
        MDE_AppSecret             — App Registration Secret (Encrypted)
        MDE_InactiveDaysThreshold — Integer string (default "30")
        MDE_ImpairedDaysThreshold — Integer string (default "7")
        MDE_ReportOnly            — Boolean string ("True"/"False")

.NOTES
    Version  : 3.0.0
    GitHub   : https://github.com/rfranca777/MDE-ServerTagsBySubscription
    Deploy   : Use Deploy-AA-Infrastructure.ps1 to set up the full AA environment
#>

$ErrorActionPreference = "Stop"

# ── Fetch Automation Variables ────────────────────────────────────────────────
function Get-AutomationVar {
    param ([string]$Name, [string]$Default = "")
    try {
        $val = Get-AutomationVariable -Name $Name
        if ($null -ne $val) { return $val.ToString() }
    }
    catch {}
    return $Default
}

$tenantId              = Get-AutomationVar -Name "MDE_TenantId"
$appId                 = Get-AutomationVar -Name "MDE_AppId"
$appSecret             = Get-AutomationVar -Name "MDE_AppSecret"
$inactiveDaysStr       = Get-AutomationVar -Name "MDE_InactiveDaysThreshold" -Default "30"
$impairedDaysStr       = Get-AutomationVar -Name "MDE_ImpairedDaysThreshold" -Default "7"
$reportOnlyStr         = Get-AutomationVar -Name "MDE_ReportOnly"            -Default "True"

$InactiveDaysThreshold = [int]$inactiveDaysStr
$ImpairedDaysThreshold = [int]$impairedDaysStr
$reportOnly            = ($reportOnlyStr -eq "True")

Write-Output "=== MDE-ServerTagsBySubscription v3.0.0 Runbook ==="
Write-Output "TenantId               : $tenantId"
Write-Output "AppId                  : $appId"
Write-Output "InactiveDaysThreshold  : $InactiveDaysThreshold"
Write-Output "ImpairedDaysThreshold  : $ImpairedDaysThreshold"
Write-Output "ReportOnly             : $reportOnly"
Write-Output "RunDate                : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') UTC"

# Validate required variables
if ([string]::IsNullOrWhiteSpace($tenantId) -or
    [string]::IsNullOrWhiteSpace($appId)    -or
    [string]::IsNullOrWhiteSpace($appSecret)) {
    throw "Required Automation variables are missing: MDE_TenantId, MDE_AppId, MDE_AppSecret"
}

# ── Auth: acquire MDE token ───────────────────────────────────────────────────
function Get-MdeToken {
    $body = @{
        client_id     = $appId
        client_secret = $appSecret
        grant_type    = "client_credentials"
        scope         = "https://api.securitycenter.microsoft.com/.default"
    }
    $r = Invoke-RestMethod -Method Post `
        -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
        -Body $body -ContentType "application/x-www-form-urlencoded" -ErrorAction Stop
    return $r.access_token
}

# ── API helper ────────────────────────────────────────────────────────────────
function Invoke-MdeApi {
    param ([string]$Uri, [string]$Method = "Get", [string]$Body = $null, [string]$Token)

    $all     = @()
    $url     = $Uri
    $retries = 0
    do {
        $headers = @{ Authorization = "Bearer $Token"; "Content-Type" = "application/json" }
        $params  = @{ Uri = $url; Headers = $headers; Method = $Method; ErrorAction = "Stop" }
        if ($Body) { $params.Body = $Body }
        try {
            $resp = Invoke-RestMethod @params
            if ($resp.value) { $all += $resp.value } else { $all += $resp }
            $url = $resp.'@odata.nextLink'
            $retries = 0
        }
        catch {
            $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch {}
            if ($code -eq 429 -and $retries -lt 3) {
                $wait = [Math]::Min([Math]::Pow(2, $retries) * 30, 300)
                Write-Output "429 rate limit — waiting ${wait}s"
                Start-Sleep -Seconds $wait; $retries++; continue
            }
            throw
        }
    } while ($url)
    return $all
}

# ── Tag sanitization ──────────────────────────────────────────────────────────
function ConvertTo-TagName {
    param ([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return "UNKNOWN" }
    $t = $Name.ToUpper() -replace '[\s\-]+', '_' -replace '[^A-Z0-9_]', '' -replace '_+', '_'
    $t = $t.Trim('_')
    if ($t.Length -gt 200) { $t = $t.Substring(0, 200).TrimEnd('_') }
    return if ([string]::IsNullOrWhiteSpace($t)) { "UNKNOWN" } else { $t }
}

# ── Classification helper (simplified inline for runbook) ─────────────────────
function Get-AzSubId {
    param ($Device)
    if ($Device.vmMetadata -and $Device.vmMetadata.resourceId -match '/subscriptions/([0-9a-f\-]{36})/') {
        return $Matches[1].ToLower()
    }
    if ($Device.vmMetadata -and -not [string]::IsNullOrWhiteSpace($Device.vmMetadata.subscriptionId)) {
        return $Device.vmMetadata.subscriptionId.ToLower()
    }
    return $null
}

# ── Main execution ────────────────────────────────────────────────────────────
try {
    $token = Get-MdeToken
    Write-Output "MDE token acquired"

    # Fetch all devices
    $allDevices = Invoke-MdeApi -Uri "https://api.securitycenter.microsoft.com/api/machines" -Token $token
    Write-Output "Total MDE devices: $($allDevices.Count)"

    # Filter servers (Windows Server + Linux)
    $linuxOS = @("Ubuntu","RedHatEnterpriseLinux","SuseLinuxEnterpriseServer","OracleLinux",
                 "CentOS","Debian","Fedora","Linux","AmazonLinux","Mariner","AlmaLinux","RockyLinux")
    $servers = $allDevices | Where-Object {
        ($_.osPlatform -like "*Server*" -or $_.osPlatform -in $linuxOS -or $_.osPlatform -match '(?i)Linux') -and
        -not [string]::IsNullOrWhiteSpace($_.computerDnsName) -and $_.computerDnsName.Length -ge 3
    }
    Write-Output "Servers filtered: $($servers.Count)"

    # Build subscription map from ARM
    $subMap = @{}
    try {
        $armBody = @{ client_id = $appId; client_secret = $appSecret; grant_type = "client_credentials"
                      scope = "https://management.azure.com/.default" }
        $armR    = Invoke-RestMethod -Method Post `
            -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
            -Body $armBody -ContentType "application/x-www-form-urlencoded"
        $armH    = @{ Authorization = "Bearer $($armR.access_token)"; "Content-Type" = "application/json" }
        $subsR   = Invoke-RestMethod -Uri "https://management.azure.com/subscriptions?api-version=2020-01-01" -Headers $armH
        foreach ($s in $subsR.value | Where-Object { $_.state -eq 'Enabled' }) {
            $subMap[$s.subscriptionId.ToLower()] = @{ Name = $s.displayName; Tag = (ConvertTo-TagName $s.displayName) }
        }
        Write-Output "ARM subscriptions loaded: $($subMap.Count)"
    }
    catch {
        Write-Output "ARM sub discovery failed (using MDE metadata fallback): $($_.Exception.Message)"
        foreach ($dev in $servers) {
            $sid = Get-AzSubId -Device $dev
            if ($sid -and -not $subMap.ContainsKey($sid)) {
                $subMap[$sid] = @{ Name = $sid; Tag = (ConvertTo-TagName $sid) }
            }
        }
        Write-Output "MDE-metadata subscriptions: $($subMap.Count)"
    }

    # Classify and apply tags
    $now     = Get-Date
    $tagsAdded   = 0
    $tagsRemoved = 0
    $bulkUri = "https://api.securitycenter.microsoft.com/api/machines/AddOrRemoveTagForMultipleMachines"

    $managedTags = @("DUPLICATED","EPHEMERAL_INACTIVE","IMPAIRED_COMMUNICATION","NO_SUBSCRIPTION","MISMATCHED",
                     "DUPLICADA_EXCLUIR","EFEMERO","INATIVO_40D","INATIVO_7D","REVIEW_NEEDED") +
                     @($subMap.Values | ForEach-Object { $_.Tag })

    # Duplicate detection
    $groups      = $servers | Group-Object { ($_.computerDnsName -split '\.')[0].ToLower() }
    $duplicateIds = @{}
    foreach ($g in $groups) {
        if ($g.Count -le 1) { continue }
        if ($g.Name -match '_\d+$|\d{6}$|(?i)vmss') { continue }
        $sorted = $g.Group | Sort-Object { [datetime]::Parse($_.lastSeen, [System.Globalization.CultureInfo]::InvariantCulture) } -Descending
        for ($i = 1; $i -lt $sorted.Count; $i++) { $duplicateIds[$sorted[$i].id] = $true }
    }

    $additions = @{}
    $removals  = @{}

    foreach ($srv in $servers) {
        $lastSeen = [datetime]::MinValue
        try { $lastSeen = [datetime]::Parse($srv.lastSeen, [System.Globalization.CultureInfo]::InvariantCulture) } catch {}
        $firstSeen = [datetime]::MinValue
        try { $firstSeen = [datetime]::Parse($srv.firstSeen, [System.Globalization.CultureInfo]::InvariantCulture) } catch {}
        $daysInactive  = if ($lastSeen -gt [datetime]::MinValue) { ($now - $lastSeen).TotalDays } else { 999 }
        $lifespanHours = if ($firstSeen -gt [datetime]::MinValue -and $lastSeen -gt [datetime]::MinValue) { ($lastSeen - $firstSeen).TotalHours } else { 999 }
        $subId = Get-AzSubId -Device $srv

        $tag = if ($duplicateIds.ContainsKey($srv.id)) { "DUPLICATED" }
        elseif ($lifespanHours -le 48 -and $srv.healthStatus -in @("Inactive","NoSensorData") -and $daysInactive -gt 1) {
            if ($subId -and $subMap.ContainsKey($subId)) { $subMap[$subId].Tag } else { "EPHEMERAL_INACTIVE" }
        }
        elseif ($srv.healthStatus -eq "ImpairedCommunication" -or
                ($daysInactive -ge $ImpairedDaysThreshold -and $daysInactive -lt $InactiveDaysThreshold)) { "IMPAIRED_COMMUNICATION" }
        elseif ($daysInactive -ge $InactiveDaysThreshold) { "EPHEMERAL_INACTIVE" }
        elseif ($subId -and $subMap.ContainsKey($subId)) { $subMap[$subId].Tag }
        else { "NO_SUBSCRIPTION" }

        $currentTags    = @(if ($srv.machineTags) { $srv.machineTags } else { @() })
        $tagsToRemove   = @($currentTags | Where-Object { $_ -in $managedTags -and $_ -ne $tag })
        $needsAdd       = $tag -and ($tag -notin $currentTags)

        foreach ($old in $tagsToRemove) {
            if (-not $removals.ContainsKey($old)) { $removals[$old] = @() }
            $removals[$old] += $srv.id
        }
        if ($needsAdd) {
            if (-not $additions.ContainsKey($tag)) { $additions[$tag] = @() }
            $additions[$tag] += $srv.id
        }
    }

    Write-Output "Classification done. Additions: $($additions.Values | ForEach-Object { $_.Count } | Measure-Object -Sum | Select-Object -ExpandProperty Sum) | Removals: $($removals.Values | ForEach-Object { $_.Count } | Measure-Object -Sum | Select-Object -ExpandProperty Sum)"

    if (-not $reportOnly) {
        foreach ($tag in $removals.Keys) {
            $ids = @($removals[$tag])
            for ($i = 0; $i -lt $ids.Count; $i += 25) {
                $chunk = @($ids[$i..[Math]::Min($i+24,$ids.Count-1)])
                $body  = @{ Value = $tag; Action = "Remove"; MachineIds = $chunk } | ConvertTo-Json -Depth 3
                $null  = Invoke-MdeApi -Uri $bulkUri -Method Post -Body $body -Token $token
                $tagsRemoved += $chunk.Count
                Start-Sleep -Seconds 5
            }
        }
        if ($tagsRemoved -gt 0) { Start-Sleep -Seconds 15 }
        foreach ($tag in $additions.Keys) {
            $ids = @($additions[$tag])
            for ($i = 0; $i -lt $ids.Count; $i += 25) {
                $chunk = @($ids[$i..[Math]::Min($i+24,$ids.Count-1)])
                $body  = @{ Value = $tag; Action = "Add"; MachineIds = $chunk } | ConvertTo-Json -Depth 3
                $null  = Invoke-MdeApi -Uri $bulkUri -Method Post -Body $body -Token $token
                $tagsAdded += $chunk.Count
                Start-Sleep -Seconds 5
            }
        }
    }
    else {
        Write-Output "REPORT-ONLY MODE — no changes applied"
    }

    Write-Output "=== Runbook completed: +$tagsAdded added, -$tagsRemoved removed, $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ==="
}
catch {
    Write-Output "FATAL ERROR: $($_.Exception.Message)"
    Write-Output "Stack: $($_.ScriptStackTrace)"
    throw
}
