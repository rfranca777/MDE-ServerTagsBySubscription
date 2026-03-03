#Requires -Version 5.1
<#
.SYNOPSIS
    Generate-DeviceGroupsGuide.ps1 — HTML Device Groups guide generator
    for MDE-ServerTagsBySubscription v3.0.0

.DESCRIPTION
    Generates a comprehensive HTML guide documenting the MDE Device Group
    configuration strategy for the MDE-ServerTagsBySubscription project.

    The guide documents:
    - One Device Group per Azure Subscription (with Dynamic Filter rules)
    - Hygiene device groups (DUPLICATED, EPHEMERAL_INACTIVE, etc.)
    - Group priority matrix and naming conventions
    - Step-by-step configuration instructions for the MDE portal
    - KQL filters and Dynamic Rule examples for each group

.PARAMETER OutputPath
    Path to save the generated HTML file.
    Default: ".\reports\DeviceGroups-Guide.html"

.PARAMETER SubscriptionMappingPath
    Path to subscription_mapping.csv to include subscription-specific groups.
    Default: ".\config\subscription_mapping.csv"

.PARAMETER TenantName
    Organization/tenant name displayed in the report header.
    Default: "Organization"

.NOTES
    Version : 3.0.0
    GitHub  : https://github.com/rfranca777/MDE-ServerTagsBySubscription
#>
[CmdletBinding()]
param (
    [string]$OutputPath              = ".\reports\DeviceGroups-Guide.html",
    [string]$SubscriptionMappingPath = ".\config\subscription_mapping.csv",
    [string]$TenantName              = "Organization"
)

$ErrorActionPreference = "Continue"

# Ensure output directory exists
$dir = Split-Path $OutputPath -Parent
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

# Load subscription mapping if available
$subscriptions = @()
if (Test-Path $SubscriptionMappingPath) {
    try {
        $rows = Get-Content $SubscriptionMappingPath -Raw | ConvertFrom-Csv -Delimiter ';'
        foreach ($row in $rows) {
            $id   = ($row.subscriptionId   + '').Trim()
            $name = ($row.subscriptionName + '').Trim()
            if ($id) {
                $tag  = $name.ToUpper() -replace '[\s\-]+', '_' -replace '[^A-Z0-9_]', '' -replace '_+', '_'
                $tag  = $tag.Trim('_')
                if ($tag.Length -gt 200) { $tag = $tag.Substring(0, 200) }
                if (-not $tag) { $tag = "UNKNOWN_$($id.Substring(0,8))" }
                $subscriptions += [PSCustomObject]@{ Id = $id; Name = $name; Tag = $tag }
            }
        }
    }
    catch { Write-Warning "Could not load subscription mapping: $($_.Exception.Message)" }
}

# ── Build subscription group rows ─────────────────────────────────────────────
$subGroupRows = if ($subscriptions.Count -gt 0) {
    ($subscriptions | ForEach-Object {
        $s = $_
        @"
        <tr>
            <td><code>SRV-SUB-$($s.Tag)</code></td>
            <td>$($s.Name)</td>
            <td><code>$($s.Id)</code></td>
            <td><code>machineTags Contains "$($s.Tag)"</code></td>
            <td>Medium</td>
            <td><span class="badge badge-green">Active</span></td>
        </tr>
"@
    }) -join "`n"
}
else {
    @"
        <tr>
            <td colspan="6" style="text-align:center;color:#888;">
                No subscriptions loaded from <code>config/subscription_mapping.csv</code>.<br>
                Run the core sync script with <code>-autoDiscoverSubscriptions `$true</code> first,
                then regenerate this guide.
            </td>
        </tr>
"@
}

# ── Generate HTML ─────────────────────────────────────────────────────────────
$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MDE Device Groups Guide — $TenantName</title>
    <style>
        :root {
            --blue: #0078d4; --green: #107c10; --red: #a4262c;
            --yellow: #797673; --bg: #f8f9fa; --card: #fff;
            --border: #e1e4e8; --text: #24292e; --muted: #586069;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
        .header { background: linear-gradient(135deg, #0078d4, #004d8f); color: white; padding: 40px; }
        .header h1 { font-size: 28px; font-weight: 700; }
        .header p  { opacity: .85; margin-top: 8px; font-size: 15px; }
        .badge { padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }
        .badge-green  { background: #e3f1e3; color: #107c10; }
        .badge-red    { background: #fde7e9; color: #a4262c; }
        .badge-yellow { background: #fff4ce; color: #6f4900; }
        .badge-blue   { background: #cce5ff; color: #004085; }
        .badge-gray   { background: #f0f0f0; color: #444; }
        .container { max-width: 1200px; margin: 0 auto; padding: 32px 24px; }
        .section { background: var(--card); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 24px; overflow: hidden; }
        .section-header { padding: 16px 20px; border-bottom: 1px solid var(--border); background: #f6f8fa; }
        .section-header h2 { font-size: 18px; color: var(--blue); }
        .section-header p  { color: var(--muted); font-size: 13px; margin-top: 4px; }
        .section-body { padding: 20px; }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th { background: #f6f8fa; padding: 10px 12px; text-align: left; border-bottom: 2px solid var(--border); font-weight: 600; }
        td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
        tr:last-child td { border-bottom: none; }
        tr:hover { background: #f6f8fa; }
        code { background: #f3f4f6; padding: 2px 6px; border-radius: 4px; font-family: 'SFMono-Regular', Consolas, monospace; font-size: 12px; color: #e36209; }
        pre  { background: #1e1e1e; color: #d4d4d4; padding: 16px; border-radius: 6px; overflow-x: auto; font-size: 12.5px; line-height: 1.5; margin: 12px 0; }
        .info-box { background: #e8f4fd; border-left: 4px solid var(--blue); padding: 12px 16px; border-radius: 0 6px 6px 0; margin: 12px 0; font-size: 13.5px; }
        .warn-box { background: #fff9e6; border-left: 4px solid #f0a500; padding: 12px 16px; border-radius: 0 6px 6px 0; margin: 12px 0; font-size: 13.5px; }
        .priority { display: inline-block; width: 24px; height: 24px; border-radius: 50%; text-align: center; line-height: 24px; font-size: 12px; font-weight: 700; color: white; }
        .p-high   { background: #a4262c; }
        .p-med    { background: #f0a500; }
        .p-low    { background: #107c10; }
        .footer { text-align: center; padding: 24px; color: var(--muted); font-size: 12px; }
    </style>
</head>
<body>
<div class="header">
    <h1>MDE Device Groups Configuration Guide</h1>
    <p>MDE-ServerTagsBySubscription v3.0.0 &bull; Tenant: $TenantName &bull; Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm') UTC</p>
</div>

<div class="container">

    <!-- Overview -->
    <div class="section">
        <div class="section-header">
            <h2>Overview</h2>
            <p>Device group strategy aligned with v3.0.0 tag taxonomy</p>
        </div>
        <div class="section-body">
            <div class="info-box">
                <strong>Architecture:</strong> One Device Group per Azure Subscription (tag-based Dynamic Filter)
                + dedicated hygiene groups for operational tags. Each server belongs to exactly ONE subscription group
                and optionally ONE hygiene group.
            </div>
            <p style="margin-top:12px;">Device groups in Microsoft Defender for Endpoint control:</p>
            <ul style="margin: 8px 0 0 20px; font-size:13.5px;">
                <li>Role-Based Access Control (RBAC) — which SOC analysts can see which servers</li>
                <li>Automated Investigation &amp; Response (AIR) automation level</li>
                <li>Device remediation permissions scoping</li>
                <li>Notification and alert routing policies</li>
            </ul>
            <div class="warn-box" style="margin-top:12px;">
                <strong>Important:</strong> MDE Device Groups use tag-based Dynamic Filter rules (<code>machineTags Contains "TAG_NAME"</code>).
                Groups are evaluated in priority order — lower number = higher priority. Assign your hygiene
                groups higher priority (lower number) than subscription groups.
            </div>
        </div>
    </div>

    <!-- Hygiene Groups -->
    <div class="section">
        <div class="section-header">
            <h2>Hygiene Device Groups</h2>
            <p>Groups for operational tags — high priority, require SOC attention</p>
        </div>
        <div class="section-body">
            <table>
                <thead>
                    <tr>
                        <th>Priority</th>
                        <th>Group Name</th>
                        <th>Tag Filter</th>
                        <th>Purpose</th>
                        <th>Automation Level</th>
                        <th>Recommended RBAC</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td><span class="priority p-high">1</span></td>
                        <td><code>SRV-HYGIENE-DUPLICATED</code></td>
                        <td><code>machineTags Contains "DUPLICATED"</code></td>
                        <td>Stale duplicate MDE records — candidates for offboarding</td>
                        <td>No automated remediation</td>
                        <td>SecOps Tier 2, MDE Admins</td>
                    </tr>
                    <tr>
                        <td><span class="priority p-high">2</span></td>
                        <td><code>SRV-HYGIENE-EPHEMERAL</code></td>
                        <td><code>machineTags Contains "EPHEMERAL_INACTIVE"</code></td>
                        <td>Inactive/ephemeral servers — scheduled for cleanup</td>
                        <td>Semi-automated</td>
                        <td>SecOps Tier 1, SysAdmins</td>
                    </tr>
                    <tr>
                        <td><span class="priority p-med">3</span></td>
                        <td><code>SRV-HYGIENE-IMPAIRED</code></td>
                        <td><code>machineTags Contains "IMPAIRED_COMMUNICATION"</code></td>
                        <td>Degraded sensor communication — requires investigation</td>
                        <td>Fully automated</td>
                        <td>SecOps Tier 1</td>
                    </tr>
                    <tr>
                        <td><span class="priority p-med">4</span></td>
                        <td><code>SRV-HYGIENE-NOSUB</code></td>
                        <td><code>machineTags Contains "NO_SUBSCRIPTION"</code></td>
                        <td>Active servers without Azure subscription mapping</td>
                        <td>Fully automated</td>
                        <td>Cloud Ops, SecOps Tier 2</td>
                    </tr>
                    <tr>
                        <td><span class="priority p-med">5</span></td>
                        <td><code>SRV-HYGIENE-MISMATCHED</code></td>
                        <td><code>machineTags Contains "MISMATCHED"</code></td>
                        <td>Hostname mismatch between MDE and Azure — review required</td>
                        <td>Semi-automated</td>
                        <td>Cloud Ops, SecOps Tier 2</td>
                    </tr>
                </tbody>
            </table>
        </div>
    </div>

    <!-- Subscription Groups -->
    <div class="section">
        <div class="section-header">
            <h2>Subscription Device Groups</h2>
            <p>One group per Azure Subscription — auto-assigned via tag</p>
        </div>
        <div class="section-body">
            <table>
                <thead>
                    <tr>
                        <th>Group Name</th>
                        <th>Subscription Name</th>
                        <th>Subscription ID</th>
                        <th>Tag Filter</th>
                        <th>Priority</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    $subGroupRows
                </tbody>
            </table>
        </div>
    </div>

    <!-- Configuration Steps -->
    <div class="section">
        <div class="section-header">
            <h2>Configuration Steps — MDE Portal</h2>
            <p>Step-by-step guide to create device groups in Microsoft Defender portal</p>
        </div>
        <div class="section-body">
            <ol style="margin-left:20px; line-height:2;">
                <li>Navigate to: <strong>security.microsoft.com</strong> → Settings → Endpoints → Device groups</li>
                <li>Click <strong>Add device group</strong></li>
                <li>Enter <strong>Group name</strong> (use the names from the tables above)</li>
                <li>Set <strong>Automation level</strong> per the table recommendation</li>
                <li>Under <strong>Devices</strong> tab, set Matching criteria:</li>
            </ol>
            <pre>
Criteria Type  : Tag
Operator       : Contains
Value          : [TAG_NAME_FROM_TABLE]
            </pre>
            <ol start="6" style="margin-left:20px; line-height:2;">
                <li>Under <strong>User access</strong>, assign roles (SecOps Tier 1/2, MDE Admins)</li>
                <li>Click <strong>Done</strong>, then confirm with <strong>Submit</strong></li>
                <li>Repeat for each group in the tables above</li>
            </ol>
            <div class="info-box">
                <strong>Priority Order:</strong> In the Device groups list, use drag-and-drop to order groups.
                Hygiene groups (1-5) should be above subscription groups (6+).
                The last group should always be <code>Ungrouped devices</code> or an "All Servers" catch-all.
            </div>
        </div>
    </div>

    <!-- KQL Quick Checks -->
    <div class="section">
        <div class="section-header">
            <h2>KQL Quick Validation Queries</h2>
            <p>Run in MDE Advanced Hunting to verify group membership</p>
        </div>
        <div class="section-body">
            <p><strong>Verify hygiene tags distribution:</strong></p>
            <pre>
DeviceInfo
| where Timestamp &gt; ago(1d)
| where OSPlatform has "Server" or OSPlatform has "Linux"
| summarize arg_max(Timestamp, *) by DeviceId
| extend HygieneTags = tostring(AdditionalFields.machineTags)
| extend IsHygiene = HygieneTags has_any("DUPLICATED","EPHEMERAL_INACTIVE","IMPAIRED_COMMUNICATION","NO_SUBSCRIPTION","MISMATCHED")
| summarize Total=dcount(DeviceId), HygieneIssues=countif(IsHygiene) by IsHygiene</pre>
            <p style="margin-top:16px;"><strong>Count servers per subscription group:</strong></p>
            <pre>
DeviceInfo
| where Timestamp &gt; ago(1d)
| where OSPlatform has "Server" or OSPlatform has "Linux"
| summarize arg_max(Timestamp, *) by DeviceId
| extend Tags = tostring(AdditionalFields.machineTags)
| where Tags !has "DUPLICATED" and Tags !has "EPHEMERAL_INACTIVE"
      and Tags !has "IMPAIRED_COMMUNICATION" and Tags !has "NO_SUBSCRIPTION"
      and Tags !has "MISMATCHED"
| extend SubscriptionTag = extract(@"([A-Z0-9_]{3,})", 1, Tags)
| summarize Count=dcount(DeviceId) by SubscriptionTag
| order by Count desc</pre>
        </div>
    </div>

</div>
<div class="footer">
    MDE-ServerTagsBySubscription v3.0.0 &bull;
    <a href="https://github.com/rfranca777/MDE-ServerTagsBySubscription" style="color:#0078d4;">GitHub</a> &bull;
    Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') UTC
</div>
</body>
</html>
"@

Set-Content -Path $OutputPath -Value $html -Encoding UTF8
Write-Host "[OK] Device Groups Guide generated: $OutputPath" -ForegroundColor Green
Write-Host "     Subscriptions included: $($subscriptions.Count)" -ForegroundColor Gray

# Open in browser if available
try {
    if ($env:OS -like "*Windows*" -or $IsWindows) {
        Start-Process $OutputPath -ErrorAction SilentlyContinue
        Write-Host "     Opened in default browser" -ForegroundColor Gray
    }
} catch {}
