# MDE-ServerTagsBySubscription

[![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-blue?logo=powershell)](https://github.com/PowerShell/PowerShell)
[![Version](https://img.shields.io/badge/Version-3.0.0-brightgreen)](https://github.com/rfranca777/MDE-ServerTagsBySubscription/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)
[![Safe Mode](https://img.shields.io/badge/Default%20Mode-DryRun%2FReportOnly-success)](https://github.com/rfranca777/MDE-ServerTagsBySubscription)

> **Server-only** MDE tagging engine. Assigns exactly **one tag per server** based on its Azure Subscription affiliation and health status. Built for enterprise-scale environments with SOC-protected tag coexistence, exponential rate-limit backoff, and monthly hygiene reports.

---

## Table of Contents

- [Overview](#overview)
- [Tag Taxonomy v3.0](#tag-taxonomy-v30)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
- [Classification Logic](#classification-logic)
- [Project Structure](#project-structure)
- [Parameters Reference](#parameters-reference)
- [Permissions Required](#permissions-required)
- [Subscription Discovery (4-Level Cascade)](#subscription-discovery-4-level-cascade)
- [SOC-Protected Tags (exclusion_tags.csv)](#soc-protected-tags-exclusion_tagscsv)
- [Azure Automation Deployment](#azure-automation-deployment)
- [Scheduled Task (Windows)](#scheduled-task-windows)
- [KQL Queries](#kql-queries)
- [Device Groups Strategy](#device-groups-strategy)
- [Testing](#testing)
- [Differences from v2.2 (MDE-ServerTags)](#differences-from-v22-mde-servertags)
- [Troubleshooting](#troubleshooting)
- [Related Projects](#related-projects)

---

## Overview

**MDE-ServerTagsBySubscription** is a focused hygiene and tagging engine for Microsoft Defender for Endpoint (MDE), scoped exclusively to **Windows Server** and **Linux VM** device types. It implements the v3.0 tag taxonomy with 7 classification priorities, replacing the v2.x naming convention while maintaining full backward compatibility.

### Key Capabilities

| Capability | Details |
|---|---|
| **Server-only scope** | Windows Server + Linux VMs only. Workstations, mobile, IoT excluded |
| **Subscription tagging** | Tag = sanitized Azure Subscription `displayName` (UPPERCASE, 200-char limit) |
| **5 operational tags** | `DUPLICATED`, `EPHEMERAL_INACTIVE`, `IMPAIRED_COMMUNICATION`, `NO_SUBSCRIPTION`, `MISMATCHED` |
| **SOC tag protection** | `exclusion_tags.csv` — protected tags (Quarantine, VIP) **never removed** |
| **4-level sub discovery** | CSV → ARM API → Azure CLI → MDE device metadata |
| **Bulk API** | 25 devices/call + individual fallback on 403 |
| **Exponential backoff** | 429 rate-limit: 30s → 60s → 120s → 240s (max 300s) |
| **Legacy cleanup** | Removes v2.x tags: `DUPLICADA_EXCLUIR`, `EFEMERO`, `INATIVO_40D`, `INATIVO_7D` |
| **Hygiene report** | Monthly CSV + ASCII summary with before/after stats |
| **Default: safe** | `reportOnly = $true` — zero changes until you explicitly opt in |

---

## Tag Taxonomy v3.0

```
┌─────────────────────────────┬──────────────────────────────────────────────────────────────┐
│ Tag                         │ Condition                                                    │
├─────────────────────────────┼──────────────────────────────────────────────────────────────┤
│ {SUBSCRIPTION_NAME}         │ Active healthy server with matching Azure subscription       │
│ DUPLICATED                  │ Same hostname, multiple MDE records → oldest record          │
│ EPHEMERAL_INACTIVE          │ Lifespan ≤48h + inactive OR inactive ≥ InactiveDaysThreshold │
│ IMPAIRED_COMMUNICATION      │ ImpairedCommunication health OR no-comm [7d, 30d) range      │
│ NO_SUBSCRIPTION             │ Active server with no Azure subscription metadata            │
│ MISMATCHED                  │ Has Azure metadata but hostname ≠ Azure VM name              │
└─────────────────────────────┴──────────────────────────────────────────────────────────────┘
```

> **Note on v2.x → v3.0 migration:** The script automatically detects and removes legacy v2.x tags (`DUPLICADA_EXCLUIR`, `EFEMERO`, `INATIVO_40D`, `INATIVO_7D`) and applies the new names. This migration is transparent and requires no manual intervention.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│  MDE-ServerTagsBySubscription v3.0.0                                │
│                                                                     │
│  ┌──────────────┐  ┌─────────────────┐  ┌────────────────────────┐ │
│  │ exclusion_   │  │ config/          │  │ config.json            │ │
│  │ tags.csv     │  │ subscription_    │  │ (thresholds, settings) │ │
│  │ (SOC tags)   │  │ mapping.csv      │  │                        │ │
│  └──────┬───────┘  └────────┬────────┘  └──────────┬─────────────┘ │
│         │                  │                       │               │
│  ┌──────▼───────────────────▼───────────────────────▼─────────────┐ │
│  │  01-Core/Sync-MDE-ServerTagsBySubscription.ps1 (v3.0.0)        │ │
│  │                                                                 │ │
│  │  STEP 1: Load exclusion tags (SOC protection)                  │ │
│  │  STEP 2: MDE token (OAuth2 client_credentials)                 │ │
│  │  STEP 3: Subscription map (4-level cascade)                    │ │
│  │  STEP 4: Fetch all MDE devices (paginated)                     │ │
│  │  STEP 5: Filter servers (WindowsServer + Linux VMs)            │ │
│  │  STEP 6: Classify (7-priority decision tree)                   │ │
│  │  STEP 7: Apply tags (bulk API) + generate reports              │ │
│  └─────────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌──────────────────┐  ┌──────────────────┐  ┌─────────────────┐  │
│  │  02-Automation   │  │  03-Scheduler    │  │  05-Tests       │  │
│  │  (Azure AA)      │  │  (Windows Task)  │  │  (14 tests)     │  │
│  └──────────────────┘  └──────────────────┘  └─────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

### Prerequisites

- PowerShell 5.1 or higher (all scripts use **UTF-8 BOM** encoding — required for PS5 to parse Unicode characters correctly)
- App Registration in Azure AD with `Machine.ReadWrite.All` permission (MDE API)
- Optional: `Reader` RBAC role on Azure subscriptions (for ARM-based discovery)

### 1. Clone the repository

```powershell
git clone https://github.com/rfranca777/MDE-ServerTagsBySubscription.git
cd MDE-ServerTagsBySubscription
```

### 2. Run in Dry-Run mode (safe — no changes)

```powershell
.\01-Core\Sync-MDE-ServerTagsBySubscription.ps1 `
    -tenantId  "YOUR_TENANT_ID" `
    -appId     "YOUR_APP_ID" `
    -appSecret "YOUR_APP_SECRET" `
    -DryRun
```

### 3. Review the generated reports

```
reports/
├── TagReport-2026-02-19_14-30.csv      # Per-server classification + actions
├── HygieneReport-2026-02-19_14-30.csv  # Full hygiene snapshot
└── ServerTags-2026-02-19_14-30.log     # Execution log
```

### 4. Apply changes (live execution)

```powershell
.\01-Core\Sync-MDE-ServerTagsBySubscription.ps1 `
    -tenantId  "YOUR_TENANT_ID" `
    -appId     "YOUR_APP_ID" `
    -appSecret "YOUR_APP_SECRET" `
    -reportOnly $false
```

---

## Classification Logic

The 7-priority decision tree is evaluated for each server in order:

```
Server (Windows Server / Linux VM)
         │
         ▼
┌─────────────────────────────────────────────────────────┐
│ P1: DUPLICATED                                          │
│     Same hostname (case-insensitive short-name),        │
│     multiple MDE machineIds → oldest by lastSeen tagged │
│     Exception: VMSS instances (_N, _NNNNNN) are skipped │
└──────────────────────┬──────────────────────────────────┘
                       │ (not duplicate)
                       ▼
┌─────────────────────────────────────────────────────────┐
│ P2: EPHEMERAL_INACTIVE (short-lived)                    │
│     lifespanHours <= EphemeralLifespanHours (48h)       │
│     AND healthStatus in {Inactive, NoSensorData}        │
│     AND no active Azure VM link                         │
│     → If has Azure link: classify by subscription instead│
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│ P3: IMPAIRED_COMMUNICATION                              │
│     healthStatus == ImpairedCommunication               │
│     OR daysInactive in [ImpairedDaysThreshold, InactiveDaysThreshold)│
│     Default window: 7-30 days                          │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│ P4: EPHEMERAL_INACTIVE (long-inactive)                  │
│     daysInactive >= InactiveDaysThreshold (default 30d) │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│ P5: Active server — subscription classification         │
│  5a. Has subId in map + hostname matches Azure VM name  │
│      → Tag = {SUBSCRIPTION_NAME}                        │
│  5b. Has subId + hostname MISMATCH                      │
│      → Tag = MISMATCHED                                 │
│  5c. No Azure metadata at all                           │
│      → Tag = NO_SUBSCRIPTION                            │
└─────────────────────────────────────────────────────────┘
```

---

## Project Structure

```
MDE-ServerTagsBySubscription/
├── .gitignore
├── README.md
├── config.json                              # Central configuration reference
├── exclusion_tags.csv                       # SOC-protected tags (never removed)
│
├── config/
│   └── subscription_mapping.csv            # Auto-populated on first run
│
├── 01-Core/
│   └── Sync-MDE-ServerTagsBySubscription.ps1  # v3.0.0 main engine (~1,100 lines)
│
├── 02-Automation/
│   ├── Deploy-AA-Infrastructure.ps1        # Azure Automation Account deployer (10 stages)
│   └── Runbook-SyncServerTags.ps1          # AA-native runbook wrapper
│
├── 03-Scheduler/
│   ├── Run-ServerTagSync.ps1               # Daily orchestration wrapper
│   └── Install-ScheduledTask.ps1           # Windows Task Scheduler installer
│
├── 04-KQL/
│   └── hygiene-queries.kql                 # 3 Advanced Hunting KQL queries
│
├── 05-Tests/
│   └── Test-E2E.ps1                        # 14-test E2E + unit test suite
│
├── 06-DeviceGroups/
│   └── Generate-DeviceGroupsGuide.ps1      # HTML guide generator
│
└── reports/                                # Runtime output (gitignored)
    ├── TagReport-*.csv
    ├── HygieneReport-*.csv
    └── ServerTags-*.log
```

---

## Parameters Reference

| Parameter | Type | Default | Description |
|---|---|---|---|
| `tenantId` | string | *required* | Azure AD Tenant ID |
| `appId` | string | *required* | App Registration Client ID |
| `appSecret` | string | *required* | App Registration Client Secret |
| `reportOnly` | bool | `$true` | Simulation mode — no API changes |
| `DryRun` | switch | — | Alias for `-reportOnly $true` |
| `subscriptionMappingPath` | string | `.\config\subscription_mapping.csv` | CSV path |
| `autoDiscoverSubscriptions` | bool | `$true` | Enable 4-level cascade discovery |
| `saveDiscoveredCsv` | bool | `$true` | Persist discovered subs to CSV |
| `excludeSubscriptions` | string[] | `@()` | Subscription GUIDs to skip |
| `InactiveDaysThreshold` | int | `30` | Days for EPHEMERAL_INACTIVE (long) |
| `ImpairedDaysThreshold` | int | `7` | Days for IMPAIRED_COMMUNICATION |
| `EphemeralLifespanHours` | int | `48` | Hours for short-lived ephemeral |
| `IncludeArc` | bool | `$true` | Include Azure Arc servers |
| `ExclusionTagsPath` | string | `.\exclusion_tags.csv` | SOC-protected tags CSV |
| `GenerateHygieneReport` | bool | `$true` | Generate hygiene report |

---

## Permissions Required

| Permission | Scope | Required |
|---|---|---|
| `Machine.ReadWrite.All` | MDE API | **Yes** — read devices + apply tags |
| `SecurityRecommendations.Read.All` | MDE API | Optional — advanced health checks |
| `Reader` RBAC | Azure Subscription | Optional — ARM-based sub discovery |
| `Device.Read.All` | Microsoft Graph | Optional — Entra enrichment |

### App Registration Setup

```powershell
# Grant MDE API permissions (requires Global Admin or Application Admin)
# In Azure Portal: App Registration -> API Permissions -> Add permission
# -> APIs my organization uses -> WindowsDefenderATP -> Application permissions
# -> Machine.ReadWrite.All -> Grant admin consent
```

---

## Subscription Discovery (4-Level Cascade)

```
Level 1: CSV (subscription_mapping.csv)
         ↓ if not found/empty
Level 2: Azure Resource Manager API
         (requires App Reg with Reader RBAC on subscriptions)
         ↓ if unavailable
Level 3: Azure CLI (az account list)
         (requires az login on the server)
         ↓ if unavailable
Level 4: MDE Device Metadata
         (extracts vmMetadata.resourceId subscription IDs — no extra permissions)
```

The discovered mapping is saved to `config/subscription_mapping.csv` for reuse on subsequent runs.

---

## SOC-Protected Tags (exclusion_tags.csv)

Add any tag name to `exclusion_tags.csv` (one per row, under a `Tag` header) to mark it as SOC-protected. The script will **never remove** these tags, regardless of classification.

```csv
Tag
Investigating
Quarantine
VIP
PCI_SCOPE
HIPAA_SCOPE
ForensicHold
IR_HOLD
```

The script will **still add** the appropriate managed tag alongside the exclusion tag. Only removal is blocked.

---

## Azure Automation Deployment

```powershell
# Deploy full Azure Automation infrastructure (10 stages)
.\02-Automation\Deploy-AA-Infrastructure.ps1 `
    -TenantId       "YOUR_TENANT_ID" `
    -AppId          "YOUR_APP_ID" `
    -AppSecret      "YOUR_APP_SECRET" `
    -SubscriptionId "YOUR_AZURE_SUBSCRIPTION_ID" `
    -ReportOnly     $true    # Start in report-only mode
```

This creates:
- Resource Group: `rg-mde-servertagsbysub`
- Automation Account: `aa-mde-servertagsbysub`
- System-assigned Managed Identity + Reader RBAC
- Automation variables (TenantId, AppId, AppSecret encrypted, thresholds)
- Published runbook: `Sync-MDE-ServerTagsBySubscription`
- Daily schedule: `Daily-MDE-ServerTags-Sync` at 02:00 UTC

---

## Scheduled Task (Windows)

```powershell
# Install as Windows Scheduled Task (requires Administrator)
.\03-Scheduler\Install-ScheduledTask.ps1 `
    -TenantId  "YOUR_TENANT_ID" `
    -AppId     "YOUR_APP_ID" `
    -AppSecret "YOUR_APP_SECRET" `
    -RunTime   "02:00" `
    -ReportOnly $true

# Remove task
.\03-Scheduler\Install-ScheduledTask.ps1 -Uninstall
```

---

## KQL Queries

Three pre-built KQL queries in `04-KQL/hygiene-queries.kql`:

1. **Tag Distribution** — Current hygiene status overview (color-coded health indicators)
2. **Duplicate Detection** — Identifies same-hostname duplicates for review
3. **Temporal Evolution** — Tag changes over the last 30 days (trend analysis)

Paste into Microsoft Defender portal → Advanced Hunting, or import into Microsoft Sentinel.

---

## Device Groups Strategy

Generate the full HTML Device Groups configuration guide:

```powershell
.\06-DeviceGroups\Generate-DeviceGroupsGuide.ps1 `
    -TenantName "Your Organization" `
    -OutputPath ".\reports\DeviceGroups-Guide.html"
```

The guide documents 5 hygiene groups + one group per subscription, with Dynamic Filter rules, RBAC recommendations, and portal configuration steps.

---

## Testing

### Run all unit tests (no API credentials needed)

```powershell
.\05-Tests\Test-E2E.ps1 -RunUnitTestsOnly $true
```

### Run all tests including E2E against subscription -2

```powershell
.\05-Tests\Test-E2E.ps1 `
    -TenantId  "YOUR_TENANT_ID" `
    -AppId     "YOUR_APP_ID" `
    -AppSecret "YOUR_APP_SECRET"
```

### Run a specific test

```powershell
.\05-Tests\Test-E2E.ps1 -TestId "T04"   # DUPLICATED detection only
.\05-Tests\Test-E2E.ps1 -TestId "T14"   # Full E2E sub -2 validation
```

**Test coverage:**

| Test | Type | Description |
|---|---|---|
| T01 | Unit | ConvertTo-TagName 7-step sanitization |
| T02 | Unit | Parse-MdeDate InvariantCulture parsing |
| T03 | Unit | Get-ExclusionTags CSV loading |
| T04 | Unit | DUPLICATED detection (mock data) |
| T05 | Unit | EPHEMERAL_INACTIVE short-lived detection |
| T06 | Unit | IMPAIRED_COMMUNICATION classification |
| T07 | Unit | EPHEMERAL_INACTIVE long-inactive (>30d) |
| T08 | Unit | NO_SUBSCRIPTION active server |
| T09 | Unit | MISMATCHED hostname detection |
| T10 | Unit | Subscription tag assignment |
| T11 | Unit | Exclusion tag protection (never remove) |
| T12 | Integration | DryRun mode (real API, no changes) |
| T13 | Integration | MDE token acquisition |
| T14 | Integration | Full E2E DryRun — sub `-2` validation |

---

## Differences from v2.2 (MDE-ServerTags)

| Feature | v2.2.0 (MDE-ServerTags) | v3.0.0 (This project) |
|---|---|---|
| Tag: duplicates | `DUPLICADA_EXCLUIR` | `DUPLICATED` |
| Tag: ephemeral | `EFEMERO` | `EPHEMERAL_INACTIVE` |
| Tag: inactive 40d | `INATIVO_40D` | `EPHEMERAL_INACTIVE` (configurable) |
| Tag: inactive 7d | `INATIVO_7D` | `IMPAIRED_COMMUNICATION` |
| Tag: no sub | *(none)* | `NO_SUBSCRIPTION` |
| Tag: hostname mismatch | *(none)* | `MISMATCHED` |
| SOC tag protection | *(none)* | `exclusion_tags.csv` |
| Rate-limit backoff | Fixed 180s | Exponential 30s→300s |
| Inactive threshold | Hardcoded 40d/7d | Configurable `-InactiveDaysThreshold` |
| Hygiene report | *(none)* | Monthly CSV + ASCII summary |
| DryRun switch | *(none)* | `-DryRun` switch |
| Legacy cleanup | v1.x tags only | v2.x tags (DUPLICADA_EXCLUIR, EFEMERO, etc.) |

> **v3.0.0 supersedes v2.2.0.** `MDE-ServerTagsBySubscription` is the consolidated successor — it unifies the classification logic from both `MDE-ServerTags` (v2.2) and the intermediate `MDE-ServerTags-BySubscription` development branch into a single, spec-aligned engine with full PS5 compatibility. The v2.2 repo is archived as **[LEGACY]**.

---

## Troubleshooting

### "ARM Token unavailable"

The script gracefully falls back to Azure CLI or MDE metadata discovery. This is a warning, not an error. Add `Reader` RBAC to the App Registration on your Azure subscriptions to enable ARM-based discovery.

### "No servers found"

- Verify that the App Registration has `Machine.ReadWrite.All` and admin consent is granted
- Check that MDE has enrolled servers (they appear as `Windows Server 20xx` or Linux distro names in the portal)
- Run with `-autoDiscoverSubscriptions $true` on first use

### Tags not applying

1. First run with `-DryRun` and review the `TagReport-*.csv` to verify classification is correct
2. Check that `reportOnly = $false` is explicitly set
3. Verify the App Registration has `Machine.ReadWrite.All` (not just `.Read.All`)
4. Check the execution log for 403/429 errors

### VMSS instances incorrectly marked DUPLICATED

- VMSS instances are auto-detected by hostname pattern (`_N`, `_NNNNNN`, `vmss`, `scaleset`)
- If your VMSS uses a different pattern, the Classification engine will warn and skip it
- Review the `ServerTags-*.log` for `VMSS detected` entries

---

## Related Projects

| Project | Description | Link |
|---|---|---|
| **MDE-DeviceGovernance** | 🏆 **Full enterprise governance platform** — unified lifecycle engine for all device types (servers + workstations), Entra ID group sync, Azure Automation runbooks, 16-stage deployer, webhook notifications. Use this when you need the complete solution. | [GitHub](https://github.com/rfranca777/MDE-DeviceGovernance) |
| **MDE-PolicyAutomation** | Azure Policy automation for MDE | [GitHub](https://github.com/rfranca777/MDE-PolicyAutomation) |
| **MDE-ServerTags** | ~~v2.2 engine~~ **[LEGACY — archived]** — superseded by this project | [GitHub](https://github.com/rfranca777/MDE-ServerTags) |

> **This project (`MDE-ServerTagsBySubscription`) is the PS5.1-compatible, lightweight companion** for Windows Server environments where you only need subscription-based tagging without cloud dependencies. For the full enterprise governance stack, use **MDE-DeviceGovernance**.

---

## License

MIT License — see [LICENSE](LICENSE) file.

---

*MDE-ServerTagsBySubscription v3.0.0 — Rafael França — github.com/rfranca777*
