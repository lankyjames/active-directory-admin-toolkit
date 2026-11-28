# active-directory-admin-toolkit

PowerShell scripts for everyday Active Directory administration: HR-driven attribute
updates, OU-driven offboarding, bulk password-change enforcement, stale-account and
patch-group reporting, and health diagnostics for replication, DNS, time, AdminSDHolder
and account lockouts.

## Overview

Each script is standalone and has comment-based help (`Get-Help .\script.ps1 -Full`).
Scripts that change AD **preview by default** and need `-Apply` to make changes. Every
change goes through `ShouldProcess`, so `-WhatIf` and `-Confirm` work as well. The
reporting and health scripts are read-only.

## Why

These are the tasks that tend to be done with one-off snippets during an incident or a
cleanup project, where it is easy to get them wrong:

- name-based matching that updates the wrong person when two people share a surname;
- a hand-built CSV tracking file whose columns shift when values contain commas;
- retention logic that deletes an account too early because it reuses an old date;
- password-flag changes verified against a DC that has not received them yet;
- a stale-account report that trusts a replicated timestamp that can lag by two weeks;
- event parsing that reads a field name Event Viewer shows but the event XML does not use.

The scripts here handle those cases deliberately and are covered by Pester tests.

## Audience

AD administrators and infrastructure engineers who are comfortable with PowerShell and
the ActiveDirectory module, and who review a script before running it in production.

## Contents

| Script | Purpose | Changes AD? | Testing status |
|---|---|---|---|
| [`scripts/identity/Sync-ADUserAttribute.ps1`](scripts/identity/Sync-ADUserAttribute.ps1) | Update title, department, office and manager from an HR CSV, with strict matching and before/after CSV logs | Yes, with `-Apply` | Tested (52 tests) |
| [`scripts/identity/Invoke-ADUserOffboarding.ps1`](scripts/identity/Invoke-ADUserOffboarding.ps1) | Disable, strip groups and move users from an offboarding OU; delete after a retention period | Yes, with `-Apply`; deletion also needs `-AllowDeletion` | Tested (44 tests) |
| [`scripts/identity/Set-ADUserPasswordChangeRequired.ps1`](scripts/identity/Set-ADUserPasswordChangeRequired.ps1) | Force "change password at next logon" for users from a CSV or OU, with read-back verification | Yes, with `-Apply` | Tested (15 tests) |
| [`scripts/reporting/Get-ADLastLogonReport.ps1`](scripts/reporting/Get-ADLastLogonReport.ps1) | Stale or active users/computers, optionally accurate across all DCs | No | Tested (14 tests) |
| [`scripts/reporting/Get-ADComputerPatchGroupReport.ps1`](scripts/reporting/Get-ADComputerPatchGroupReport.ps1) | Patching-group membership per computer, flagging none or conflicting groups | No | Tested (7 tests) |
| [`scripts/health/Invoke-ADHealthCheck.ps1`](scripts/health/Invoke-ADHealthCheck.ps1) | Replication failures, DC DNS record consistency, stale NS records, time skew, DCDiag, evidence bundle | No | Tested (17 tests) |
| [`scripts/health/Get-ADProtectedAccountReport.ps1`](scripts/health/Get-ADProtectedAccountReport.ps1) | Explain AdminSDHolder/adminCount protection, including membership via the primary group | No | Tested (12 tests) |
| [`scripts/health/Find-ADLockoutSource.ps1`](scripts/health/Find-ADLockoutSource.ps1) | Per-DC lockout state and 4740/4771/4625 events grouped by source | No | Tested (10 tests) |

"Tested" means the script's logic is exercised by automated Pester tests against mocked
AD cmdlets in an isolated container. None of these scripts has been validated against a
production directory by this project. Treat them as reviewed starting points, not as
production-ready tools.

Supporting material:

- [`docs/attribute-sync.md`](docs/attribute-sync.md): matching rules, column mapping, logs
- [`docs/offboarding.md`](docs/offboarding.md): stages, tracking file, scheduling
- [`docs/health-and-lockouts.md`](docs/health-and-lockouts.md): reading the health check, AdminSDHolder and lockout results
- [`examples/`](examples/): synthetic input files

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.2+ on Windows.
- RSAT ActiveDirectory module (`#Requires -Modules ActiveDirectory`).
- `Invoke-ADHealthCheck.ps1` also needs the RSAT AD DS tools (`repadmin`, `dcdiag`,
  `netdom`), `w32tm`, and the DnsClient module (`Resolve-DnsName`).
- `Find-ADLockoutSource.ps1` needs remote Security log access on DCs.
- Permissions as listed in each script's `.NOTES` section.

## Installation

Clone or download the repository, then unblock the scripts if they came from a download:

```powershell
git clone <repository-url>
Get-ChildItem .\active-directory-admin-toolkit -Recurse -Filter *.ps1 | Unblock-File
```

No module installation is needed; run the scripts directly.

## Configuration

Everything is passed as parameters; nothing environment-specific is hard-coded. The
values you will usually set:

| Script | Key parameters |
|---|---|
| Sync-ADUserAttribute | `-CsvPath`, `-ColumnMap`, `-SamAccountNameFormat`, `-AcceptedSamPattern`, `-OverwriteAttribute`, `-OfficeFromOU` |
| Invoke-ADUserOffboarding | `-OffboardingOU`, `-DisabledOU`, `-TrackingCsvPath`, `-RetentionDays`, `-WarningDays`, `-SmtpServer`/`-MailFrom`/`-MailTo` |
| Set-ADUserPasswordChangeRequired | `-CsvPath` or `-SearchBase`, `-Server` |
| Get-ADLastLogonReport | `-ObjectType`, `-Days`, `-Mode`, `-Accurate`, `-SearchBase` or `-Identity` |
| Get-ADComputerPatchGroupReport | `-SearchBase`, `-GroupNamePattern` |
| Invoke-ADHealthCheck | `-Checks`, `-OutputPath`, time thresholds |

All scripts accept `-Server` and `-Credential`. Credentials are never stored; pass a
`[PSCredential]` from `Get-Credential` or your secret store.

## Usage

Examples use the fictional domain `corp.example.com` (`DC=corp,DC=example,DC=com`).

```powershell
# HR attribute sync: preview first, review the change log, then apply.
.\scripts\identity\Sync-ADUserAttribute.ps1 -CsvPath .\examples\hr-export.example.csv `
    -ColumnMap @{ Department = 'Department' } -LogPath .\sync-preview.csv
.\scripts\identity\Sync-ADUserAttribute.ps1 -CsvPath .\hr.csv -ColumnMap @{ Department = 'Department' } -Apply

# Offboarding: preview, then apply without deletion, then (scheduled) with deletion.
$ou = @{
    OffboardingOU   = 'OU=Offboarding,DC=corp,DC=example,DC=com'
    DisabledOU      = 'OU=Disabled Users,DC=corp,DC=example,DC=com'
    TrackingCsvPath = 'D:\Offboarding\tracking.csv'
}
(.\scripts\identity\Invoke-ADUserOffboarding.ps1 @ou).Summary
.\scripts\identity\Invoke-ADUserOffboarding.ps1 @ou -Apply -LogPath D:\Offboarding\actions.csv
.\scripts\identity\Invoke-ADUserOffboarding.ps1 @ou -Apply -AllowDeletion -Confirm:$false

# Force a password change for a list of users and keep a verification report.
.\scripts\identity\Set-ADUserPasswordChangeRequired.ps1 -CsvPath .\examples\password-change-users.example.csv
.\scripts\identity\Set-ADUserPasswordChangeRequired.ps1 -CsvPath .\users.csv -Apply -ResultPath .\results.csv

# Computers with no logon in 60 days, accurate across all DCs.
.\scripts\reporting\Get-ADLastLogonReport.ps1 -ObjectType Computer -Days 60 -Accurate -OutputPath .\stale.csv

# Servers with no patching group or with two.
.\scripts\reporting\Get-ADComputerPatchGroupReport.ps1 -SearchBase 'OU=Servers,DC=corp,DC=example,DC=com' `
    -GroupNamePattern '^[^-]+-PATCH-(STANDARD|MANUAL)$' | Where-Object Status -ne 'OK'

# Health check with an evidence bundle.
.\scripts\health\Invoke-ADHealthCheck.ps1 -Checks Replication, Dns, Time, DcDiag, Evidence

# Accounts that kept adminCount=1 after leaving privileged groups.
.\scripts\health\Get-ADProtectedAccountReport.ps1 | Where-Object Classification -eq 'OrphanedAdminCount'

# Where are this account's bad passwords coming from?
(.\scripts\health\Find-ADLockoutSource.ps1 -Identity alex.example -Hours 4).Sources
```

## Safety

- **Preview by default.** `Sync-ADUserAttribute`, `Invoke-ADUserOffboarding` and
  `Set-ADUserPasswordChangeRequired` change nothing unless `-Apply` is given. With `-Apply`,
  `-WhatIf` shows each change and `-Confirm` prompts for it.
- **Deletion is a separate opt-in.** The offboarding script deletes accounts only with
  `-Apply -AllowDeletion`, only accounts that have an open tracking record with a readable
  date past the retention period, never accounts that were re-enabled, and never an account
  it disabled in the same run. Every offboarding starts a new retention period, including
  for accounts that were restored and offboarded again. Deletion has `ConfirmImpact = High`
  and prompts per account unless `-Confirm:$false` is passed.
- **Guard rails for unattended runs.** The offboarding OUs must differ and cannot be
  well-known containers such as `CN=Users`. `-MaxAccounts` (default 25) stops stage 1
  before any change, and blocks all deletions, when more accounts than that are involved.
- **Before/after logging.** The attribute sync logs every decision with before and after
  values; the offboarding script logs every action, including the previous description.
  Logs (and, with `-Apply`, the tracking file) are written even if a run stops part-way.
- **No ambiguous user matches.** The attribute sync skips rows that match more than one
  account and rows that resolve to the same account as another row.
- **Manager matching is heuristic by default.** When a manager search returns several
  people, the attribute sync narrows them by same OU, enabled state and first-name prefix,
  and logs which steps it used. Use `-StrictManagerMatch` to set a manager only when exactly
  one account matches. Names containing `*` are rejected.
- **Read-only diagnostics.** The reporting and health scripts only read from AD, DNS, event
  logs and native tools, and write result files to the paths you give them.
- **Permissions.** Run with the least privilege that the task needs; each script lists
  what it requires in `.NOTES`. Exclude service and shared accounts from password and
  offboarding targets.

## Limitations

- The attribute sync assumes a `first.last`-style sAMAccountName convention. Other
  conventions work through `-SamAccountNameFormat` and `-AcceptedSamPattern`, but names
  that do not follow any rule will land in the not-found log.
- The offboarding script uses `Remove-ADUser`; accounts with child objects (for example
  mobile device partnerships) fail to delete and are logged as errors for manual handling.
  The optional email uses `Send-MailMessage`, which Microsoft marks as obsolete.
- `Get-ADLastLogonReport -Accurate` runs one query per DC and can be slow in large domains.
- `Invoke-ADHealthCheck` parses `repadmin` and `dcdiag` output in English.
- `Get-ADProtectedAccountReport` is diagnostic only; it does not clear `adminCount` or
  re-enable inheritance.
- `Find-ADLockoutSource` depends on DC audit policy and log retention; the caller-host
  investigation is a manual checklist in [`docs/health-and-lockouts.md`](docs/health-and-lockouts.md).

## Testing

Tests use Pester 5+ with a stub `ActiveDirectory` module (`tests/stubs`) whose commands
throw unless mocked, so tests cannot reach a real directory. They exercise CSV mapping,
skip-if-populated and overwrite rules, user and manager matching including ambiguity
handling, duplicate detection, offboarding stage and retention decisions, tracking-file
round trips, stale-account thresholds, replication/DNS/time/dcdiag parsing, AdminSDHolder
classification, event parsing, and `-WhatIf`/preview behaviour.

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path .\tests -Output Detailed
```

Current result: 171 tests passing, PSScriptAnalyzer clean. CI runs both on every push and
pull request (`.github/workflows/ci.yml`).

## AI-assisted development

These tools were developed with AI assistance: initial implementations were generated
iteratively with an AI assistant from the maintainer's requirements, then consolidated,
refactored, sanitized, and tested by the maintainer. Review every script before use in
your environment.

## License

[MIT](LICENSE)
