# OU-driven offboarding

`scripts/identity/Invoke-ADUserOffboarding.ps1` turns "move the account to the offboarding
OU" into a repeatable process.

## Stages

**Stage 1: disable** (every account directly in `-OffboardingOU`)

| Step | Condition |
|---|---|
| Reset password to a 32-character random value | account enabled and no `-SkipPasswordReset` |
| Disable | account enabled |
| Remove from each group in `memberOf` | always (the primary group is not in `memberOf` and stays) |
| Set description to `Offboarded yyyy-MM-dd` | always; the old description is kept in the action log (always written with `-Apply`) |
| Move to `-DisabledOU` | only if no earlier step failed |

If a step fails, the account stays in the offboarding OU with tracking status
`DisableIncomplete`, so the next run retries it; the retention period restarts when the
retry completes.

Every pass through stage 1 starts a new retention period. If the account already has an
open tracking record (it was offboarded before, restored, and is now offboarded again),
that record is closed as `Superseded` and a new record with today's date is created.

**Stage 2: retention** (every account directly in `-DisabledOU`)

| Decision | Condition | Result |
|---|---|---|
| Delete | tracked, disabled date older than `-RetentionDays` | deleted only with `-Apply -AllowDeletion` |
| Upcoming | due within `-WarningDays` | listed in the summary |
| Retain | not yet due | nothing |
| NoRecord | no tracking entry (moved there by hand) | warning, never deleted |
| InvalidDate | tracking entry without a readable date | warning, never deleted |
| ReEnabled | account enabled again | warning, never deleted |
| DisabledThisRun | stage 1 processed it in this run | never deleted in the same run |

With `-Apply`, open records whose account is no longer in the disabled OU (restored or
moved by hand) are closed as `Restored`, so a later return cannot reuse the old date.

## Modes

| Switches | Stage 1 | Stage 2 | Tracking file |
|---|---|---|---|
| none (default) | preview | preview | not written |
| `-Apply` | performed | due accounts reported as `NotAllowed` | written |
| `-Apply -AllowDeletion` | performed | due accounts deleted (prompts unless `-Confirm:$false`) | written |

`-WhatIf` and `-Confirm` work in every mode.

## Guard rails

- `-OffboardingOU` and `-DisabledOU` must be different and must not be well-known
  containers (`CN=Users`, `CN=Computers`, `CN=Builtin`, `OU=Domain Controllers` and similar).
- `-MaxAccounts` (default 25): with `-Apply`, stage 1 stops before any change if the
  offboarding OU holds more accounts, and stage 2 deletes nothing if more accounts are due.
  Raise it deliberately for a planned bulk offboarding.
- With `-Apply`, the tracking file and the action log are written in a `finally` block, so
  a failure in stage 2 never loses the record of stage 1 changes. Without `-LogPath`, the
  action log goes next to the tracking file as `offboarding-actions-<timestamp>.csv`.

## Tracking file

Written with `Export-Csv` through a temporary file, so group DNs containing commas stay in
one column and an interrupted run cannot leave a half-written file. Columns:
`SamAccountName, ObjectGuid, Name, Mail, Title, OriginalDN, Groups, DisabledDate,
ScheduledDeletionDate, DeletionDate, Status`. Status is `Disabled`, `DisableIncomplete`,
`Deleted`, `Superseded` or `Restored`; only the first two are open. Dates use ISO 8601 (`2026-11-27T09:00:00.0000000+00:00`).
Entries are matched by object GUID, so a reused sAMAccountName never inherits an old
deletion date. Older files with culture-formatted dates are still read.

Keep the tracking file somewhere only administrators can read; it lists group memberships.

## Scheduling

Run it daily as a scheduled task under a dedicated account with delegated rights on the
two OUs only. Start without `-AllowDeletion` for at least one retention period and review
the action logs before enabling deletion:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-ADUserOffboarding.ps1 `
    -OffboardingOU 'OU=Offboarding,DC=corp,DC=example,DC=com' `
    -DisabledOU 'OU=Disabled Users,DC=corp,DC=example,DC=com' `
    -TrackingCsvPath 'D:\Offboarding\tracking.csv' -LogPath 'D:\Offboarding\actions.csv' `
    -Apply -AllowDeletion -Confirm:$false `
    -SmtpServer smtp.corp.example.com -MailFrom offboarding@corp.example.com -MailTo it-team@corp.example.com
```

The summary is returned as `.Summary` on the result object, written to the information
stream (`-InformationAction Continue` to show it), and emailed when `-SmtpServer` is set.

## Not covered

Mailbox conversion, licence removal, home-folder archiving and similar steps depend on
the rest of the environment and are out of scope. Run them before the account reaches
the disabled OU.
