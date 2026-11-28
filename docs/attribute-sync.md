# HR attribute sync

`scripts/identity/Sync-ADUserAttribute.ps1` updates `title`, `department`,
`physicalDeliveryOfficeName` and `manager` from an HR export.

## Input and column mapping

The CSV needs at least a given-name and a surname column. Defaults:

| Logical field | Default column | Used for |
|---|---|---|
| GivenName | `GivenName` | matching |
| Surname | `Surname` | matching |
| FormattedName | `FormattedName` (`Last, First Middle`) | fallback matching |
| Title | `JobTitle` | `title` |
| Department | not mapped | `department` |
| Office | not mapped | `physicalDeliveryOfficeName` |
| ManagerName | `ManagerName` (`Last, First`) | `manager` |

Override any of them with `-ColumnMap`; map a field to `''` to ignore it:

```powershell
-ColumnMap @{ Title = 'Job Title'; Department = 'Dept'; ManagerName = 'Manager' }
```

The script stops before touching AD if a mapped column is missing or the file has no data
rows. See `examples/hr-export.example.csv`.

## Matching rules

1. sAMAccountName candidates are built from the given name and every surname word (and
   the joined surname), using `-SamAccountNameFormat` (default `{0}.{1}`, i.e.
   `first.last`). Accents and punctuation are removed (`Zoë O'Example` becomes `zoe.oexample`).
2. Exactly one existing account is a match. More than one is **Ambiguous** and the row is
   skipped; the formatted-name fallback is not tried, so a second spelling cannot pick a
   different person.
3. Only if the primary step finds nothing, the `Last, First` formatted name is tried.
4. Accounts that do not match `-AcceptedSamPattern` (default: exactly two dot-separated
   parts) are never considered, which excludes `first.last.adm`-style admin accounts.
5. If two rows resolve to the same account, both are logged as **DuplicateMatch** and
   neither is applied.

## Manager resolution

The manager name is parsed as `Last, First` (middle names are ignored). The script tries
the sAMAccountName convention first, then directory searches by surname and given name.
Several candidates are narrowed in this order: accepted sAMAccountName pattern, same
immediate OU as the user, enabled accounts, sAMAccountName starting with the first name.
The last three steps are heuristics: they pick one of several real people, so the log note
says which steps were used. With `-StrictManagerMatch` they are skipped and the manager is
set only when exactly one acceptable account matches. If more than one remains, the manager
is logged as **ManagerUnresolved: Ambiguous** with the candidate names, and the attribute is
left alone. Names containing `*` are rejected (`BadFormat`) because `*` would act as a
wildcard in the directory search. A user is never set as their own manager.

## Overwrite policy

- Attributes in `-OverwriteAttribute` (default `Title`, `Manager`) are replaced when the
  CSV value differs. Title, department and office compare case-sensitively, so a
  capitalization fix is applied; manager DNs compare case-insensitively.
- All other attributes are written only when the AD value is empty (**SkipPopulated**
  otherwise).
- `-OfficeFromOU` fills an empty office from the name of the user's immediate OU, for
  directories where OUs are named after sites.

## Logs

The change log (`-LogPath`) has one row per decision:

| Action | Meaning |
|---|---|
| `WouldUpdate` | preview, or declined under `-WhatIf`/`-Confirm` |
| `Updated` | written; `Before` and `After` show the values |
| `NoChange` | AD already has the value |
| `SkipPopulated` | AD has a different value and the attribute is not in the overwrite list |
| `NoValue` | the CSV cell is empty |
| `NotFound`, `Ambiguous`, `DuplicateMatch` | row not applied |
| `ManagerUnresolved` | manager could not be resolved to one account |
| `Error` | a lookup or write failed for that row; `Notes` has the message, other rows continue |

Both logs are written in a `finally` block, so changes already applied are recorded even
if the run stops part-way.

The not-found log (`-NotFoundLogPath`) lists every unmatched row with the full lookup
trace, which is usually enough to see whether the account uses a different naming
pattern or the HR record has a typo.

## Recommended workflow

1. Run in preview against the full export and review the change log in a spreadsheet.
2. Fix not-found and ambiguous rows in HR data or in AD.
3. Run with `-Apply -WhatIf` on a few rows if you want to see the exact operations.
4. Run with `-Apply`, pinning `-Server` to one DC so reads and writes are consistent.
