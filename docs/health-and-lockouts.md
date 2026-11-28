# Health checks, AdminSDHolder and lockouts

## Invoke-ADHealthCheck

Run it from a DC or a management server with RSAT. Each check writes a CSV to the output
folder, and the summary's `Overall` is `Healthy` only when every selected check is clean.

| Check | Problem it finds | Next step |
|---|---|---|
| Replication | `ReplicationFailures.csv` lists links with consecutive failures or a last failure newer than the last success | `repadmin /showrepl <dc> /errorsonly`, then the status code (1722 RPC unavailable, 8453 access denied, 8524 DNS lookup failure) |
| Dns, `STALE` | a DC's A record has extra addresses on some DNS servers | remove the stale address from the zone; replication partners may be using it |
| Dns, `FAIL`/`MISSING` | a DC's A or `_msdcs` GUID CNAME record is wrong or absent | `ipconfig /registerdns` and restart Netlogon on that DC, then recheck |
| Name servers, `FAIL` | an NS record points at a host that no longer resolves | remove the NS record (often a retired DC) |
| Time | offset at or above the warning or critical threshold | check the PDC emulator's external source and that other DCs use `/syncfromflags:domhier` |
| DcDiag | `failed test` lines | read `DcDiag.txt` for the failing DC and test |

`-Checks ... , Evidence` adds raw output (replsummary, showrepl errors, failure cache,
queues, FSMO roles, sites, subnets, site links and connections) for a ticket or escalation.

## Get-ADProtectedAccountReport

SDProp runs on the PDC emulator (every 60 minutes by default). It stamps `adminCount=1`
on members of protected groups and replaces their ACL with the AdminSDHolder ACL, with
inheritance disabled. It never reverts this when membership ends.

| Classification | What it means | What to do |
|---|---|---|
| Protected | still a member of a protected group | remove the membership if it is not intended; otherwise leave it |
| OrphanedAdminCount | no protected membership remains | after review, clear `adminCount` and re-enable inheritance manually |
| PendingSDProp | protected membership, SDProp has not run yet | expected after adding someone to a privileged group |

The `ViaPrimaryGroupOnly` column is the one to watch. A normal nested-membership search
does not follow the primary group, so if a broad group that many users have as their
primary group has been nested in a protected group, affected accounts look clean in
ADUC and in recursive searches but keep getting re-stamped. tokenGroups shows it.

To find what a set of affected accounts share that unaffected accounts do not:

```powershell
.\Get-ADProtectedAccountReport.ps1 -Identity affected.one, affected.two -CompareWith unaffected.one
```

Manual cleanup of an orphaned account (review first; SDProp will undo it if the account
is still protected):

```powershell
Set-ADUser alex.example -Clear adminCount
$user = Get-ADUser alex.example
$acl = Get-Acl -Path "AD:\$($user.DistinguishedName)"
$acl.SetAccessRuleProtection($false, $true)
Set-Acl -Path "AD:\$($user.DistinguishedName)" -AclObject $acl
```

## Find-ADLockoutSource

1. Check `DCState`: `BadPwdCount` and `LastBadPasswordAttempt` per DC show which DCs are
   receiving bad passwords. These attributes do not replicate.
2. Check `Sources`: the source with the most events is usually the culprit.
   - 4740 `Source` is the caller computer reported by the DC.
   - 4771 `Source` is the client IP address; status `0x18` is a bad password.
   - 4625 `Source` is the workstation name or address; logon type 3 is network,
     4 batch (scheduled task), 5 service, 10 remote interactive.
3. If the source is an Exchange, RADIUS, VPN or web server, the real client is behind it;
   check that server's own logs.

On the source machine, as an administrator (you usually cannot run as the user):

- Credential Manager entries for the user: `cmdkey /list` in the user's session, or
  `vaultcmd /listcreds:"Windows Credentials"`.
- Mapped drives: `net use`, `Get-SmbMapping`, and `HKEY_USERS\<SID>\Network`.
- Scheduled tasks and services running as the user:
  `Get-ScheduledTask | Where-Object { $_.Principal.UserId -like '*alex.example*' }` and
  `Get-CimInstance Win32_Service | Where-Object StartName -like '*alex.example*'`.
- Disconnected RDP sessions: `quser /server:<host>`.
- Startup items, Run keys, printers mapped with explicit credentials, and mobile devices
  or mail clients configured with an old password.
