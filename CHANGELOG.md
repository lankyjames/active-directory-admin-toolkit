# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-11-27

### Added

- `Sync-ADUserAttribute.ps1`: HR CSV to AD attribute sync with configurable column
  mapping, strict sAMAccountName matching, manager resolution with ambiguity handling,
  duplicate-row detection, per-attribute overwrite or skip-if-populated, before/after
  change log and not-found log written even on failure, optional `-StrictManagerMatch`.
  Preview by default.
- `Invoke-ADUserOffboarding.ps1`: OU-driven disable/strip/move stage and retention-based
  deletion stage with an Export-Csv tracking file, ISO 8601 dates, preview by default,
  separate `-AllowDeletion` opt-in, a new retention period for every offboarding, no
  same-run deletion, OU scope checks and a `-MaxAccounts` threshold.
- `Set-ADUserPasswordChangeRequired.ps1`: CSV or OU targeting, clears blocking flags before
  setting change-at-next-logon, verifies on the same DC. Preview by default.
- `Get-ADLastLogonReport.ps1`: stale/active report for users or computers with optional
  per-DC accuracy and visible handling of unreachable DCs.
- `Get-ADComputerPatchGroupReport.ps1`: patching-group membership per computer with
  status for missing or conflicting groups.
- `Invoke-ADHealthCheck.ps1`: replication failure parsing, DC DNS record consistency,
  stale NS detection, time skew, DCDiag summary and optional evidence bundle.
- `Get-ADProtectedAccountReport.ps1`: AdminSDHolder diagnostics using tokenGroups,
  dSHeuristics exclusions and token-group comparison.
- `Find-ADLockoutSource.ps1`: per-DC lockout state and 4740/4771/4625 events summarized by
  source.
- Pester test suite with a stub ActiveDirectory module, PSScriptAnalyzer settings and CI.
