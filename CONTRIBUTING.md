# Contributing

Thanks for helping improve the toolkit.

## Ground rules

- Keep each script standalone, with comment-based help (SYNOPSIS, DESCRIPTION, PARAMETER,
  EXAMPLE, NOTES).
- Any script that changes state must use `[CmdletBinding(SupportsShouldProcess)]`, wrap
  every change in `$PSCmdlet.ShouldProcess()`, and preview by default (`-Apply` to change).
- No environment-specific values: use parameters. Use `corp.example.com`,
  `DC=corp,DC=example,DC=com` and documentation IP ranges (192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24) in examples and tests.
- Scripts must run on Windows PowerShell 5.1 and PowerShell 7.
- Put logic in functions and guard the main block with
  `if ($MyInvocation.InvocationName -ne '.') { ... }` so tests can dot-source the script.

## Tests

- Add or update Pester tests in `tests/` for every behaviour change. Mock AD cmdlets; the
  stub module in `tests/stubs` throws for anything that is not mocked.
- Run before opening a pull request:

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path .\tests -Output Detailed
```

PSScriptAnalyzer must report no errors or warnings. Suppress a rule only with a
`SuppressMessageAttribute` and a written justification.
