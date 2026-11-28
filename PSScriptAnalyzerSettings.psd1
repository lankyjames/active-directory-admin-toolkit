@{
    # Errors and warnings fail CI. Information-level findings are advisory.
    Severity     = @('Error', 'Warning')

    IncludeDefaultRules = $true

    Rules        = @{
        # Scripts must run on Windows PowerShell 5.1 and PowerShell 7.
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.2')
        }
    }
}
