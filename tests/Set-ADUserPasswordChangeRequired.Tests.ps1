[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    . (Get-ToolkitScriptPath 'scripts/identity/Set-ADUserPasswordChangeRequired.ps1') -CsvPath 'unused.csv'

    function New-PwUser {
        param([string]$Sam, [bool]$Enabled = $true, [bool]$Cannot = $true, [bool]$Never = $true, [int64]$PwdLastSet = 133000000000000000, $AdminCount = $null)
        [pscustomobject]@{
            SamAccountName       = $Sam
            Enabled              = $Enabled
            CannotChangePassword = $Cannot
            PasswordNeverExpires = $Never
            pwdLastSet           = $PwdLastSet
            adminCount           = $AdminCount
            DistinguishedName    = "CN=$Sam,OU=Staff,DC=corp,DC=example,DC=com"
        }
    }
}

Describe 'Read-TargetCsv' {
    It 'trims names, skips blanks and removes duplicates' {
        $path = Join-Path $TestDrive 'users.csv'
        Set-Content -LiteralPath $path -Value @('SamAccountName', ' alex.example ', '', 'alex.example', 'sam.test')
        Read-TargetCsv -Path $path | Should -Be @('alex.example', 'sam.test')
    }
    It 'throws on a header-only CSV instead of silently doing nothing' {
        $path = Join-Path $TestDrive 'empty.csv'
        Set-Content -LiteralPath $path -Value 'SamAccountName'
        { Read-TargetCsv -Path $path } | Should -Throw '*no data rows*'
    }
    It 'throws when the column is missing' {
        $path = Join-Path $TestDrive 'wrong.csv'
        Set-Content -LiteralPath $path -Value @('User', 'alex.example')
        { Read-TargetCsv -Path $path } | Should -Throw "*does not contain a 'SamAccountName' column*"
    }
    It 'accepts a header with a byte-order mark and different case' {
        $path = Join-Path $TestDrive 'bom.csv'
        [System.IO.File]::WriteAllText($path, "samaccountname`r`nalex.example`r`n", (New-Object System.Text.UTF8Encoding($true)))
        Read-TargetCsv -Path $path | Should -Be @('alex.example')
    }
}

Describe 'Get-PasswordChangePlan' {
    It 'clears both blocking flags and sets change at logon' {
        (Get-PasswordChangePlan -User (New-PwUser 'a')).Steps |
            Should -Be @('ClearCannotChangePassword', 'ClearPasswordNeverExpires', 'SetChangePasswordAtLogon')
    }
    It 'reports an account that is already compliant' {
        $plan = Get-PasswordChangePlan -User (New-PwUser 'a' -Cannot $false -Never $false -PwdLastSet 0)
        $plan.Skip | Should -Be 'AlreadyCompliant'
        $plan.Steps.Count | Should -Be 0
    }
    It 'skips disabled accounts unless asked' {
        (Get-PasswordChangePlan -User (New-PwUser 'a' -Enabled $false)).Skip | Should -Be 'Disabled'
        (Get-PasswordChangePlan -User (New-PwUser 'a' -Enabled $false) -IncludeDisabled).Skip | Should -Be ''
    }
    It 'flags protected accounts' {
        (Get-PasswordChangePlan -User (New-PwUser 'a' -AdminCount 1)).Notes | Should -Match 'adminCount=1'
    }
}

Describe 'Test-MustChangePassword' {
    It 'is true only when pwdLastSet is zero' {
        Test-MustChangePassword -User (New-PwUser 'a' -PwdLastSet 0) | Should -BeTrue
        Test-MustChangePassword -User (New-PwUser 'a') | Should -BeFalse
    }
}

Describe 'Invoke-PasswordChangeRequirement' {
    BeforeEach {
        Mock Set-ADUser { }
        Mock Get-ADUser { New-PwUser 'alex.example' -Cannot $false -Never $false -PwdLastSet 0 }
    }

    It 'previews without writing' {
        $result = Invoke-PasswordChangeRequirement -Users @(New-PwUser 'alex.example')
        Should -Invoke Set-ADUser -Times 0 -Exactly
        $result.Status | Should -Be 'Preview'
        $result.Verified | Should -BeFalse
    }

    It 'clears the flags before setting change at logon, then verifies' {
        $script:Order = New-Object System.Collections.Generic.List[string]
        Mock Set-ADUser { if ($null -ne $ChangePasswordAtLogon) { $script:Order.Add('logon') } else { $script:Order.Add('clear') } }
        $result = Invoke-PasswordChangeRequirement -Users @(New-PwUser 'alex.example') -Apply -Confirm:$false -Connection @{ Server = 'dc01.corp.example.com' }
        $script:Order | Should -Be @('clear', 'logon')
        Should -Invoke Get-ADUser -Times 1 -Exactly -ParameterFilter { $Server -eq 'dc01.corp.example.com' }
        $result.Status | Should -Be 'Applied'
        $result.Verified | Should -BeTrue
    }

    It 'reports VerifyFailed when the read-back still shows the flags' {
        Mock Get-ADUser { New-PwUser 'alex.example' }
        $result = Invoke-PasswordChangeRequirement -Users @(New-PwUser 'alex.example') -Apply -Confirm:$false
        $result.Status | Should -Be 'VerifyFailed'
    }

    It 'makes no changes under -WhatIf' {
        $result = Invoke-PasswordChangeRequirement -Users @(New-PwUser 'alex.example') -Apply -WhatIf
        Should -Invoke Set-ADUser -Times 0 -Exactly
        $result.Status | Should -Be 'Declined'
    }

    It 'records errors per user and continues' {
        Mock Set-ADUser { throw 'Access is denied' }
        $result = @(Invoke-PasswordChangeRequirement -Users @((New-PwUser 'a'), (New-PwUser 'b')) -Apply -Confirm:$false)
        $result.Count | Should -Be 2
        $result[0].Status | Should -Be 'Error'
        $result[0].Notes | Should -Match 'Access is denied'
    }

    It 'lists names that were not found' {
        $result = @(Invoke-PasswordChangeRequirement -Users @() -NotFound @('ghost.user'))
        $result[0].Status | Should -Be 'NotFound'
    }
}
