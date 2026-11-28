[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    . (Get-ToolkitScriptPath 'scripts/reporting/Get-ADLastLogonReport.ps1')

    $script:Now = [datetime]'2026-11-27T12:00:00'

    function New-LogonObject {
        param([string]$Name, $LastLogonTimestamp = $null, [datetime]$Created = '2020-01-01', [bool]$Enabled = $true, [string]$Guid = ([guid]::NewGuid().ToString()))
        [pscustomobject]@{
            Name               = $Name
            SamAccountName     = $Name
            DistinguishedName  = "CN=$Name,OU=Staff,DC=corp,DC=example,DC=com"
            Enabled            = $Enabled
            lastLogonTimestamp = $(if ($null -ne $LastLogonTimestamp) { ([datetime]$LastLogonTimestamp).ToFileTime() } else { $null })
            whenCreated        = $Created
            ObjectGUID         = $Guid
        }
    }
}

Describe 'ConvertFrom-ADFileTime' {
    It 'returns null for zero, null and never' {
        ConvertFrom-ADFileTime 0 | Should -BeNullOrEmpty
        ConvertFrom-ADFileTime $null | Should -BeNullOrEmpty
        ConvertFrom-ADFileTime ([int64]::MaxValue) | Should -BeNullOrEmpty
    }
    It 'converts a FILETIME' {
        ConvertFrom-ADFileTime ($script:Now.ToFileTime()) | Should -Be $script:Now
    }
}

Describe 'Get-LogonStatus thresholds' {
    BeforeAll { $script:Cutoff = $script:Now.AddDays(-90) }

    It 'is Active exactly at the cutoff' {
        Get-LogonStatus -LastLogon $script:Cutoff -WhenCreated $null -Cutoff $script:Cutoff | Should -Be 'Active'
    }
    It 'is Stale one second before the cutoff' {
        Get-LogonStatus -LastLogon $script:Cutoff.AddSeconds(-1) -WhenCreated $null -Cutoff $script:Cutoff | Should -Be 'Stale'
    }
    It 'is NeverLoggedOn for an old account with no logon' {
        Get-LogonStatus -LastLogon $null -WhenCreated $script:Now.AddYears(-1) -Cutoff $script:Cutoff | Should -Be 'NeverLoggedOn'
    }
    It 'is NewNeverLoggedOn for a recently created account with no logon' {
        Get-LogonStatus -LastLogon $null -WhenCreated $script:Now.AddDays(-2) -Cutoff $script:Cutoff | Should -Be 'NewNeverLoggedOn'
    }
}

Describe 'Test-StatusInMode' {
    It 'includes never-logged-on accounts in Stale mode but not new ones' {
        Test-StatusInMode -Status 'NeverLoggedOn' -Mode 'Stale' | Should -BeTrue
        Test-StatusInMode -Status 'NewNeverLoggedOn' -Mode 'Stale' | Should -BeFalse
        Test-StatusInMode -Status 'Active' -Mode 'Stale' | Should -BeFalse
    }
    It 'returns only Active in Active mode' {
        Test-StatusInMode -Status 'Active' -Mode 'Active' | Should -BeTrue
        Test-StatusInMode -Status 'Stale' -Mode 'Active' | Should -BeFalse
    }
}

Describe 'Get-LastLogonReport' {
    BeforeEach {
        $script:Objects = @(
            New-LogonObject -Name 'active1' -LastLogonTimestamp $script:Now.AddDays(-5) -Guid 'g1'
            New-LogonObject -Name 'stale1' -LastLogonTimestamp $script:Now.AddDays(-200) -Guid 'g2'
            New-LogonObject -Name 'never1' -Guid 'g3'
            New-LogonObject -Name 'new1' -Created $script:Now.AddDays(-1) -Guid 'g4'
            New-LogonObject -Name 'disabled1' -LastLogonTimestamp $script:Now.AddDays(-400) -Enabled $false -Guid 'g5'
        )
        Mock Get-ADUser { $script:Objects } -ParameterFilter { -not $Server }
    }

    It 'returns stale and never-logged-on enabled accounts in Stale mode' {
        $names = @(Get-LastLogonReport -Days 90 -Mode Stale -Now $script:Now).Name
        $names | Should -Be @('stale1', 'never1')
    }

    It 'includes disabled accounts when asked' {
        $names = @(Get-LastLogonReport -Days 90 -Mode Stale -IncludeDisabled -Now $script:Now).Name
        $names | Should -Contain 'disabled1'
    }

    It 'returns only active accounts in Active mode' {
        @(Get-LastLogonReport -Days 90 -Mode Active -Now $script:Now).Name | Should -Be @('active1')
    }

    It 'calculates days since logon' {
        $row = Get-LastLogonReport -Days 90 -Mode Active -Now $script:Now
        $row.DaysSinceLogon | Should -Be 5
    }

    It 'uses a newer per-DC lastLogon value with -Accurate and lists unreachable DCs' {
        Mock Get-ADDomainController { @([pscustomobject]@{ HostName = 'dc01.corp.example.com' }, [pscustomobject]@{ HostName = 'dc02.corp.example.com' }) }
        Mock Get-ADUser { @([pscustomobject]@{ ObjectGUID = 'g2'; lastLogon = $script:Now.AddDays(-1).ToFileTime() }) } -ParameterFilter { $Server -eq 'dc01.corp.example.com' }
        Mock Get-ADUser { throw 'RPC server unavailable' } -ParameterFilter { $Server -eq 'dc02.corp.example.com' }
        $rows = @(Get-LastLogonReport -Days 90 -Mode All -Accurate -Now $script:Now -WarningAction SilentlyContinue)
        $stale1 = $rows | Where-Object Name -eq 'stale1'
        $stale1.Status | Should -Be 'Active'
        $stale1.Source | Should -Be 'lastLogon'
        $stale1.DCsFailed | Should -Be 'dc02.corp.example.com'
        Should -Invoke Get-ADUser -Times 1 -Exactly -ParameterFilter { $Server -eq 'dc01.corp.example.com' }
    }

    It 'looks up a supplied computer list and reports names that do not exist' {
        Mock Get-ADComputer { @(New-LogonObject -Name 'PC-001' -LastLogonTimestamp $script:Now.AddDays(-100)) } -ParameterFilter { $Filter -eq "Name -eq 'PC-001'" }
        Mock Get-ADComputer { @() } -ParameterFilter { $Filter -eq "Name -eq 'PC-404'" }
        $rows = @(Get-LastLogonReport -ObjectType Computer -Identity @('PC-001', 'PC-404', 'PC-001') -Mode All -Now $script:Now)
        $rows.Count | Should -Be 2
        ($rows | Where-Object Name -eq 'PC-404').Status | Should -Be 'NotFound'
        ($rows | Where-Object Name -eq 'PC-001').Status | Should -Be 'Stale'
    }
}
