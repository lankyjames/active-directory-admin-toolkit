[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    . (Get-ToolkitScriptPath 'scripts/reporting/Get-ADComputerPatchGroupReport.ps1') `
        -SearchBase 'OU=Servers,DC=corp,DC=example,DC=com' -GroupNamePattern 'x'

    $script:Base = 'OU=Servers,DC=corp,DC=example,DC=com'
    $script:Pattern = '^[^-]+-PATCH-(STANDARD|MANUAL)$'

    function New-Computer {
        param([string]$Name, [string[]]$MemberOf = @(), [bool]$Enabled = $true)
        [pscustomobject]@{
            Name              = $Name
            MemberOf          = $MemberOf
            Enabled           = $Enabled
            OperatingSystem   = 'Windows Server 2022 Standard'
            DistinguishedName = "CN=$Name,$script:Base"
        }
    }
    function Get-GroupDn { param([string]$Name) "CN=$Name,OU=Groups,DC=corp,DC=example,DC=com" }
}

Describe 'Get-PatchGroupStatus' {
    It 'classifies by number of groups' {
        Get-PatchGroupStatus -GroupName @() | Should -Be 'NoPatchGroup'
        Get-PatchGroupStatus -GroupName @('A') | Should -Be 'OK'
        Get-PatchGroupStatus -GroupName @('A', 'B') | Should -Be 'MultiplePatchGroups'
    }
}

Describe 'Get-PatchGroupReport' {
    BeforeEach {
        Mock Get-ADComputer {
            @(
                New-Computer -Name 'SRV-B' -MemberOf @((Get-GroupDn 'SITE1-PATCH-STANDARD'), (Get-GroupDn 'File Share Users'))
                New-Computer -Name 'SRV-A' -MemberOf @((Get-GroupDn 'SITE1-PATCH-STANDARD'), (Get-GroupDn 'SITE1-PATCH-MANUAL'))
                New-Computer -Name 'SRV-C'
                New-Computer -Name 'SRV-OLD' -Enabled $false -MemberOf @(Get-GroupDn 'SITE1-PATCH-MANUAL')
            )
        }
        Mock Get-ADGroup { [pscustomobject]@{ Name = ([string]$Identity -replace '^CN=([^,]+),.*$', '$1') } } -ParameterFilter { $Identity }
    }

    It 'reports matching groups and a status per computer, sorted by name' {
        $rows = @(Get-PatchGroupReport -SearchBase $script:Base -GroupNamePattern $script:Pattern)
        $rows.ComputerName | Should -Be @('SRV-A', 'SRV-B', 'SRV-C')
        ($rows | Where-Object ComputerName -eq 'SRV-A').Status | Should -Be 'MultiplePatchGroups'
        ($rows | Where-Object ComputerName -eq 'SRV-B').PatchGroups | Should -Be 'SITE1-PATCH-STANDARD'
        ($rows | Where-Object ComputerName -eq 'SRV-B').Status | Should -Be 'OK'
        ($rows | Where-Object ComputerName -eq 'SRV-C').Status | Should -Be 'NoPatchGroup'
    }

    It 'resolves each distinct group only once' {
        $null = Get-PatchGroupReport -SearchBase $script:Base -GroupNamePattern $script:Pattern
        Should -Invoke Get-ADGroup -Times 3 -Exactly
    }

    It 'includes disabled computers when asked' {
        $rows = @(Get-PatchGroupReport -SearchBase $script:Base -GroupNamePattern $script:Pattern -IncludeDisabled)
        $rows.ComputerName | Should -Contain 'SRV-OLD'
    }

    It 'uses the in-chain matching rule for nested membership' {
        Mock Get-ADGroup { @([pscustomobject]@{ Name = 'SITE1-PATCH-MANUAL' }) } -ParameterFilter { $LDAPFilter }
        $rows = @(Get-PatchGroupReport -SearchBase $script:Base -GroupNamePattern $script:Pattern -Recursive)
        ($rows | Where-Object ComputerName -eq 'SRV-C').PatchGroups | Should -Be 'SITE1-PATCH-MANUAL'
        Should -Invoke Get-ADGroup -ParameterFilter { $LDAPFilter -like '(member:1.2.840.113556.1.4.1941:=CN=SRV-C,*' }
    }

    It 'skips groups that cannot be resolved without failing' {
        Mock Get-ADGroup { throw 'Cannot find object' } -ParameterFilter { $Identity -like '*File Share Users*' }
        $rows = @(Get-PatchGroupReport -SearchBase $script:Base -GroupNamePattern $script:Pattern)
        ($rows | Where-Object ComputerName -eq 'SRV-B').Status | Should -Be 'OK'
    }

    It 'rejects an invalid pattern up front' {
        { Get-PatchGroupReport -SearchBase $script:Base -GroupNamePattern '([' } | Should -Throw
    }
}
