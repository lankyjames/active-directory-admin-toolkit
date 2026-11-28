[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    . (Get-ToolkitScriptPath 'scripts/health/Get-ADProtectedAccountReport.ps1')

    $script:DomainSid = 'S-1-5-21-1000000001-1000000002-1000000003'
    $script:Protected = @(Get-ProtectedGroupSid -DomainSid $script:DomainSid -RootDomainSid $script:DomainSid)

    function New-ProtectedUser {
        param([string]$Sam, $AdminCount = 1, [bool]$InheritanceDisabled = $true, [int]$Rid = 1105)
        [pscustomobject]@{
            SamAccountName       = $Sam
            DistinguishedName    = "CN=$Sam,OU=Staff,DC=corp,DC=example,DC=com"
            adminCount           = $AdminCount
            primaryGroupID       = 513
            nTSecurityDescriptor = [pscustomobject]@{ AreAccessRulesProtected = $InheritanceDisabled }
            SID                  = "$script:DomainSid-$Rid"
        }
    }
}

Describe 'Get-AdminSDExMask' {
    It 'reads the 16th dSHeuristics character as hex' {
        Get-AdminSDExMask -DsHeuristics '000000000100000f' | Should -Be 15
        Get-AdminSDExMask -DsHeuristics '0000000001000004' | Should -Be 4
    }
    It 'returns 0 when dSHeuristics is empty or short' {
        Get-AdminSDExMask -DsHeuristics '' | Should -Be 0
        Get-AdminSDExMask -DsHeuristics '0000002' | Should -Be 0
    }
}

Describe 'Get-ProtectedGroupSid' {
    It 'includes domain, builtin and forest-root groups' {
        $sids = $script:Protected.Sid
        $sids | Should -Contain "$script:DomainSid-512"
        $sids | Should -Contain 'S-1-5-32-550'
        $sids | Should -Contain 'S-1-5-32-552'
        $sids | Should -Contain "$script:DomainSid-519"
        $script:Protected.Count | Should -Be 13
    }
    It 'drops operator groups excluded by dwAdminSDExMask' {
        $list = @(Get-ProtectedGroupSid -DomainSid $script:DomainSid -RootDomainSid $script:DomainSid -ExclusionMask 4)
        $list.Sid | Should -Not -Contain 'S-1-5-32-550'
        $list.Sid | Should -Contain 'S-1-5-32-548'
        $list.Count | Should -Be 12
    }
}

Describe 'Get-ProtectedAccountClassification' {
    It 'classifies every combination' {
        Get-ProtectedAccountClassification -AdminCount 1 -ProtectedMembershipCount 1 | Should -Be 'Protected'
        Get-ProtectedAccountClassification -AdminCount 1 -ProtectedMembershipCount 0 | Should -Be 'OrphanedAdminCount'
        Get-ProtectedAccountClassification -AdminCount $null -ProtectedMembershipCount 2 | Should -Be 'PendingSDProp'
        Get-ProtectedAccountClassification -AdminCount 0 -ProtectedMembershipCount 0 | Should -Be 'NotProtected'
        Get-ProtectedAccountClassification -AdminCount 1 -IsProtectedAccount $true | Should -Be 'Protected'
    }
}

Describe 'Get-ProtectedAccountRecord' {
    It 'detects protection inherited only through the primary group' {
        Mock Get-ADUser { [pscustomobject]@{ tokenGroups = @("$script:DomainSid-513", 'S-1-5-32-551', 'S-1-5-32-545') } } -ParameterFilter { $Properties -contains 'tokenGroups' }
        Mock Get-ADGroup { @() } -ParameterFilter { $LDAPFilter }
        $record = Get-ProtectedAccountRecord -User (New-ProtectedUser 'alex.example') -ProtectedGroup $script:Protected
        $record.Classification | Should -Be 'Protected'
        $record.ProtectedGroups | Should -Be 'Backup Operators'
        $record.ViaPrimaryGroupOnly | Should -Be 'Backup Operators'
        $record.Notes | Should -Match 'primary group'
    }

    It 'reads tokenGroups with a base search by distinguished name' {
        Mock Get-ADUser { [pscustomobject]@{ tokenGroups = @() } } -ParameterFilter { $Properties -contains 'tokenGroups' }
        Mock Get-ADGroup { @() } -ParameterFilter { $LDAPFilter }
        $null = Get-ProtectedAccountRecord -User (New-ProtectedUser 'alex.example') -ProtectedGroup $script:Protected
        Should -Invoke Get-ADUser -Times 1 -Exactly -ParameterFilter { $Identity -eq 'CN=alex.example,OU=Staff,DC=corp,DC=example,DC=com' -and -not $Filter -and -not $LDAPFilter }
    }

    It 'reports an orphaned adminCount with inheritance still disabled' {
        Mock Get-ADUser { [pscustomobject]@{ tokenGroups = @("$script:DomainSid-513") } } -ParameterFilter { $Properties -contains 'tokenGroups' }
        Mock Get-ADGroup { @() } -ParameterFilter { $LDAPFilter }
        $record = Get-ProtectedAccountRecord -User (New-ProtectedUser 'sam.test') -ProtectedGroup $script:Protected
        $record.Classification | Should -Be 'OrphanedAdminCount'
        $record.InheritanceDisabled | Should -BeTrue
        $record.Notes | Should -Match 'clearing adminCount'
    }

    It 'does not flag nested membership that the in-chain search also sees' {
        Mock Get-ADUser { [pscustomobject]@{ tokenGroups = @("$script:DomainSid-512") } } -ParameterFilter { $Properties -contains 'tokenGroups' }
        Mock Get-ADGroup { @([pscustomobject]@{ objectSid = "$script:DomainSid-512" }) } -ParameterFilter { $LDAPFilter -like '(member:1.2.840.113556.1.4.1941:=*' }
        $record = Get-ProtectedAccountRecord -User (New-ProtectedUser 'admin.user' -AdminCount $null -InheritanceDisabled $false) -ProtectedGroup $script:Protected
        $record.Classification | Should -Be 'PendingSDProp'
        $record.ProtectedGroups | Should -Be 'Domain Admins'
        $record.ViaPrimaryGroupOnly | Should -Be ''
    }

    It 'treats the built-in Administrator account as protected' {
        Mock Get-ADUser { [pscustomobject]@{ tokenGroups = @() } } -ParameterFilter { $Properties -contains 'tokenGroups' }
        Mock Get-ADGroup { @() } -ParameterFilter { $LDAPFilter }
        (Get-ProtectedAccountRecord -User (New-ProtectedUser 'builtin' -Rid 500) -ProtectedGroup $script:Protected).Classification | Should -Be 'Protected'
    }
}

Describe 'Compare-TokenGroup' {
    It 'returns SIDs shared by all affected accounts and absent from references' {
        $affected = @{ a = @('S-1', 'S-2', 'S-3'); b = @('S-2', 'S-3', 'S-4') }
        $reference = @{ c = @('S-3') }
        Compare-TokenGroup -Affected $affected -Reference $reference | Should -Be @('S-2')
    }
    It 'returns nothing when an affected account has an empty token' {
        $affected = @{ a = @(); b = @('S-2') }
        @(Compare-TokenGroup -Affected $affected -Reference @{}).Count | Should -Be 0
    }
}
