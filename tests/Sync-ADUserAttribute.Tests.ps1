[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    . (Get-ToolkitScriptPath 'scripts/identity/Sync-ADUserAttribute.ps1') -CsvPath 'unused.csv'

    function New-FakeUser {
        param(
            [string]$Sam, [string]$Given, [string]$Surname, [string]$Ou = 'Staff',
            [bool]$Enabled = $true, [string]$Title = '', [string]$Department = '',
            [string]$Office = '', [string]$Manager = ''
        )
        [pscustomobject]@{
            SamAccountName             = $Sam
            GivenName                  = $Given
            Surname                    = $Surname
            DisplayName                = "$Surname, $Given"
            Name                       = "$Given $Surname"
            DistinguishedName          = "CN=$Given $Surname,OU=$Ou,OU=People,DC=corp,DC=example,DC=com"
            Enabled                    = $Enabled
            title                      = $Title
            department                 = $Department
            physicalDeliveryOfficeName = $Office
            Manager                    = $Manager
        }
    }

    # Minimal evaluator for the filter shapes the script sends to Get-ADUser.
    function Invoke-FakeUserQuery {
        param([string]$Filter, $Identity)
        if ($Identity) {
            return @($script:Directory | Where-Object { $_.DistinguishedName -eq [string]$Identity })
        }
        if ($Filter -match "^SamAccountName -eq '(.+)'$") {
            $sam = $Matches[1]
            return @($script:Directory | Where-Object { $_.SamAccountName -eq $sam })
        }
        if ($Filter -match "^Surname -eq '([^']+)' -and GivenName -eq '([^']+)'$") {
            $s = $Matches[1]; $g = $Matches[2]
            return @($script:Directory | Where-Object { $_.Surname -eq $s -and $_.GivenName -eq $g })
        }
        if ($Filter -match "^Surname -eq '([^']+)' -and GivenName -like '([^']+)\*'$") {
            $s = $Matches[1]; $g = $Matches[2]
            return @($script:Directory | Where-Object { $_.Surname -eq $s -and $_.GivenName -like "$g*" })
        }
        return @()
    }
}

Describe 'ConvertTo-NameToken' {
    It 'strips accents, punctuation and case' {
        ConvertTo-NameToken "Zo$([char]0x00EB) O'Ex$([char]0x00E1)mple-Test" | Should -Be 'zoeoexampletest'
    }
    It 'returns empty string for blank input' {
        ConvertTo-NameToken '   ' | Should -Be ''
    }
}

Describe 'ConvertFrom-FormattedName' {
    It 'parses Last, First Middle' {
        $parsed = ConvertFrom-FormattedName 'Example, Alex Jordan'
        $parsed.Last | Should -Be 'Example'
        $parsed.First | Should -Be 'Alex'
    }
    It 'returns null when there is no comma' {
        ConvertFrom-FormattedName 'Alex Example' | Should -BeNullOrEmpty
    }
    It 'returns null when one side is empty' {
        ConvertFrom-FormattedName ', Alex' | Should -BeNullOrEmpty
    }
}

Describe 'Get-SamCandidate' {
    It 'builds first.last' {
        Get-SamCandidate -FirstName 'Alex' -LastName 'Example' | Should -Be @('alex.example')
    }
    It 'tries every surname word and the joined surname' {
        $result = Get-SamCandidate -FirstName 'Maria' -LastName 'Sample Demo'
        $result | Should -Contain 'maria.sample'
        $result | Should -Contain 'maria.demo'
        $result | Should -Contain 'maria.sampledemo'
    }
    It 'handles hyphenated surnames' {
        $result = Get-SamCandidate -FirstName 'Sam' -LastName 'Test-Case'
        $result | Should -Contain 'sam.testcase'
        $result | Should -Contain 'sam.test'
        $result | Should -Contain 'sam.case'
    }
    It 'honours a custom format' {
        Get-SamCandidate -FirstName 'Alex' -LastName 'Example' -Format '{1}{0}' | Should -Be @('examplealex')
    }
    It 'returns nothing when a name part is missing' {
        @(Get-SamCandidate -FirstName '' -LastName 'Example').Count | Should -Be 0
    }
}

Describe 'Column mapping' {
    It 'merges overrides over defaults' {
        $map = Get-EffectiveColumnMap -Override @{ Title = 'Job Title'; Department = 'Dept' }
        $map.Title | Should -Be 'Job Title'
        $map.Department | Should -Be 'Dept'
        $map.GivenName | Should -Be 'GivenName'
    }
    It 'rejects unknown keys' {
        { Get-EffectiveColumnMap -Override @{ Shoe = 'Size' } } | Should -Throw '*Unknown ColumnMap key*'
    }
    It 'reports mapped columns missing from the header' {
        $map = Get-EffectiveColumnMap -Override @{ Department = 'Dept' }
        $missing = Test-CsvColumn -Header @('GivenName', 'Surname', 'FormattedName', 'JobTitle', 'ManagerName') -Map $map
        $missing | Should -Be @("Department -> 'Dept'")
    }
    It 'reads trimmed values and tolerates unmapped columns' {
        $row = [pscustomobject]@{ JobTitle = '  Analyst  ' }
        Get-RowValue -Row $row -Column 'JobTitle' | Should -Be 'Analyst'
        Get-RowValue -Row $row -Column '' | Should -Be ''
        Get-RowValue -Row $row -Column 'Missing' | Should -Be ''
    }
}

Describe 'Get-ImmediateOU' {
    It 'returns the first OU and ignores escaped commas in the CN' {
        Get-ImmediateOU 'CN=Example\, Alex,OU=Branch1,OU=People,DC=corp,DC=example,DC=com' | Should -Be 'Branch1'
    }
    It 'returns null when no OU is present' {
        Get-ImmediateOU 'CN=Alex,CN=Users,DC=corp,DC=example,DC=com' | Should -BeNullOrEmpty
    }
}

Describe 'Get-AttributeChangePlan' {
    It 'updates an empty attribute' {
        $plan = Get-AttributeChangePlan -Current @{ Department = '' } -Desired @{ Department = 'Finance' }
        $plan.Action | Should -Be 'Update'
    }
    It 'skips a populated attribute that is not in the overwrite list' {
        $plan = Get-AttributeChangePlan -Current @{ Department = 'Sales' } -Desired @{ Department = 'Finance' } -Overwrite @('Title')
        $plan.Action | Should -Be 'SkipPopulated'
        $plan.Before | Should -Be 'Sales'
    }
    It 'overwrites a populated attribute in the overwrite list' {
        $plan = Get-AttributeChangePlan -Current @{ Title = 'Analyst' } -Desired @{ Title = 'Senior Analyst' } -Overwrite @('Title')
        $plan.Action | Should -Be 'Update'
    }
    It 'reports NoChange for identical values' {
        (Get-AttributeChangePlan -Current @{ Title = 'Analyst' } -Desired @{ Title = 'Analyst' } -Overwrite @('Title')).Action |
            Should -Be 'NoChange'
    }
    It 'treats a capitalization difference as a change' {
        (Get-AttributeChangePlan -Current @{ Title = 'analyst' } -Desired @{ Title = 'Analyst' } -Overwrite @('Title')).Action |
            Should -Be 'Update'
    }
    It 'compares manager DNs case-insensitively' {
        $plan = Get-AttributeChangePlan -Current @{ Manager = 'CN=A,DC=corp,DC=example,DC=com' } `
            -Desired @{ Manager = 'cn=a,dc=corp,dc=example,dc=com' } -Overwrite @('Manager')
        $plan.Action | Should -Be 'NoChange'
    }
    It 'reports NoValue when the CSV is blank' {
        (Get-AttributeChangePlan -Current @{ Title = 'Analyst' } -Desired @{ Title = '' }).Action | Should -Be 'NoValue'
    }
}

Describe 'Resolve-ADUserMatch' {
    BeforeEach {
        Mock Get-ADUser { Invoke-FakeUserQuery -Filter $Filter -Identity $Identity }
    }

    It 'matches on the primary sAMAccountName' {
        $script:Directory = @(New-FakeUser -Sam 'alex.example' -Given 'Alex' -Surname 'Example')
        $result = Resolve-ADUserMatch -GivenName 'Alex' -Surname 'Example' -FormattedName 'Example, Alex'
        $result.Status | Should -Be 'Matched'
        $result.User.SamAccountName | Should -Be 'alex.example'
    }

    It 'ignores accounts outside the accepted pattern such as admin suffix accounts' {
        $script:Directory = @(New-FakeUser -Sam 'alex.example.adm' -Given 'Alex' -Surname 'Example')
        $result = Resolve-ADUserMatch -GivenName 'Alex' -Surname 'Example' -FormattedName ''
        $result.Status | Should -Be 'NotFound'
    }

    It 'refuses to guess when the primary step finds two accounts and does not fall back' {
        $script:Directory = @(
            New-FakeUser -Sam 'maria.sample' -Given 'Maria' -Surname 'Sample'
            New-FakeUser -Sam 'maria.demo' -Given 'Maria' -Surname 'Demo'
            New-FakeUser -Sam 'mia.sample' -Given 'Mia' -Surname 'Sample'
        )
        $result = Resolve-ADUserMatch -GivenName 'Maria' -Surname 'Sample Demo' -FormattedName 'Sample, Mia'
        $result.Status | Should -Be 'Ambiguous'
        $result.User | Should -BeNullOrEmpty
    }

    It 'uses the formatted name only when the primary step finds nothing' {
        $script:Directory = @(New-FakeUser -Sam 'sam.test' -Given 'Samuel' -Surname 'Test')
        $result = Resolve-ADUserMatch -GivenName 'Samuel' -Surname 'Test' -FormattedName 'Test, Sam'
        $result.Status | Should -Be 'Matched'
        $result.User.SamAccountName | Should -Be 'sam.test'
        $result.Trace | Should -Match 'fallback candidates'
    }

    It 'returns NotFound with a trace when nothing matches' {
        $script:Directory = @()
        $result = Resolve-ADUserMatch -GivenName 'Nobody' -Surname 'Here' -FormattedName 'Here, Nobody'
        $result.Status | Should -Be 'NotFound'
        $result.Trace | Should -Match 'no exact match'
    }
}

Describe 'Resolve-ManagerDN' {
    BeforeEach {
        Mock Get-ADUser { Invoke-FakeUserQuery -Filter $Filter -Identity $Identity }
    }

    It 'resolves a direct sAMAccountName match' {
        $script:Directory = @(New-FakeUser -Sam 'jordan.manager' -Given 'Jordan' -Surname 'Manager')
        $result = Resolve-ManagerDN -ManagerName 'Manager, Jordan'
        $result.Status | Should -Be 'OK'
        $result.DN | Should -Match '^CN=Jordan Manager'
    }

    It 'reports BadFormat for names without a comma' {
        (Resolve-ManagerDN -ManagerName 'Jordan Manager').Status | Should -Be 'BadFormat'
    }

    It 'reports NoInput for an empty name' {
        (Resolve-ManagerDN -ManagerName '').Status | Should -Be 'NoInput'
    }

    It 'narrows several directory matches by the user OU' {
        $script:Directory = @(
            New-FakeUser -Sam 'jo.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'Branch1'
            New-FakeUser -Sam 'jordy.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'Branch2'
        )
        $result = Resolve-ManagerDN -ManagerName 'Lead, Jordan' -UserOU 'Branch2'
        $result.Status | Should -Be 'OK'
        $result.DN | Should -Match 'OU=Branch2'
    }

    It 'narrows to enabled accounts' {
        $script:Directory = @(
            New-FakeUser -Sam 'jo.lead' -Given 'Jordan' -Surname 'Lead' -Enabled $false
            New-FakeUser -Sam 'jl.lead' -Given 'Jordan' -Surname 'Lead' -Enabled $true -Ou 'Other'
        )
        $result = Resolve-ManagerDN -ManagerName 'Lead, Jordan'
        $result.Status | Should -Be 'OK'
        $result.DN | Should -Match 'OU=Other'
    }

    It 'stays Ambiguous when narrowing cannot pick one account' {
        $script:Directory = @(
            New-FakeUser -Sam 'jordana.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'A'
            New-FakeUser -Sam 'jordanb.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'B'
        )
        $result = Resolve-ManagerDN -ManagerName 'Lead, Jordan' -UserOU 'C'
        $result.Status | Should -Be 'Ambiguous'
        $result.DN | Should -BeNullOrEmpty
        $result.Note | Should -Match 'jordana.lead'
    }

    It 'records which heuristics picked the manager' {
        $script:Directory = @(
            New-FakeUser -Sam 'jo.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'Branch1'
            New-FakeUser -Sam 'jordy.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'Branch2'
        )
        (Resolve-ManagerDN -ManagerName 'Lead, Jordan' -UserOU 'Branch2').Note | Should -Match 'narrowed by: same OU'
    }

    It 'does not guess with -Strict when several accounts match' {
        $script:Directory = @(
            New-FakeUser -Sam 'jo.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'Branch1'
            New-FakeUser -Sam 'jordy.lead' -Given 'Jordan' -Surname 'Lead' -Ou 'Branch2'
        )
        $result = Resolve-ManagerDN -ManagerName 'Lead, Jordan' -UserOU 'Branch2' -Strict
        $result.Status | Should -Be 'Ambiguous'
        $result.DN | Should -BeNullOrEmpty
    }

    It 'still accepts a single candidate with -Strict' {
        $script:Directory = @(New-FakeUser -Sam 'jl.lead' -Given 'Jordan' -Surname 'Lead')
        (Resolve-ManagerDN -ManagerName 'Lead, Jordan' -Strict).Status | Should -Be 'OK'
    }

    It 'rejects wildcard characters in the manager name without querying AD' {
        $script:Directory = @(New-FakeUser -Sam 'jl.lead' -Given 'Jordan' -Surname 'Lead')
        $result = Resolve-ManagerDN -ManagerName 'L*, J*'
        $result.Status | Should -Be 'BadFormat'
        $result.Note | Should -Match 'Wildcard'
        Should -Invoke Get-ADUser -Times 0 -Exactly
    }

    It 'reports NotFound when only suffix accounts match' {
        $script:Directory = @(New-FakeUser -Sam 'jordan.lead.adm' -Given 'Jordan' -Surname 'Lead')
        (Resolve-ManagerDN -ManagerName 'Lead, Jordan').Status | Should -Be 'NotFound'
    }
}

Describe 'Invoke-AttributeSync' {
    BeforeEach {
        $script:Directory = @(
            New-FakeUser -Sam 'alex.example' -Given 'Alex' -Surname 'Example' -Title 'Analyst' -Department 'Sales'
            New-FakeUser -Sam 'jordan.manager' -Given 'Jordan' -Surname 'Manager'
        )
        Mock Get-ADUser { Invoke-FakeUserQuery -Filter $Filter -Identity $Identity }
        Mock Set-ADUser { }
        $script:Map = Get-EffectiveColumnMap -Override @{ Department = 'Department' }
        $script:Rows = @(
            [pscustomobject]@{
                GivenName = 'Alex'; Surname = 'Example'; FormattedName = 'Example, Alex'
                JobTitle = 'Senior Analyst'; Department = 'Finance'; ManagerName = 'Manager, Jordan'
            }
        )
    }

    It 'previews by default and never writes' {
        $result = Invoke-AttributeSync -Rows $script:Rows -Map $script:Map
        Should -Invoke Set-ADUser -Times 0 -Exactly
        ($result.ChangeLog | Where-Object Attribute -eq 'Title').Action | Should -Be 'WouldUpdate'
        ($result.ChangeLog | Where-Object Attribute -eq 'Manager').Action | Should -Be 'WouldUpdate'
        ($result.ChangeLog | Where-Object Attribute -eq 'Department').Action | Should -Be 'SkipPopulated'
    }

    It 'applies overwrites and records before and after values' {
        $result = Invoke-AttributeSync -Rows $script:Rows -Map $script:Map -Apply -Confirm:$false
        Should -Invoke Set-ADUser -Times 1 -Exactly -ParameterFilter { $Replace -and $Replace['title'] -eq 'Senior Analyst' }
        Should -Invoke Set-ADUser -Times 1 -Exactly -ParameterFilter { $Manager -like 'CN=Jordan Manager*' }
        $title = $result.ChangeLog | Where-Object Attribute -eq 'Title'
        $title.Action | Should -Be 'Updated'
        $title.Before | Should -Be 'Analyst'
        $title.After | Should -Be 'Senior Analyst'
    }

    It 'makes no writes under -WhatIf even with -Apply' {
        $result = Invoke-AttributeSync -Rows $script:Rows -Map $script:Map -Apply -WhatIf
        Should -Invoke Set-ADUser -Times 0 -Exactly
        ($result.ChangeLog | Where-Object Attribute -eq 'Title').Action | Should -Be 'WouldUpdate'
    }

    It 'applies neither row when two rows resolve to the same account' {
        $rows = @($script:Rows[0], $script:Rows[0])
        $result = Invoke-AttributeSync -Rows $rows -Map $script:Map -Apply -Confirm:$false
        Should -Invoke Set-ADUser -Times 0 -Exactly
        @($result.ChangeLog | Where-Object Action -eq 'DuplicateMatch').Count | Should -Be 2
    }

    It 'collects unmatched rows for the not-found log' {
        $rows = @([pscustomobject]@{
                GivenName = 'Nobody'; Surname = 'Here'; FormattedName = ''; JobTitle = 'X'
                Department = ''; ManagerName = ''
            })
        $result = Invoke-AttributeSync -Rows $rows -Map $script:Map
        $result.NotFound.Count | Should -Be 1
        $result.NotFound[0].Status | Should -Be 'NotFound'
    }

    It 'logs an unresolved manager and leaves the attribute alone' {
        $script:Rows[0].ManagerName = 'Unknown, Person'
        $result = Invoke-AttributeSync -Rows $script:Rows -Map $script:Map -Apply -Confirm:$false
        ($result.ChangeLog | Where-Object Action -eq 'ManagerUnresolved').Notes | Should -Match '^NotFound'
        Should -Invoke Set-ADUser -Times 0 -Exactly -ParameterFilter { $null -ne $Manager }
    }

    It 'derives office from the immediate OU only when empty' {
        $result = Invoke-AttributeSync -Rows $script:Rows -Map $script:Map -DeriveOfficeFromOU
        $office = $result.ChangeLog | Where-Object Attribute -eq 'Office'
        $office.Action | Should -Be 'WouldUpdate'
        $office.After | Should -Be 'Staff'
    }

    It 'logs a failed lookup for one row and continues with the others' {
        Mock Get-ADUser { throw 'Server busy' } -ParameterFilter { $Filter -eq "SamAccountName -eq 'nobody.here'" }
        $rows = @(
            [pscustomobject]@{ GivenName = 'Nobody'; Surname = 'Here'; FormattedName = ''; JobTitle = 'X'; Department = ''; ManagerName = '' }
            $script:Rows[0]
        )
        $result = Invoke-AttributeSync -Rows $rows -Map $script:Map -Apply -Confirm:$false
        ($result.ChangeLog | Where-Object Row -eq 1).Action | Should -Be 'Error'
        $result.NotFound[0].Trace | Should -Match 'Server busy'
        ($result.ChangeLog | Where-Object { $_.Row -eq 2 -and $_.Attribute -eq 'Title' }).Action | Should -Be 'Updated'
    }

    It 'logs a failure while processing one matched account and keeps going' {
        $script:Directory += New-FakeUser -Sam 'sam.test' -Given 'Sam' -Surname 'Test'
        Mock Get-ADUser { throw 'Object vanished' } -ParameterFilter { $Identity -like 'CN=Alex Example*' }
        $rows = @(
            $script:Rows[0]
            [pscustomobject]@{ GivenName = 'Sam'; Surname = 'Test'; FormattedName = ''; JobTitle = 'Technician'; Department = ''; ManagerName = '' }
        )
        $result = Invoke-AttributeSync -Rows $rows -Map $script:Map -Apply -Confirm:$false
        ($result.ChangeLog | Where-Object Row -eq 1).Action | Should -Be 'Error'
        ($result.ChangeLog | Where-Object { $_.Row -eq 2 -and $_.Attribute -eq 'Title' }).Action | Should -Be 'Updated'
    }

    It 'fills a caller-supplied log list' {
        $list = New-Object System.Collections.Generic.List[object]
        $null = Invoke-AttributeSync -Rows $script:Rows -Map $script:Map -ChangeLog $list
        $list.Count | Should -BeGreaterThan 0
    }

    It 'records a write failure as Error and continues' {
        Mock Set-ADUser { throw 'Insufficient access rights' } -ParameterFilter { $Replace }
        $result = Invoke-AttributeSync -Rows $script:Rows -Map $script:Map -Apply -Confirm:$false
        $title = $result.ChangeLog | Where-Object Attribute -eq 'Title'
        $title.Action | Should -Be 'Error'
        $title.Notes | Should -Match 'Insufficient'
        ($result.ChangeLog | Where-Object Attribute -eq 'Manager').Action | Should -Be 'Updated'
    }
}

Describe 'End-to-end run with the example CSV' {
    BeforeAll {
        $script:ScriptPath = Get-ToolkitScriptPath 'scripts/identity/Sync-ADUserAttribute.ps1'
        $script:ExampleCsv = Get-ToolkitScriptPath 'examples/hr-export.example.csv'
    }

    It 'previews the example file, writes both logs and changes nothing' {
        # Plain variables: mock bodies run inside the invoked script, where $script: differs.
        $users = @(
            New-FakeUser -Sam 'alex.example' -Given 'Alex' -Surname 'Example' -Title 'Analyst'
            New-FakeUser -Sam 'sam.test' -Given 'Samuel' -Surname 'Test'
            New-FakeUser -Sam 'jordan.manager' -Given 'Jordan' -Surname 'Manager'
        )
        Mock Get-ADUser {
            if ($Identity) { return @($users | Where-Object DistinguishedName -eq $Identity) }
            if ($Filter -match "^SamAccountName -eq '(.+)'$") { $sam = $Matches[1]; return @($users | Where-Object SamAccountName -eq $sam) }
            @()
        }
        Mock Set-ADUser { }
        $log = Join-Path $TestDrive 'sync-log.csv'
        $notFound = Join-Path $TestDrive 'sync-notfound.csv'
        $rows = @(& $script:ScriptPath -CsvPath $script:ExampleCsv -ColumnMap @{ Department = 'Department' } -LogPath $log -NotFoundLogPath $notFound)

        Should -Invoke Set-ADUser -Times 0 -Exactly
        Test-Path $log | Should -BeTrue
        @(Import-Csv $log).Count | Should -Be $rows.Count
        $missing = @(Import-Csv $notFound)
        $missing.Count | Should -Be 1
        $missing[0].GivenName | Should -Be 'Maria'
        ($rows | Where-Object { $_.SamAccountName -eq 'alex.example' -and $_.Attribute -eq 'Title' }).Action | Should -Be 'WouldUpdate'
        ($rows | Where-Object { $_.SamAccountName -eq 'sam.test' -and $_.Attribute -eq 'Manager' }).After | Should -Match '^CN=Jordan Manager'
    }

    It 'fails clearly when a mapped column is missing' {
        { & $script:ScriptPath -CsvPath $script:ExampleCsv -ColumnMap @{ Office = 'Site' } -LogPath (Join-Path $TestDrive 'x.csv') } |
            Should -Throw "*Office -> 'Site'*"
    }
}
