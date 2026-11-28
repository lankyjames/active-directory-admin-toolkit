[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    . (Get-ToolkitScriptPath 'scripts/identity/Invoke-ADUserOffboarding.ps1') `
        -OffboardingOU 'OU=Offboarding,DC=corp,DC=example,DC=com' `
        -DisabledOU 'OU=Disabled Users,DC=corp,DC=example,DC=com' `
        -TrackingCsvPath 'unused.csv'

    $script:OffboardOU = 'OU=Offboarding,DC=corp,DC=example,DC=com'
    $script:DisabledOU = 'OU=Disabled Users,DC=corp,DC=example,DC=com'
    $script:Now = [datetime]'2026-11-27T09:00:00'

    function New-FakeAccount {
        param([string]$Sam, [bool]$Enabled = $true, [string[]]$MemberOf = @(), [string]$Ou = $script:OffboardOU, [string]$Guid = ([guid]::NewGuid().ToString()))
        [pscustomobject]@{
            SamAccountName    = $Sam
            Name              = "$Sam display"
            Mail              = "$Sam@corp.example.com"
            Title             = 'Analyst'
            MemberOf          = $MemberOf
            Enabled           = $Enabled
            Description       = 'Old description'
            ObjectGuid        = $Guid
            DistinguishedName = "CN=$Sam,$Ou"
        }
    }

    function New-TrackingList {
        param([object[]]$Entries = @())
        $list = New-Object -TypeName System.Collections.Generic.List[object]
        foreach ($e in $Entries) { $list.Add($e) }
        , $list
    }

    function New-TrackingEntry {
        param([string]$Sam, [string]$Guid = '', [string]$DisabledDate)
        [pscustomobject][ordered]@{
            SamAccountName = $Sam; ObjectGuid = $Guid; Name = $Sam; Mail = ''; Title = ''; OriginalDN = ''
            Groups = ''; DisabledDate = $DisabledDate; ScheduledDeletionDate = ''; DeletionDate = ''; Status = 'Disabled'
        }
    }
}

Describe 'Tracking dates' {
    It 'round-trips ISO 8601 dates' {
        $text = ConvertTo-TrackingDate -Date $script:Now
        (ConvertFrom-TrackingDate -Value $text) | Should -Be $script:Now
    }
    It 'returns null for a stray DN fragment' {
        ConvertFrom-TrackingDate -Value 'OU=Groups' | Should -BeNullOrEmpty
    }
    It 'returns null for blank values' {
        ConvertFrom-TrackingDate -Value '' | Should -BeNullOrEmpty
    }
    It 'still reads an invariant-culture date from older files' {
        (ConvertFrom-TrackingDate -Value '10/01/2026 14:30:00').Month | Should -Be 10
    }
}

Describe 'Tracking file round trip' {
    It 'keeps group DNs that contain commas in one column' {
        $path = Join-Path -Path $TestDrive -ChildPath 'tracking.csv'
        $entry = New-TrackingEntry -Sam 'test.user1' -Guid 'g1' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now)
        $entry.Groups = 'CN=Group A,OU=Groups,DC=corp,DC=example,DC=com;CN=Group B,OU=Groups,DC=corp,DC=example,DC=com'
        Export-TrackingFile -Path $path -Entries @($entry) -Confirm:$false
        $loaded = Import-TrackingFile -Path $path
        $loaded.Count | Should -Be 1
        $loaded[0].Groups | Should -Be $entry.Groups
        (ConvertFrom-TrackingDate -Value $loaded[0].DisabledDate) | Should -Be $script:Now
        Test-Path -LiteralPath "$path.tmp" | Should -BeFalse
    }
    It 'returns an empty list when the file does not exist' {
        (Import-TrackingFile -Path (Join-Path -Path $TestDrive -ChildPath 'missing.csv')).Count | Should -Be 0
    }
    It 'does not write under -WhatIf' {
        $path = Join-Path -Path $TestDrive -ChildPath 'whatif.csv'
        Export-TrackingFile -Path $path -Entries @() -WhatIf
        Test-Path -LiteralPath $path | Should -BeFalse
    }
}

Describe 'Get-OffboardingStep' {
    It 'resets, disables, strips, stamps and moves an enabled account' {
        $user = New-FakeAccount -Sam 'u1' -MemberOf @('CN=G1,DC=corp,DC=example,DC=com')
        Get-OffboardingStep -User $user | Should -Be @('ResetPassword', 'Disable', 'RemoveGroup:CN=G1,DC=corp,DC=example,DC=com', 'SetDescription', 'Move')
    }
    It 'skips the password reset and disable for an already disabled account' {
        $user = New-FakeAccount -Sam 'u2' -Enabled $false
        Get-OffboardingStep -User $user | Should -Be @('SetDescription', 'Move')
    }
    It 'honours -SkipPasswordReset' {
        $user = New-FakeAccount -Sam 'u3'
        Get-OffboardingStep -User $user -SkipPasswordReset | Should -Not -Contain 'ResetPassword'
    }
}

Describe 'Get-RetentionDecision' {
    It 'deletes once the retention period has passed' {
        $entry = New-TrackingEntry -Sam 'a' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-31))
        (Get-RetentionDecision -Entry $entry -Now $script:Now -RetentionDays 30).Decision | Should -Be 'Delete'
    }
    It 'reports accounts due within the warning window as upcoming' {
        $entry = New-TrackingEntry -Sam 'a' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-25))
        $decision = Get-RetentionDecision -Entry $entry -Now $script:Now -RetentionDays 30 -WarningDays 7
        $decision.Decision | Should -Be 'Upcoming'
        $decision.DaysRemaining | Should -Be 5
    }
    It 'retains recent accounts' {
        $entry = New-TrackingEntry -Sam 'a' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-1))
        (Get-RetentionDecision -Entry $entry -Now $script:Now).Decision | Should -Be 'Retain'
    }
    It 'never deletes an account without a tracking record' {
        (Get-RetentionDecision -Entry $null -Now $script:Now).Decision | Should -Be 'NoRecord'
    }
    It 'never deletes an account whose date is unreadable' {
        $entry = New-TrackingEntry -Sam 'a' -DisabledDate 'OU=Groups'
        (Get-RetentionDecision -Entry $entry -Now $script:Now).Decision | Should -Be 'InvalidDate'
    }
    It 'never deletes an account that was re-enabled' {
        $entry = New-TrackingEntry -Sam 'a' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-90))
        (Get-RetentionDecision -Entry $entry -AccountEnabled $true -Now $script:Now).Decision | Should -Be 'ReEnabled'
    }
}

Describe 'Find-TrackingEntry' {
    It 'prefers the object GUID over the sAMAccountName' {
        $old = New-TrackingEntry -Sam 'reused' -Guid 'old-guid' -DisabledDate 'x'
        $new = New-TrackingEntry -Sam 'reused' -Guid 'new-guid' -DisabledDate 'y'
        (Find-TrackingEntry -Entries @($old, $new) -ObjectGuid 'new-guid' -SamAccountName 'reused').DisabledDate | Should -Be 'y'
    }
    It 'ignores entries that are already marked deleted' {
        $gone = New-TrackingEntry -Sam 'reused' -Guid 'g' -DisabledDate 'x'
        $gone.DeletionDate = 'done'
        Find-TrackingEntry -Entries @($gone) -ObjectGuid 'g' -SamAccountName 'reused' | Should -BeNullOrEmpty
    }
}

Describe 'Get-RandomPassword' {
    It 'returns a read-only SecureString of the requested length' {
        $secure = Get-RandomPassword -Length 24
        $secure | Should -BeOfType ([securestring])
        $secure.Length | Should -Be 24
        $secure.IsReadOnly() | Should -BeTrue
    }
}

Describe 'Invoke-DisableStage' {
    BeforeEach {
        $script:Accounts = @(New-FakeAccount -Sam 'leaver1' -MemberOf @('CN=Staff, Main,OU=Groups,DC=corp,DC=example,DC=com'))
        Mock Get-ADUser { $script:Accounts } -ParameterFilter { $SearchBase -eq $script:OffboardOU }
        Mock Set-ADAccountPassword { }
        Mock Disable-ADAccount { }
        Mock Remove-ADGroupMember { }
        Mock Set-ADUser { }
        Mock Move-ADObject { }
    }

    It 'changes nothing in preview mode' {
        $tracking = New-TrackingList
        $result = Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now
        Should -Invoke Set-ADAccountPassword -Times 0 -Exactly
        Should -Invoke Disable-ADAccount -Times 0 -Exactly
        Should -Invoke Remove-ADGroupMember -Times 0 -Exactly
        Should -Invoke Move-ADObject -Times 0 -Exactly
        $tracking.Count | Should -Be 0
        @($result.Log | Where-Object Result -ne 'Preview').Count | Should -Be 0
    }

    It 'performs every step and records tracking data with -Apply' {
        $tracking = New-TrackingList
        $null = Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -Apply -Confirm:$false
        Should -Invoke Set-ADAccountPassword -Times 1 -Exactly
        Should -Invoke Disable-ADAccount -Times 1 -Exactly
        Should -Invoke Remove-ADGroupMember -Times 1 -Exactly -ParameterFilter { $Identity -eq 'CN=Staff, Main,OU=Groups,DC=corp,DC=example,DC=com' }
        Should -Invoke Move-ADObject -Times 1 -Exactly -ParameterFilter { $TargetPath -eq $script:DisabledOU }
        $tracking.Count | Should -Be 1
        $tracking[0].Groups | Should -Be 'CN=Staff, Main,OU=Groups,DC=corp,DC=example,DC=com'
        (ConvertFrom-TrackingDate -Value $tracking[0].DisabledDate) | Should -Be $script:Now
    }

    It 'makes no changes under -WhatIf' {
        $tracking = New-TrackingList
        $null = Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -Apply -WhatIf
        Should -Invoke Disable-ADAccount -Times 0 -Exactly
        Should -Invoke Move-ADObject -Times 0 -Exactly
    }

    It 'leaves the account in place when disabling fails' {
        Mock Disable-ADAccount { throw 'Access denied' }
        $tracking = New-TrackingList
        $result = Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -Apply -Confirm:$false
        Should -Invoke Move-ADObject -Times 0 -Exactly
        ($result.Log | Where-Object Action -eq 'Disable').Result | Should -Be 'Error'
        $tracking[0].Status | Should -Be 'DisableIncomplete'
    }

    It 'starts a new retention period when a restored account is offboarded again' {
        $old = ConvertTo-TrackingDate -Date $script:Now.AddDays(-100)
        $entry = New-TrackingEntry -Sam 'leaver1' -Guid $script:Accounts[0].ObjectGuid -DisabledDate $old
        $tracking = New-TrackingList -Entries @($entry)
        $result = Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -Apply -Confirm:$false
        $tracking.Count | Should -Be 2
        $tracking[0].Status | Should -Be 'Superseded'
        $tracking[0].DisabledDate | Should -Be $old
        $tracking[1].Status | Should -Be 'Disabled'
        (ConvertFrom-TrackingDate -Value $tracking[1].DisabledDate) | Should -Be $script:Now
        ($result.Log | Where-Object Result -eq 'Superseded').Count | Should -Be 1
        $result.ProcessedKeys | Should -Contain "guid:$($script:Accounts[0].ObjectGuid)"
    }

    It 'restarts the clock in place when retrying an incomplete disable' {
        $entry = New-TrackingEntry -Sam 'leaver1' -Guid $script:Accounts[0].ObjectGuid -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-40))
        $entry.Status = 'DisableIncomplete'
        $tracking = New-TrackingList -Entries @($entry)
        $null = Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -Apply -Confirm:$false
        $tracking.Count | Should -Be 1
        $tracking[0].Status | Should -Be 'Disabled'
        (ConvertFrom-TrackingDate -Value $tracking[0].DisabledDate) | Should -Be $script:Now
    }

    It 'aborts before any change when the OU holds more accounts than -MaxAccounts' {
        $script:Accounts = @(1..3 | ForEach-Object { New-FakeAccount -Sam "bulk$_" })
        $tracking = New-TrackingList
        { Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -MaxAccounts 2 -Apply -Confirm:$false } |
            Should -Throw '*more than -MaxAccounts 2*'
        Should -Invoke Disable-ADAccount -Times 0 -Exactly
        Should -Invoke Set-ADAccountPassword -Times 0 -Exactly
    }

    It 'previews any number of accounts without hitting the threshold' {
        $script:Accounts = @(1..3 | ForEach-Object { New-FakeAccount -Sam "bulk$_" })
        $result = Invoke-DisableStage -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -Tracking (New-TrackingList) -Now $script:Now -MaxAccounts 2
        $result.Processed.Count | Should -Be 3
    }
}

Describe 'Invoke-RetentionStage' {
    BeforeEach {
        $script:Old = New-FakeAccount -Sam 'old1' -Enabled $false -Ou $script:DisabledOU -Guid 'g-old'
        $script:Untracked = New-FakeAccount -Sam 'manual1' -Enabled $false -Ou $script:DisabledOU -Guid 'g-manual'
        Mock Get-ADUser { @($script:Old, $script:Untracked) } -ParameterFilter { $SearchBase -eq $script:DisabledOU }
        Mock Remove-ADUser { }
        $script:Tracking = New-TrackingList -Entries @(
            New-TrackingEntry -Sam 'old1' -Guid 'g-old' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-45))
        )
    }

    It 'only previews deletions without -Apply' {
        $result = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $script:Tracking -Now $script:Now -WarningAction SilentlyContinue
        Should -Invoke Remove-ADUser -Times 0 -Exactly
        $result.Due | Should -Contain 'old1 - old1 display'
    }

    It 'does not delete with -Apply alone' {
        $result = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $script:Tracking -Now $script:Now -Apply -WarningAction SilentlyContinue
        Should -Invoke Remove-ADUser -Times 0 -Exactly
        ($result.Log | Where-Object SamAccountName -eq 'old1').Result | Should -Be 'NotAllowed'
    }

    It 'deletes only tracked accounts past retention with -Apply -AllowDeletion' {
        $result = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $script:Tracking -Now $script:Now -Apply -AllowDeletion -Confirm:$false -WarningAction SilentlyContinue
        Should -Invoke Remove-ADUser -Times 1 -Exactly -ParameterFilter { $Identity -eq $script:Old.DistinguishedName }
        $result.Deleted | Should -Be @('old1 - old1 display')
        $script:Tracking[0].Status | Should -Be 'Deleted'
        $script:Tracking[0].DeletionDate | Should -Not -BeNullOrEmpty
        ($result.Log | Where-Object SamAccountName -eq 'manual1').Result | Should -Be 'NoRecord'
    }

    It 'makes no deletions under -WhatIf' {
        $null = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $script:Tracking -Now $script:Now -Apply -AllowDeletion -WhatIf -WarningAction SilentlyContinue
        Should -Invoke Remove-ADUser -Times 0 -Exactly
        $script:Tracking[0].DeletionDate | Should -BeNullOrEmpty
    }
}

Describe 'Invoke-RetentionStage safety rules' {
    BeforeEach {
        Mock Remove-ADUser { }
    }

    It 'never deletes an account that stage 1 processed in the same run' {
        $acct = New-FakeAccount -Sam 'back1' -Enabled $false -Ou $script:DisabledOU -Guid 'g-back'
        Mock Get-ADUser { @($acct) } -ParameterFilter { $SearchBase -eq $script:DisabledOU }
        # Even a stale open record must not cause a same-run deletion.
        $tracking = New-TrackingList -Entries @(New-TrackingEntry -Sam 'back1' -Guid 'g-back' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-100)))
        $result = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -SkipKey @('guid:g-back', 'sam:back1') -Apply -AllowDeletion -Confirm:$false
        Should -Invoke Remove-ADUser -Times 0 -Exactly
        $result.Due.Count | Should -Be 0
    }

    It 'deletes nothing when more accounts are due than -MaxAccounts' {
        $accts = @(1..3 | ForEach-Object { New-FakeAccount -Sam "due$_" -Enabled $false -Ou $script:DisabledOU -Guid "g-due$_" })
        Mock Get-ADUser { $accts } -ParameterFilter { $SearchBase -eq $script:DisabledOU }
        $tracking = New-TrackingList -Entries @(1..3 | ForEach-Object { New-TrackingEntry -Sam "due$_" -Guid "g-due$_" -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-60)) })
        $result = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -MaxAccounts 2 -Apply -AllowDeletion -Confirm:$false -WarningAction SilentlyContinue
        Should -Invoke Remove-ADUser -Times 0 -Exactly
        @($result.Log | Where-Object Result -eq 'ThresholdExceeded').Count | Should -Be 3
    }

    It 'closes open records of accounts that left the disabled OU' {
        Mock Get-ADUser { @() } -ParameterFilter { $SearchBase -eq $script:DisabledOU }
        $tracking = New-TrackingList -Entries @(New-TrackingEntry -Sam 'restored1' -Guid 'g-r' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-10)))
        $null = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now -Apply
        $tracking[0].Status | Should -Be 'Restored'
        Find-TrackingEntry -Entries $tracking.ToArray() -ObjectGuid 'g-r' -SamAccountName 'restored1' | Should -BeNullOrEmpty
    }

    It 'does not close records in preview mode' {
        Mock Get-ADUser { @() } -ParameterFilter { $SearchBase -eq $script:DisabledOU }
        $tracking = New-TrackingList -Entries @(New-TrackingEntry -Sam 'restored1' -Guid 'g-r' -DisabledDate (ConvertTo-TrackingDate -Date $script:Now.AddDays(-10)))
        $null = Invoke-RetentionStage -DisabledOU $script:DisabledOU -Tracking $tracking -Now $script:Now
        $tracking[0].Status | Should -Be 'Disabled'
    }
}

Describe 'Test-OffboardingScope' {
    It 'rejects identical OUs regardless of case and spacing' {
        { Test-OffboardingScope -OffboardingOU 'OU=Leavers,DC=corp,DC=example,DC=com' -DisabledOU 'ou=leavers, DC=corp,DC=example,DC=com' } |
            Should -Throw '*must be different*'
    }
    It 'rejects well-known containers' {
        { Test-OffboardingScope -OffboardingOU 'CN=Users,DC=corp,DC=example,DC=com' -DisabledOU $script:DisabledOU } | Should -Throw '*well-known container*'
        { Test-OffboardingScope -OffboardingOU $script:OffboardOU -DisabledOU 'OU=Domain Controllers,DC=corp,DC=example,DC=com' } | Should -Throw '*well-known container*'
    }
    It 'accepts two dedicated OUs' {
        { Test-OffboardingScope -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU } | Should -Not -Throw
    }
}

Describe 'Format-OffboardingSummary' {
    It 'lists accounts past retention that were not deleted' {
        $text = Format-OffboardingSummary -Mode 'PREVIEW' -Due @('a - A') -Deleted @()
        $text | Should -Match 'past retention and not deleted: 1'
    }
}

Describe 'End-to-end preview run' {
    It 'reports planned work without changing AD or creating the tracking file' {
        $scriptPath = Get-ToolkitScriptPath 'scripts/identity/Invoke-ADUserOffboarding.ps1'
        $leaver = New-FakeAccount -Sam 'leaver9' -MemberOf @('CN=G1,OU=Groups,DC=corp,DC=example,DC=com')
        $offboardOu = $script:OffboardOU
        Mock Get-ADUser { @($leaver) } -ParameterFilter { $SearchBase -eq $offboardOu }
        Mock Get-ADUser { @() } -ParameterFilter { $SearchBase -ne $offboardOu }
        Mock Disable-ADAccount { }
        Mock Move-ADObject { }
        Mock Remove-ADUser { }
        $tracking = Join-Path $TestDrive 'e2e-tracking.csv'
        $actions = Join-Path $TestDrive 'e2e-actions.csv'

        $result = & $scriptPath -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -TrackingCsvPath $tracking `
            -LogPath $actions -AllowDeletion -WarningAction SilentlyContinue -InformationAction SilentlyContinue

        $result.Mode | Should -Match 'PREVIEW'
        $result.Processed | Should -Be @('leaver9 - leaver9 display')
        Test-Path $tracking | Should -BeFalse
        @(Import-Csv $actions | Where-Object Result -ne 'Preview').Count | Should -Be 0
        Should -Invoke Disable-ADAccount -Times 0 -Exactly
        Should -Invoke Move-ADObject -Times 0 -Exactly
        Should -Invoke Remove-ADUser -Times 0 -Exactly
    }
}

Describe 'End-to-end unattended run (-Apply -AllowDeletion -Confirm:$false)' {
    BeforeEach {
        $script:E2EScript = Get-ToolkitScriptPath 'scripts/identity/Invoke-ADUserOffboarding.ps1'
        $script:E2ETracking = Join-Path $TestDrive ('tracking-{0}.csv' -f [guid]::NewGuid())
    }

    It 'restored-then-re-offboarded account is disabled and moved but not deleted in the same run' {
        $guid = 'g-reoffboard'
        $now = Get-Date
        # Day 0: offboarded. Later restored. Today: offboarded again; its old record is 100 days old.
        $old = New-TrackingEntry -Sam 'returner1' -Guid $guid -DisabledDate (ConvertTo-TrackingDate -Date $now.AddDays(-100))
        Export-TrackingFile -Path $script:E2ETracking -Entries @($old) -Confirm:$false

        $inOffboard = New-FakeAccount -Sam 'returner1' -Guid $guid -MemberOf @('CN=G1,OU=Groups,DC=corp,DC=example,DC=com')
        $inDisabled = New-FakeAccount -Sam 'returner1' -Guid $guid -Enabled $false -Ou $script:DisabledOU
        $offboardOu = $script:OffboardOU
        $disabledOu = $script:DisabledOU
        # Stage 2 sees the account after the move, as AD would.
        Mock Get-ADUser { @($inOffboard) } -ParameterFilter { $SearchBase -eq $offboardOu }
        Mock Get-ADUser { @($inDisabled) } -ParameterFilter { $SearchBase -eq $disabledOu }
        Mock Set-ADAccountPassword { }
        Mock Disable-ADAccount { }
        Mock Remove-ADGroupMember { }
        Mock Set-ADUser { }
        Mock Move-ADObject { }
        Mock Remove-ADUser { }

        $result = & $script:E2EScript -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -TrackingCsvPath $script:E2ETracking `
            -Apply -AllowDeletion -Confirm:$false -WarningAction SilentlyContinue -InformationAction SilentlyContinue

        Should -Invoke Disable-ADAccount -Times 1 -Exactly
        Should -Invoke Move-ADObject -Times 1 -Exactly
        Should -Invoke Remove-ADUser -Times 0 -Exactly
        $result.Deleted.Count | Should -Be 0
        $saved = (Import-TrackingFile -Path $script:E2ETracking).ToArray()
        ($saved | Where-Object Status -eq 'Superseded').Count | Should -Be 1
        $open = Find-TrackingEntry -Entries $saved -ObjectGuid $guid -SamAccountName 'returner1'
        ([datetime]::Parse($open.DisabledDate).Date) | Should -Be $now.Date
        @(Get-ChildItem -Path (Split-Path $script:E2ETracking) -Filter 'offboarding-actions-*.csv').Count | Should -BeGreaterThan 0
    }

    It 'deletes a tracked account past retention without prompting' {
        $now = Get-Date
        $entry = New-TrackingEntry -Sam 'gone1' -Guid 'g-gone' -DisabledDate (ConvertTo-TrackingDate -Date $now.AddDays(-45))
        Export-TrackingFile -Path $script:E2ETracking -Entries @($entry) -Confirm:$false
        $acct = New-FakeAccount -Sam 'gone1' -Guid 'g-gone' -Enabled $false -Ou $script:DisabledOU
        $offboardOu = $script:OffboardOU
        $disabledOu = $script:DisabledOU
        Mock Get-ADUser { @() } -ParameterFilter { $SearchBase -eq $offboardOu }
        Mock Get-ADUser { @($acct) } -ParameterFilter { $SearchBase -eq $disabledOu }
        Mock Remove-ADUser { }

        $result = & $script:E2EScript -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -TrackingCsvPath $script:E2ETracking `
            -Apply -AllowDeletion -Confirm:$false -InformationAction SilentlyContinue

        Should -Invoke Remove-ADUser -Times 1 -Exactly
        $result.Deleted | Should -Be @('gone1 - gone1 display')
        (Import-TrackingFile -Path $script:E2ETracking)[0].Status | Should -Be 'Deleted'
    }

    It 'still writes the tracking file when the retention stage fails' {
        $leaver = New-FakeAccount -Sam 'leaver5'
        $offboardOu = $script:OffboardOU
        $disabledOu = $script:DisabledOU
        Mock Get-ADUser { @($leaver) } -ParameterFilter { $SearchBase -eq $offboardOu }
        Mock Get-ADUser { throw 'Server unavailable' } -ParameterFilter { $SearchBase -eq $disabledOu }
        Mock Set-ADAccountPassword { }
        Mock Disable-ADAccount { }
        Mock Set-ADUser { }
        Mock Move-ADObject { }

        { & $script:E2EScript -OffboardingOU $script:OffboardOU -DisabledOU $script:DisabledOU -TrackingCsvPath $script:E2ETracking `
                -Apply -AllowDeletion -Confirm:$false -InformationAction SilentlyContinue } | Should -Throw '*Server unavailable*'
        $saved = (Import-TrackingFile -Path $script:E2ETracking).ToArray()
        $saved.Count | Should -Be 1
        $saved[0].SamAccountName | Should -Be 'leaver5'
    }

    It 'refuses a well-known container before touching AD' {
        Mock Get-ADUser { throw 'should not be called' }
        { & $script:E2EScript -OffboardingOU 'CN=Users,DC=corp,DC=example,DC=com' -DisabledOU $script:DisabledOU -TrackingCsvPath $script:E2ETracking -Apply -Confirm:$false } |
            Should -Throw '*well-known container*'
        Should -Invoke Get-ADUser -Times 0 -Exactly
    }
}
