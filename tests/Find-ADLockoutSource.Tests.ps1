[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    . (Get-ToolkitScriptPath 'scripts/health/Find-ADLockoutSource.ps1') -Identity 'unused'

    function New-FakeEvent {
        param([int]$Id, [datetime]$Time, [hashtable]$Data, [string]$Machine = 'dc01.corp.example.com')
        $fields = ($Data.Keys | ForEach-Object { '<Data Name="{0}">{1}</Data>' -f $_, [System.Security.SecurityElement]::Escape([string]$Data[$_]) }) -join ''
        $xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>{0}</EventID></System><EventData>{1}</EventData></Event>' -f $Id, $fields
        $record = [pscustomobject]@{ Id = $Id; TimeCreated = $Time; MachineName = $Machine; XmlText = $xml }
        $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.XmlText }
        $record
    }

    $script:T0 = [datetime]'2026-11-27T08:00:00'
}

Describe 'Get-SecurityEventXPath' {
    It 'filters on event IDs, the time window and every name variant' {
        $xpath = Get-SecurityEventXPath -EventId @(4771, 4740) -UserName @('Alex.Example', 'alex.example') -Hours 2
        $xpath | Should -Match 'EventID=4740 or EventID=4771'
        $xpath | Should -Match 'timediff\(@SystemTime\) <= 7200000'
        $xpath | Should -Match "Data\[@Name='TargetUserName'\]='Alex.Example'"
        $xpath | Should -Match "Data\[@Name='TargetUserName'\]='alex.example'"
    }
    It 'quotes names that contain an apostrophe' {
        Get-SecurityEventXPath -EventId 4740 -UserName "o'brien" -Hours 1 | Should -Match "=""o'brien"""
    }
}

Describe 'Get-FailureCodeDescription' {
    It 'translates Kerberos and NTSTATUS codes case-insensitively' {
        Get-FailureCodeDescription '0x18' | Should -Be 'Kerberos: bad password'
        Get-FailureCodeDescription '0xc000006a' | Should -Be 'Bad password'
        Get-FailureCodeDescription '0xDEAD' | Should -Be ''
    }
}

Describe 'ConvertTo-LockoutEventRecord' {
    It 'reads the caller computer of a 4740 event from TargetDomainName' {
        $evt = New-FakeEvent -Id 4740 -Time $script:T0 -Data @{ TargetUserName = 'alex.example'; TargetDomainName = 'LAPTOP-042' }
        $record = ConvertTo-LockoutEventRecord -EventRecord $evt
        $record.EventType | Should -Be 'Lockout'
        $record.Source | Should -Be 'LAPTOP-042'
        $record.DC | Should -Be 'dc01.corp.example.com'
    }
    It 'uses the client address of a 4771 event and strips the IPv4-mapped prefix' {
        $evt = New-FakeEvent -Id 4771 -Time $script:T0 -Data @{ TargetUserName = 'alex.example'; IpAddress = '::ffff:192.0.2.55'; Status = '0x18' }
        $record = ConvertTo-LockoutEventRecord -EventRecord $evt
        $record.Source | Should -Be '192.0.2.55'
        $record.StatusText | Should -Be 'Kerberos: bad password'
    }
    It 'prefers the workstation name and sub-status for a 4625 event' {
        $evt = New-FakeEvent -Id 4625 -Time $script:T0 -Data @{
            TargetUserName = 'alex.example'; WorkstationName = 'PC-007'; IpAddress = '198.51.100.20'
            Status = '0xC000006D'; SubStatus = '0xC000006A'; LogonType = '3'; ProcessName = 'C:\Windows\System32\svchost.exe'
        }
        $record = ConvertTo-LockoutEventRecord -EventRecord $evt
        $record.Source | Should -Be 'PC-007'
        $record.Status | Should -Be '0xC000006A'
        $record.LogonType | Should -Be '3'
    }
    It 'falls back to the address when the 4625 workstation is blank' {
        $evt = New-FakeEvent -Id 4625 -Time $script:T0 -Data @{ TargetUserName = 'a'; WorkstationName = '-'; IpAddress = '198.51.100.20'; Status = '0xC000006D'; SubStatus = '0x0' }
        $record = ConvertTo-LockoutEventRecord -EventRecord $evt
        $record.Source | Should -Be '198.51.100.20'
        $record.Status | Should -Be '0xC000006D'
    }
}

Describe 'Get-LockoutSourceSummary' {
    It 'groups by source and counts a lockout logged on two DCs once' {
        $records = @(
            [pscustomobject]@{ EventId = 4740; TimeCreated = $script:T0; Source = 'LAPTOP-042'; DC = 'dc01' }
            [pscustomobject]@{ EventId = 4740; TimeCreated = $script:T0; Source = 'LAPTOP-042'; DC = 'dc02' }
            [pscustomobject]@{ EventId = 4771; TimeCreated = $script:T0.AddMinutes(-1); Source = 'LAPTOP-042'; DC = 'dc02' }
            [pscustomobject]@{ EventId = 4771; TimeCreated = $script:T0.AddMinutes(-2); Source = '192.0.2.9'; DC = 'dc01' }
        )
        $summary = @(Get-LockoutSourceSummary -Record $records)
        $summary[0].Source | Should -Be 'LAPTOP-042'
        $summary[0].Count | Should -Be 2
        $summary[0].Lockouts | Should -Be 1
        $summary[0].FirstSeen | Should -Be $script:T0.AddMinutes(-1)
        ($summary | Where-Object Source -eq '192.0.2.9').Count | Should -Be 1
    }
}

Describe 'Get-DCSecurityEvent' {
    It 'returns events from reachable DCs and warns about unreachable ones' {
        Mock Get-WinEvent { New-FakeEvent -Id 4740 -Time $script:T0 -Data @{ TargetUserName = 'a'; TargetDomainName = 'PC-1' } } -ParameterFilter { $ComputerName -eq 'dc01' }
        Mock Get-WinEvent { throw 'The RPC server is unavailable' } -ParameterFilter { $ComputerName -eq 'dc02' }
        Mock Get-WinEvent { throw 'No events were found that match the specified selection criteria.' } -ParameterFilter { $ComputerName -eq 'dc03' }
        $records = @(Get-DCSecurityEvent -DomainController @('dc01', 'dc02', 'dc03') -XPath '*' -WarningVariable warnings -WarningAction SilentlyContinue)
        $records.Count | Should -Be 1
        $records[0].DC | Should -Be 'dc01'
        @($warnings).Count | Should -Be 1
        "$warnings" | Should -Match 'dc02'
    }
}

Describe 'Get-DCLockoutState' {
    It 'reads bad-password state from every DC and records failures' {
        Mock Get-ADUser { [pscustomobject]@{ LockedOut = $true; badPwdCount = 5; LastBadPasswordAttempt = $script:T0; AccountLockoutTime = $script:T0; PasswordLastSet = $script:T0.AddDays(-3) } } -ParameterFilter { $Server -eq 'dc01' }
        Mock Get-ADUser { throw 'Server down' } -ParameterFilter { $Server -eq 'dc02' }
        $state = @(Get-DCLockoutState -DistinguishedName 'CN=a,DC=corp,DC=example,DC=com' -DomainController @('dc01', 'dc02'))
        $state[0].BadPwdCount | Should -Be 5
        $state[0].LockedOut | Should -BeTrue
        $state[1].Error | Should -Match 'Server down'
    }
}
