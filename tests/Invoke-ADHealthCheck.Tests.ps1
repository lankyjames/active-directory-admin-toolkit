[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares variables between BeforeAll and It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'New-* helpers here only build in-memory test fixtures.')]
param()

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'TestHelper.ps1')
    $script:ScriptPath = Get-ToolkitScriptPath 'scripts/health/Invoke-ADHealthCheck.ps1'
    . $script:ScriptPath

    function New-DnsAnswer {
        param([string]$Type, [string]$IPAddress = '', [string]$NameHost = '')
        [pscustomobject]@{ Type = $Type; IPAddress = $IPAddress; NameHost = $NameHost }
    }

    $script:DCs = @(
        [pscustomobject]@{ HostName = 'dc01.corp.example.com'; IPv4Address = '192.0.2.10'; Site = 'Site1'; NTDSSettingsObjectGuid = ([guid]::Empty).ToString().Replace('0', '1') }
        [pscustomobject]@{ HostName = 'dc02.corp.example.com'; IPv4Address = '192.0.2.20'; Site = 'Site2'; NTDSSettingsObjectGuid = ([guid]::Empty).ToString().Replace('0', '2') }
    )

    $script:ShowReplCsv = @(
        'showrepl_COLUMNS,Destination DSA Site,Destination DSA,Naming Context,Source DSA Site,Source DSA,Transport Type,Number of Failures,Last Failure Time,Last Success Time,Last Failure Status'
        'showrepl_INFO,Site1,DC01,"DC=corp,DC=example,DC=com",Site2,DC02,RPC,0,0,2026-11-27 10:00:00,0'
        'showrepl_INFO,Site2,DC02,"DC=corp,DC=example,DC=com",Site1,DC01,RPC,3,2026-11-27 10:05:00,2026-11-26 09:00:00,1722'
        'showrepl_INFO,Site2,DC02,"CN=Configuration,DC=corp,DC=example,DC=com",Site1,DC01,RPC,0,2026-11-20 08:00:00,2026-11-27 10:00:00,8524'
        'showrepl_INFO,Site1,DC01,"CN=Configuration,DC=corp,DC=example,DC=com",Site2,DC02,RPC,0,2026-11-27 11:00:00,2026-11-27 10:00:00,8453'
    )
}

Describe 'Get-ReplicationFailure' {
    It 'reports consecutive failures and a failure newer than the last success only' {
        $rows = @($script:ShowReplCsv | ConvertFrom-Csv)
        $failures = @(Get-ReplicationFailure -Rows $rows)
        $failures.Count | Should -Be 2
        $failures[0].Failures | Should -Be 3
        $failures[0].LastFailureStatus | Should -Be 1722
        $failures[1].Reason | Should -Match 'status 8453'
    }
    It 'ignores an old failure status that has since been followed by a success' {
        $rows = @($script:ShowReplCsv | ConvertFrom-Csv)
        @(Get-ReplicationFailure -Rows $rows | Where-Object LastFailureStatus -eq 8524).Count | Should -Be 0
    }
    It 'returns nothing for healthy output' {
        $rows = @($script:ShowReplCsv[0..1] | ConvertFrom-Csv)
        @(Get-ReplicationFailure -Rows $rows).Count | Should -Be 0
    }
    It 'treats repadmin error rows as failures' {
        $rows = @([pscustomobject]@{ showrepl_COLUMNS = 'showrepl_ERROR'; 'Destination DSA' = 'DC03'; 'Source DSA' = ''; 'Naming Context' = '' })
        (Get-ReplicationFailure -Rows $rows).Reason | Should -Match 'error row'
    }
}

Describe 'Time skew' {
    It 'parses w32tm offsets with either decimal separator and ignores errors' {
        $lines = @(
            'Tracking dc01.corp.example.com [192.0.2.10:123].'
            '10:15:40, +00.0012345s'
            '10:15:42, -01,5000000s'
            '10:15:44, error: 0x800705B4'
        )
        ConvertFrom-W32tmOutput -Line $lines | Should -Be @(0.0012345, 1.5)
    }
    It 'grades offsets against thresholds' {
        Get-TimeSkewStatus -Offset @(0.2, 0.4) -Warning 5 -Critical 60 | Should -Be 'OK'
        Get-TimeSkewStatus -Offset @(5) -Warning 5 -Critical 60 | Should -Be 'WARNING'
        Get-TimeSkewStatus -Offset @(1, 75) -Warning 5 -Critical 60 | Should -Be 'CRITICAL'
        Get-TimeSkewStatus -Offset @() | Should -Be 'NO RESPONSE'
    }
}

Describe 'Compare-DnsAnswer' {
    It 'passes on an exact match ignoring case and trailing dots' {
        Compare-DnsAnswer -Expected @('DC01.corp.example.com') -Actual @('dc01.corp.example.com.') | Should -Be 'PASS'
    }
    It 'flags extra addresses as STALE' {
        Compare-DnsAnswer -Expected @('192.0.2.10') -Actual @('192.0.2.10', '198.51.100.7') | Should -Be 'STALE'
    }
    It 'fails when the expected value is absent' {
        Compare-DnsAnswer -Expected @('192.0.2.10') -Actual @('198.51.100.7') | Should -Be 'FAIL'
    }
    It 'reports MISSING when there is no answer' {
        Compare-DnsAnswer -Expected @('192.0.2.10') -Actual @() | Should -Be 'MISSING'
    }
}

Describe 'Test-DcDnsRecord' {
    It 'checks A and GUID CNAME records for every DC on every DNS server' {
        Mock Resolve-DnsName {
            switch -Wildcard ($Name) {
                'dc01.corp.example.com' {
                    if ($Server -eq '192.0.2.20') { New-DnsAnswer -Type A -IPAddress '192.0.2.10'; New-DnsAnswer -Type A -IPAddress '198.51.100.99' }
                    else { New-DnsAnswer -Type A -IPAddress '192.0.2.10' }
                }
                'dc02.corp.example.com' { New-DnsAnswer -Type A -IPAddress '192.0.2.20' }
                '1111*' { New-DnsAnswer -Type CNAME -NameHost 'dc01.corp.example.com' }
                '2222*' { New-DnsAnswer -Type CNAME -NameHost 'dc02.corp.example.com' }
            }
        }
        $results = @(Test-DcDnsRecord -DomainController $script:DCs -ForestRootDomain 'corp.example.com')
        $results.Count | Should -Be 8
        $stale = @($results | Where-Object Status -ne 'PASS')
        $stale.Count | Should -Be 1
        $stale[0].DnsServer | Should -Be 'dc02.corp.example.com'
        $stale[0].Status | Should -Be 'STALE'
    }
    It 'records lookup errors per record instead of stopping' {
        Mock Resolve-DnsName { throw 'DNS server failure' }
        $results = @(Test-DcDnsRecord -DomainController $script:DCs -ForestRootDomain 'corp.example.com')
        @($results | Where-Object Status -eq 'ERROR').Count | Should -Be 8
    }
}

Describe 'Test-ZoneNameServer' {
    It 'fails NS targets that do not resolve and flags non-DC targets' {
        Mock Resolve-DnsName {
            if ($Type -eq 'NS') {
                New-DnsAnswer -Type NS -NameHost 'dc01.corp.example.com.'
                New-DnsAnswer -Type NS -NameHost 'retired01.corp.example.com.'
                New-DnsAnswer -Type NS -NameHost 'ns-ext.example.net.'
            } elseif ($Name -eq 'retired01.corp.example.com') {
                throw 'Name does not exist'
            } else {
                New-DnsAnswer -Type A -IPAddress '192.0.2.10'
            }
        }
        $results = @(Test-ZoneNameServer -Zone 'corp.example.com' -DnsServer '192.0.2.10' -DomainControllerName @('dc01.corp.example.com'))
        ($results | Where-Object NameServer -eq 'retired01.corp.example.com').Status | Should -Be 'FAIL'
        ($results | Where-Object NameServer -eq 'ns-ext.example.net').Status | Should -Be 'INFO'
        ($results | Where-Object NameServer -eq 'dc01.corp.example.com').Status | Should -Be 'PASS'
    }
}

Describe 'Get-DcDiagResult' {
    It 'parses passed and failed tests' {
        $lines = @(
            '   Testing server: Site1\DC01'
            '         ......................... DC01 passed test Replications'
            '         ......................... DC02 failed test Advertising'
        )
        $results = @(Get-DcDiagResult -Line $lines)
        $results.Count | Should -Be 2
        ($results | Where-Object Result -eq 'failed').Test | Should -Be 'Advertising'
        ($results | Where-Object Result -eq 'failed').Target | Should -Be 'DC02'
    }
}

Describe 'Get-HealthSummary' {
    It 'is Healthy when nothing failed and INFO name servers do not count' {
        $summary = Get-HealthSummary -DomainControllerCount 2 -NameServerResults @([pscustomobject]@{ Status = 'INFO' }) `
            -TimeResults @([pscustomobject]@{ Status = 'OK' }) -DcDiagResults @([pscustomobject]@{ Result = 'passed' })
        $summary.Overall | Should -Be 'Healthy'
    }
    It 'requires review when any check failed' {
        (Get-HealthSummary -DomainControllerCount 2 -TimeResults @([pscustomobject]@{ Status = 'WARNING' })).Overall | Should -Be 'ReviewRequired'
    }
}

Describe 'End-to-end run against mocks' {
    It 'runs the selected checks and writes result files' {
        Mock Get-ADDomain { [pscustomobject]@{ Forest = 'corp.example.com'; DNSRoot = 'corp.example.com'; PDCEmulator = 'dc01.corp.example.com' } }
        # Plain variables: mock bodies run inside the invoked script, where $script: differs.
        $dcList = $script:DCs
        $replCsv = $script:ShowReplCsv
        Mock Get-ADDomainController { $dcList }
        Mock Invoke-ExternalTool { $replCsv } -ParameterFilter { $FilePath -eq 'repadmin.exe' }
        Mock Invoke-ExternalTool { @('10:15:40, +00.0100000s') } -ParameterFilter { $FilePath -eq 'w32tm.exe' }
        $out = Join-Path $TestDrive 'health'
        $summary = & $script:ScriptPath -Checks Replication, Time -OutputPath $out
        $summary.Overall | Should -Be 'ReviewRequired'
        $summary.ReplicationFailures | Should -Be 2
        $summary.TimeSkewProblems | Should -Be 0
        Test-Path (Join-Path $out 'ReplicationFailures.csv') | Should -BeTrue
        Test-Path (Join-Path $out 'TimeSkew.csv') | Should -BeTrue
        Test-Path (Join-Path $out 'Summary.txt') | Should -BeTrue
        Should -Invoke Invoke-ExternalTool -Times 2 -Exactly -ParameterFilter { $FilePath -eq 'w32tm.exe' }
    }
}
