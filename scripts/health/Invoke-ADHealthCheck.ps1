#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Read-only AD replication, DNS, time and DCDiag health check with a PASS/FAIL summary.

.DESCRIPTION
    Runs from one domain-joined machine with RSAT (ideally a DC) and checks every domain
    controller in the domain:

      Replication  Parses 'repadmin /showrepl * /csv' and reports naming-context links with
                   consecutive failures, or whose last failure is newer than the last success.
      Dns          Asks every DC's DNS service for every DC's host (A) record and
                   _msdcs GUID (CNAME) record and compares the answers with the address AD
                   reports for that DC. Extra addresses are reported as STALE, which is a
                   common cause of intermittent replication failures. It also checks that every
                   NS record of the domain zone resolves.
      Time         Samples each DC's offset with 'w32tm /stripchart' and grades it against
                   warning and critical thresholds.
      DcDiag       Runs targeted dcdiag tests across the enterprise and lists failed tests.
      Evidence     Saves raw output (replsummary, showrepl errors, failure cache, queues, FSMO
                   holders, sites, subnets, site links, connection objects) for a ticket or
                   escalation. Not part of the default set.

    Results are written as CSV and text files to -OutputPath and returned as a summary
    object. The script makes no changes to AD, DNS or time configuration.

.PARAMETER Checks
    Which checks to run. Default: Replication, Dns, Time, DcDiag. Add Evidence to also
    collect raw output.

.PARAMETER OutputPath
    Folder for result files. Default: ADHealth-<timestamp> under the system temp folder.

.PARAMETER TimeWarningSeconds
    Offset at or above which a DC is WARNING. Default 5.

.PARAMETER TimeCriticalSeconds
    Offset at or above which a DC is CRITICAL. Default 60. Kerberos tolerates 5 minutes by
    default; alerting at 60 seconds leaves time to act.

.PARAMETER TimeSamples
    w32tm samples per DC. Default 3.

.PARAMETER Server
    Optional DC used for directory queries.

.PARAMETER Credential
    Optional credential for directory queries. External tools run as the current user.

.EXAMPLE
    .\Invoke-ADHealthCheck.ps1

    Runs the default checks and prints the summary.

.EXAMPLE
    .\Invoke-ADHealthCheck.ps1 -Checks Time -TimeWarningSeconds 2

    Time skew only, with a tighter warning threshold.

.EXAMPLE
    .\Invoke-ADHealthCheck.ps1 -Checks Replication, Dns, Time, DcDiag, Evidence -OutputPath D:\Reports\ADHealth

    Full check plus an evidence bundle.

.NOTES
    Requires the ActiveDirectory module, repadmin, dcdiag, netdom and w32tm (RSAT AD DS
    tools), the DnsClient module (Resolve-DnsName) and rights to query every DC.
#>
[CmdletBinding()]
param(
    [ValidateSet('Replication', 'Dns', 'Time', 'DcDiag', 'Evidence')]
    [string[]]$Checks = @('Replication', 'Dns', 'Time', 'DcDiag'),

    [string]$OutputPath,

    [ValidateRange(0.1, 3600)]
    [double]$TimeWarningSeconds = 5,

    [ValidateRange(0.1, 3600)]
    [double]$TimeCriticalSeconds = 60,

    [ValidateRange(1, 50)]
    [int]$TimeSamples = 3,

    [string]$Server,

    [pscredential]$Credential
)

Set-StrictMode -Version Latest

function Get-PropertyValue {
    <#
    .SYNOPSIS
        Returns a property value, or $null when the object does not have that property.
    #>
    [CmdletBinding()]
    param([AllowNull()] $InputObject, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Invoke-ExternalTool {
    <#
    .SYNOPSIS
        Runs a native tool and returns its output lines (stdout and stderr) as strings.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$FilePath, [string[]]$ArgumentList = @())
    $output = & $FilePath @ArgumentList 2>&1
    return @($output | ForEach-Object { [string]$_ })
}

function ConvertTo-DateOrNull {
    <#
    .SYNOPSIS
        Parses a date in the current culture, then the invariant culture. Returns $null on failure.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '^\(?never\)?$|^0$') { return $null }
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParse($Value, [ref]$parsed)) { return $parsed }
    if ([datetime]::TryParse($Value, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) { return $parsed }
    return $null
}

function Get-ReplicationFailure {
    <#
    .SYNOPSIS
        Returns the failing links from parsed 'repadmin /showrepl * /csv' rows.

    .DESCRIPTION
        A link is failing when 'Number of Failures' is above zero, or when 'Last Failure
        Status' is non-zero and the last failure is newer than the last success (or the
        times cannot be compared). Rows repadmin marks as errors (for example an unreachable
        DC) are always failures.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows)

    foreach ($row in $Rows) {
        $kind = [string](Get-PropertyValue -InputObject $row -Name 'showrepl_COLUMNS')
        $destination = [string](Get-PropertyValue -InputObject $row -Name 'Destination DSA')
        if ($kind -match 'ERROR') {
            [pscustomobject]@{
                Destination = $destination; Source = [string](Get-PropertyValue -InputObject $row -Name 'Source DSA')
                NamingContext = [string](Get-PropertyValue -InputObject $row -Name 'Naming Context'); Failures = $null
                LastFailureStatus = $null; LastFailureTime = $null; LastSuccessTime = $null; Reason = 'repadmin reported an error row'
            }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($destination)) { continue }

        $failures = 0
        [void][int]::TryParse([string](Get-PropertyValue -InputObject $row -Name 'Number of Failures'), [ref]$failures)
        $status = [int64]0
        [void][int64]::TryParse([string](Get-PropertyValue -InputObject $row -Name 'Last Failure Status'), [ref]$status)
        $lastFailure = ConvertTo-DateOrNull ([string](Get-PropertyValue -InputObject $row -Name 'Last Failure Time'))
        $lastSuccess = ConvertTo-DateOrNull ([string](Get-PropertyValue -InputObject $row -Name 'Last Success Time'))

        $reason = $null
        if ($failures -gt 0) {
            $reason = "$failures consecutive failure(s)"
        } elseif ($status -ne 0) {
            if ($null -eq $lastFailure -or $null -eq $lastSuccess -or $lastFailure -gt $lastSuccess) {
                $reason = "Last attempt failed with status $status"
            }
        }
        if ($reason) {
            [pscustomobject]@{
                Destination       = $destination
                Source            = [string](Get-PropertyValue -InputObject $row -Name 'Source DSA')
                NamingContext     = [string](Get-PropertyValue -InputObject $row -Name 'Naming Context')
                Failures          = $failures
                LastFailureStatus = $status
                LastFailureTime   = $lastFailure
                LastSuccessTime   = $lastSuccess
                Reason            = $reason
            }
        }
    }
}

function ConvertFrom-W32tmOutput {
    <#
    .SYNOPSIS
        Extracts absolute offsets in seconds from 'w32tm /stripchart /dataonly' output.
        Accepts both '.' and ',' decimal separators. Error lines are ignored.
    #>
    [CmdletBinding()]
    [OutputType([double[]])]
    param([AllowEmptyCollection()][string[]]$Line = @())
    $offsets = foreach ($text in $Line) {
        if ($text -match ',\s*([+-]\d+(?:[.,]\d+)?)s\s*$') {
            [math]::Abs([double]::Parse(($Matches[1] -replace ',', '.'), [System.Globalization.CultureInfo]::InvariantCulture))
        }
    }
    return @($offsets)
}

function Get-TimeSkewStatus {
    <#
    .SYNOPSIS
        Grades offsets as OK, WARNING, CRITICAL or NO RESPONSE.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()][double[]]$Offset = @(), [double]$Warning = 5, [double]$Critical = 60)
    if ($Offset.Count -eq 0) { return 'NO RESPONSE' }
    $maximum = ($Offset | Measure-Object -Maximum).Maximum
    if ($maximum -ge $Critical) { return 'CRITICAL' }
    if ($maximum -ge $Warning) { return 'WARNING' }
    return 'OK'
}

function Compare-DnsAnswer {
    <#
    .SYNOPSIS
        Compares DNS answers with the expected values.

    .OUTPUTS
        PASS (exact match), STALE (expected plus extra values), FAIL (expected value missing)
        or MISSING (no answer).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()][string[]]$Expected = @(), [AllowEmptyCollection()][string[]]$Actual = @())
    $normalize = { param($v) @($v | Where-Object { $_ } | ForEach-Object { $_.Trim().TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique) }
    $exp = @(& $normalize $Expected)
    $act = @(& $normalize $Actual)
    if ($act.Count -eq 0) { return 'MISSING' }
    $missing = @($exp | Where-Object { $act -notcontains $_ })
    if ($missing.Count -gt 0) { return 'FAIL' }
    $extra = @($act | Where-Object { $exp -notcontains $_ })
    if ($extra.Count -gt 0) { return 'STALE' }
    return 'PASS'
}

function Test-DcDnsRecord {
    <#
    .SYNOPSIS
        Checks every DC's A and _msdcs CNAME records against every DC's DNS service.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$DomainController,
        [Parameter(Mandatory)][string]$ForestRootDomain
    )

    foreach ($dnsServer in $DomainController) {
        $serverAddress = [string]$dnsServer.IPv4Address
        foreach ($target in $DomainController) {
            $hostName = [string]$target.HostName
            $expectedIp = [string]$target.IPv4Address
            $addresses = @()
            $status = ''
            $detail = ''
            try {
                $addresses = @(Resolve-DnsName -Name $hostName -Type A -Server $serverAddress -DnsOnly -ErrorAction Stop |
                        Where-Object { (Get-PropertyValue -InputObject $_ -Name 'Type') -eq 'A' } |
                        ForEach-Object { [string]$_.IPAddress })
                $status = Compare-DnsAnswer -Expected @($expectedIp) -Actual $addresses
            } catch {
                $status = 'ERROR'
                $detail = $_.Exception.Message
            }
            [pscustomobject]@{
                DnsServer = [string]$dnsServer.HostName; Record = $hostName; Type = 'A'
                Expected = $expectedIp; Actual = ($addresses -join ', '); Status = $status; Detail = $detail
            }

            $guid = [string](Get-PropertyValue -InputObject $target -Name 'NTDSSettingsObjectGuid')
            if ($guid) {
                $cnameRecord = "$guid._msdcs.$ForestRootDomain"
                $cnames = @()
                $status = ''
                $detail = ''
                try {
                    $cnames = @(Resolve-DnsName -Name $cnameRecord -Type CNAME -Server $serverAddress -DnsOnly -ErrorAction Stop |
                            Where-Object { (Get-PropertyValue -InputObject $_ -Name 'Type') -eq 'CNAME' } |
                            ForEach-Object { [string]$_.NameHost })
                    $status = Compare-DnsAnswer -Expected @($hostName) -Actual $cnames
                } catch {
                    $status = 'ERROR'
                    $detail = $_.Exception.Message
                }
                [pscustomobject]@{
                    DnsServer = [string]$dnsServer.HostName; Record = $cnameRecord; Type = 'CNAME'
                    Expected = $hostName; Actual = ($cnames -join ', '); Status = $status; Detail = $detail
                }
            }
        }
    }
}

function Test-ZoneNameServer {
    <#
    .SYNOPSIS
        Checks that every NS record of a zone resolves, and flags NS targets that are not DCs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Zone,
        [Parameter(Mandatory)][string]$DnsServer,
        [string[]]$DomainControllerName = @()
    )
    $dcNames = @($DomainControllerName | ForEach-Object { $_.TrimEnd('.').ToLowerInvariant() })
    $nameServers = @(Resolve-DnsName -Name $Zone -Type NS -Server $DnsServer -DnsOnly -ErrorAction Stop |
            Where-Object { (Get-PropertyValue -InputObject $_ -Name 'Type') -eq 'NS' } |
            ForEach-Object { ([string]$_.NameHost).TrimEnd('.') } | Sort-Object -Unique)
    foreach ($ns in $nameServers) {
        $addresses = @()
        try {
            $addresses = @(Resolve-DnsName -Name $ns -Type A -Server $DnsServer -DnsOnly -ErrorAction Stop |
                    Where-Object { (Get-PropertyValue -InputObject $_ -Name 'Type') -eq 'A' } |
                    ForEach-Object { [string]$_.IPAddress })
        } catch {
            Write-Verbose "NS target $ns did not resolve: $($_.Exception.Message)"
        }
        $status = if ($addresses.Count -eq 0) {
            'FAIL'
        } elseif ($dcNames -notcontains $ns.ToLowerInvariant()) {
            'INFO'
        } else {
            'PASS'
        }
        $detail = switch ($status) {
            'FAIL' { 'NS target does not resolve; likely a stale record for a retired server' }
            'INFO' { 'NS target resolves but is not a domain controller of this domain' }
            default { '' }
        }
        [pscustomobject]@{ Zone = $Zone; NameServer = $ns; Addresses = ($addresses -join ', '); Status = $status; Detail = $detail }
    }
}

function Get-DcDiagResult {
    <#
    .SYNOPSIS
        Parses dcdiag output into Target, Test and Result rows.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][string[]]$Line = @())
    foreach ($text in $Line) {
        if ($text -match '^\s*\.{3,}\s*(\S+)\s+(passed|failed)\s+test\s+(\S+)') {
            [pscustomobject]@{ Target = $Matches[1]; Test = $Matches[3]; Result = $Matches[2].ToLowerInvariant() }
        }
    }
}

function Save-HealthEvidence {
    <#
    .SYNOPSIS
        Writes raw diagnostic output to the output folder.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [hashtable]$Connection = @{})

    $commands = [ordered]@{
        'ReplicationSummary.txt'      = @('repadmin.exe', @('/replsummary', '*', '/bysrc', '/bydest', '/sort:delta'))
        'ReplicationErrors.txt'       = @('repadmin.exe', @('/showrepl', '*', '/errorsonly'))
        'ReplicationFailureCache.txt' = @('repadmin.exe', @('/failcache', '*'))
        'ReplicationQueues.txt'       = @('repadmin.exe', @('/queue', '*'))
        'FsmoRoles.txt'               = @('netdom.exe', @('query', 'fsmo'))
    }
    foreach ($file in $commands.Keys) {
        $spec = $commands[$file]
        try {
            Invoke-ExternalTool -FilePath $spec[0] -ArgumentList $spec[1] | Set-Content -LiteralPath (Join-Path $Path $file) -Encoding UTF8
        } catch {
            Write-Warning "Evidence '$file' not collected: $($_.Exception.Message)"
        }
    }
    $exports = [ordered]@{
        'Sites.csv'                  = 'Site'
        'Subnets.csv'                = 'Subnet'
        'SiteLinks.csv'              = 'SiteLink'
        'ReplicationConnections.csv' = 'Connection'
    }
    foreach ($file in $exports.Keys) {
        try {
            $rows = switch ($exports[$file]) {
                'Site' { Get-ADReplicationSite -Filter * @Connection | Select-Object Name, Description }
                'Subnet' { Get-ADReplicationSubnet -Filter * @Connection | Select-Object Name, Site, Location }
                'SiteLink' { Get-ADReplicationSiteLink -Filter * @Connection | Select-Object Name, Cost, ReplicationFrequencyInMinutes, @{ n = 'SitesIncluded'; e = { $_.SitesIncluded -join '; ' } } }
                'Connection' { Get-ADReplicationConnection -Filter * @Connection | Select-Object Name, ReplicateFromDirectoryServer, ReplicateToDirectoryServer, AutoGenerated }
            }
            $rows | Export-Csv -LiteralPath (Join-Path $Path $file) -NoTypeInformation -Encoding UTF8
        } catch {
            Write-Warning "Evidence '$file' not collected: $($_.Exception.Message)"
        }
    }
}

function Get-HealthSummary {
    <#
    .SYNOPSIS
        Builds the overall summary from the individual check results.
    #>
    [CmdletBinding()]
    param(
        [int]$DomainControllerCount,
        [string[]]$ChecksRun = @(),
        [AllowEmptyCollection()][object[]]$ReplicationFailures = @(),
        [AllowEmptyCollection()][object[]]$DnsResults = @(),
        [AllowEmptyCollection()][object[]]$NameServerResults = @(),
        [AllowEmptyCollection()][object[]]$TimeResults = @(),
        [AllowEmptyCollection()][object[]]$DcDiagResults = @(),
        [string]$OutputPath
    )
    $dnsProblems = @($DnsResults | Where-Object { $_.Status -ne 'PASS' }).Count
    $nsProblems = @($NameServerResults | Where-Object { $_.Status -eq 'FAIL' }).Count
    $timeProblems = @($TimeResults | Where-Object { $_.Status -ne 'OK' }).Count
    $dcdiagFailed = @($DcDiagResults | Where-Object { $_.Result -eq 'failed' }).Count
    $problems = @($ReplicationFailures).Count + $dnsProblems + $nsProblems + $timeProblems + $dcdiagFailed
    [pscustomobject]@{
        Overall              = $(if ($problems -eq 0) { 'Healthy' } else { 'ReviewRequired' })
        DomainControllers    = $DomainControllerCount
        ChecksRun            = ($ChecksRun -join ', ')
        ReplicationFailures  = @($ReplicationFailures).Count
        DnsRecordProblems    = $dnsProblems
        StaleNameServers     = $nsProblems
        TimeSkewProblems     = $timeProblems
        DcDiagFailedTests    = $dcdiagFailed
        OutputPath           = $OutputPath
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try {
        if ($TimeCriticalSeconds -le $TimeWarningSeconds) {
            throw '-TimeCriticalSeconds must be greater than -TimeWarningSeconds.'
        }
        $connection = @{}
        if ($Server) { $connection['Server'] = $Server }
        if ($Credential) { $connection['Credential'] = $Credential }
        if (-not $OutputPath) {
            $OutputPath = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('ADHealth-{0}' -f (Get-Date).ToString('yyyyMMdd-HHmmss'))
        }
        New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null

        $domain = Get-ADDomain @connection
        $dcs = @(Get-ADDomainController -Filter * @connection | Sort-Object -Property Site, HostName)
        $dcs | Select-Object HostName, Site, IPv4Address, OperatingSystem, IsGlobalCatalog, IsReadOnly, @{ n = 'OperationMasterRoles'; e = { $_.OperationMasterRoles -join '; ' } } |
            Export-Csv -LiteralPath (Join-Path $OutputPath 'DomainControllers.csv') -NoTypeInformation -Encoding UTF8
        Write-Verbose "Found $($dcs.Count) domain controller(s). Output: $OutputPath"

        $replication = @(); $dns = @(); $ns = @(); $time = @(); $dcdiag = @()

        if ($Checks -contains 'Replication') {
            $csvLines = Invoke-ExternalTool -FilePath 'repadmin.exe' -ArgumentList @('/showrepl', '*', '/csv')
            $csvLines | Set-Content -LiteralPath (Join-Path $OutputPath 'ShowRepl.csv') -Encoding UTF8
            $replication = @(Get-ReplicationFailure -Rows @($csvLines | ConvertFrom-Csv))
            $replication | Export-Csv -LiteralPath (Join-Path $OutputPath 'ReplicationFailures.csv') -NoTypeInformation -Encoding UTF8
        }
        if ($Checks -contains 'Dns') {
            $dns = @(Test-DcDnsRecord -DomainController $dcs -ForestRootDomain $domain.Forest)
            $dns | Export-Csv -LiteralPath (Join-Path $OutputPath 'DnsRecords.csv') -NoTypeInformation -Encoding UTF8
            $pdcAddress = [string]($dcs | Where-Object { $_.HostName -eq $domain.PDCEmulator } | Select-Object -First 1 -ExpandProperty IPv4Address)
            if (-not $pdcAddress) { $pdcAddress = [string]$dcs[0].IPv4Address }
            $ns = @(Test-ZoneNameServer -Zone $domain.DNSRoot -DnsServer $pdcAddress -DomainControllerName @($dcs.HostName))
            $ns | Export-Csv -LiteralPath (Join-Path $OutputPath 'NameServers.csv') -NoTypeInformation -Encoding UTF8
        }
        if ($Checks -contains 'Time') {
            $time = @(foreach ($dc in $dcs) {
                    $offsets = @(ConvertFrom-W32tmOutput -Line (Invoke-ExternalTool -FilePath 'w32tm.exe' -ArgumentList @('/stripchart', "/computer:$($dc.HostName)", "/samples:$TimeSamples", '/dataonly')))
                    [pscustomobject]@{
                        DC               = [string]$dc.HostName
                        Site             = [string]$dc.Site
                        Status           = Get-TimeSkewStatus -Offset $offsets -Warning $TimeWarningSeconds -Critical $TimeCriticalSeconds
                        MaximumOffsetSec = $(if ($offsets.Count) { [math]::Round(($offsets | Measure-Object -Maximum).Maximum, 4) } else { $null })
                        AverageOffsetSec = $(if ($offsets.Count) { [math]::Round(($offsets | Measure-Object -Average).Average, 4) } else { $null })
                        Samples          = $offsets.Count
                    }
                })
            $time | Export-Csv -LiteralPath (Join-Path $OutputPath 'TimeSkew.csv') -NoTypeInformation -Encoding UTF8
        }
        if ($Checks -contains 'DcDiag') {
            Write-Verbose 'Running dcdiag; this can take several minutes.'
            $dcdiagLines = Invoke-ExternalTool -FilePath 'dcdiag.exe' -ArgumentList @('/e', '/test:Replications', '/test:Advertising', '/test:Services', '/test:SysVolCheck', '/test:NetLogons')
            $dcdiagLines | Set-Content -LiteralPath (Join-Path $OutputPath 'DcDiag.txt') -Encoding UTF8
            $dcdiag = @(Get-DcDiagResult -Line $dcdiagLines)
            $dcdiag | Export-Csv -LiteralPath (Join-Path $OutputPath 'DcDiagResults.csv') -NoTypeInformation -Encoding UTF8
        }
        if ($Checks -contains 'Evidence') {
            Save-HealthEvidence -Path $OutputPath -Connection $connection
        }

        $summary = Get-HealthSummary -DomainControllerCount $dcs.Count -ChecksRun $Checks -ReplicationFailures $replication `
            -DnsResults $dns -NameServerResults $ns -TimeResults $time -DcDiagResults $dcdiag -OutputPath $OutputPath
        $summary | Format-List | Out-String | Set-Content -LiteralPath (Join-Path $OutputPath 'Summary.txt') -Encoding UTF8
        $summary
    } catch {
        throw "Invoke-ADHealthCheck failed: $($_.Exception.Message)"
    }
}
