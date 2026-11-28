#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Reports stale or active users or computers based on their last logon.

.DESCRIPTION
    Read-only. Two accuracy levels:

    - Default (fast): uses lastLogonTimestamp, which replicates to every DC but can lag the
      real last logon by up to about 14 days (ms-DS-Logon-Time-Sync-Interval). Fine for
      stale-account reviews with thresholds of 30 days or more.
    - -Accurate: also reads the non-replicated lastLogon attribute from every DC in the
      domain, with one bulk query per DC, and takes the most recent value. DCs that cannot
      be reached are listed in the DCsFailed column so an incomplete result is visible.

    Each object is classified as:
      Active          last logon on or after the cutoff
      Stale           last logon before the cutoff
      NeverLoggedOn   no logon recorded and created before the cutoff
      NewNeverLoggedOn no logon recorded but created after the cutoff (not stale yet)

    -Mode Stale returns Stale and NeverLoggedOn, -Mode Active returns Active, -Mode All
    returns everything.

.PARAMETER ObjectType
    User or Computer. Default User.

.PARAMETER Days
    Threshold in days. Default 90.

.PARAMETER Mode
    Stale, Active or All. Default Stale.

.PARAMETER SearchBase
    Optional OU distinguished name to limit the search. Defaults to the whole domain of
    -Server (useful in multi-domain forests).

.PARAMETER Identity
    Optional list of names (sAMAccountName for users, name for computers) to report on
    instead of searching. Names that do not exist are reported with Status NotFound.

.PARAMETER Accurate
    Query lastLogon on every DC in the domain.

.PARAMETER IncludeDisabled
    Include disabled accounts. By default only enabled accounts are reported.

.PARAMETER Server
    Domain controller (or domain name) to query; selects the domain in a multi-domain forest.

.PARAMETER Credential
    Optional credential.

.PARAMETER OutputPath
    Optional CSV path for the report.

.EXAMPLE
    .\Get-ADLastLogonReport.ps1 -ObjectType Computer -Days 60 -OutputPath .\stale-computers.csv

.EXAMPLE
    .\Get-ADLastLogonReport.ps1 -ObjectType User -Days 30 -Mode Active -Accurate

.EXAMPLE
    .\Get-ADLastLogonReport.ps1 -ObjectType Computer -Identity (Get-Content .\examples\computer-names.example.txt) -Mode All

.NOTES
    Requires read access to the directory. -Accurate runs one query per DC and can take a
    while in large domains.
#>
[CmdletBinding()]
param(
    [ValidateSet('User', 'Computer')]
    [string]$ObjectType = 'User',

    [ValidateRange(1, 3650)]
    [int]$Days = 90,

    [ValidateSet('Stale', 'Active', 'All')]
    [string]$Mode = 'Stale',

    [string]$SearchBase,

    [string[]]$Identity,

    [switch]$Accurate,

    [switch]$IncludeDisabled,

    [string]$Server,

    [pscredential]$Credential,

    [string]$OutputPath
)

Set-StrictMode -Version Latest

$script:LogonProperties = @('Name', 'SamAccountName', 'DistinguishedName', 'Enabled', 'lastLogonTimestamp', 'whenCreated', 'ObjectGUID')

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

function ConvertFrom-ADFileTime {
    <#
    .SYNOPSIS
        Converts an AD FILETIME value to a local DateTime. Returns $null for 0, empty or never.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    $ticks = [int64]$Value
    if ($ticks -le 0 -or $ticks -eq [int64]::MaxValue) { return $null }
    return [DateTime]::FromFileTime($ticks)
}

function Get-LogonStatus {
    <#
    .SYNOPSIS
        Classifies an object as Active, Stale, NeverLoggedOn or NewNeverLoggedOn.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $LastLogon, [AllowNull()] $WhenCreated, [Parameter(Mandatory)][datetime]$Cutoff)

    if ($null -ne $LastLogon) {
        if ([datetime]$LastLogon -ge $Cutoff) { return 'Active' }
        return 'Stale'
    }
    if ($null -ne $WhenCreated -and [datetime]$WhenCreated -ge $Cutoff) { return 'NewNeverLoggedOn' }
    return 'NeverLoggedOn'
}

function Test-StatusInMode {
    <#
    .SYNOPSIS
        True when a status belongs in the requested report mode.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Status, [string]$Mode)
    switch ($Mode) {
        'Stale' { return ($Status -in @('Stale', 'NeverLoggedOn')) }
        'Active' { return ($Status -eq 'Active') }
        default { return $true }
    }
}

function Get-DCLastLogonMap {
    <#
    .SYNOPSIS
        Queries lastLogon on every DC (one bulk query each) and returns the newest value per object GUID.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$DomainController,
        [Parameter(Mandatory)][ValidateSet('User', 'Computer')][string]$ObjectType,
        [string]$SearchBase,
        [hashtable]$Connection = @{}
    )

    $map = @{}
    $failed = New-Object -TypeName System.Collections.Generic.List[string]
    $queryParams = @{ Filter = '*'; Properties = @('lastLogon', 'ObjectGUID') }
    if ($SearchBase) { $queryParams['SearchBase'] = $SearchBase }
    if ($Connection.ContainsKey('Credential')) { $queryParams['Credential'] = $Connection['Credential'] }

    foreach ($dc in $DomainController) {
        try {
            $objects = @(if ($ObjectType -eq 'User') {
                    Get-ADUser @queryParams -Server $dc
                } else {
                    Get-ADComputer @queryParams -Server $dc
                })
            foreach ($object in $objects) {
                $key = [string]$object.ObjectGUID
                $value = Get-PropertyValue -InputObject $object -Name 'lastLogon'
                if ($null -eq $value) { continue }
                $ticks = [int64]$value
                if (-not $map.ContainsKey($key) -or $ticks -gt $map[$key]) { $map[$key] = $ticks }
            }
            Write-Verbose "lastLogon read from $dc ($($objects.Count) objects)."
        } catch {
            Write-Warning "Could not query $dc; results may be incomplete. $($_.Exception.Message)"
            $failed.Add($dc)
        }
    }
    [pscustomobject]@{ Map = $map; Failed = $failed.ToArray() }
}

function ConvertTo-LastLogonRecord {
    <#
    .SYNOPSIS
        Builds the report row for one object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Object,
        [Parameter(Mandatory)][datetime]$Cutoff,
        [Parameter(Mandatory)][datetime]$Now,
        [hashtable]$DCMap = @{},
        [string[]]$DCsFailed = @()
    )

    $timestamp = ConvertFrom-ADFileTime (Get-PropertyValue -InputObject $Object -Name 'lastLogonTimestamp')
    $fromDCs = $null
    $key = [string](Get-PropertyValue -InputObject $Object -Name 'ObjectGUID')
    if ($key -and $DCMap.ContainsKey($key)) { $fromDCs = ConvertFrom-ADFileTime $DCMap[$key] }

    $last = $timestamp
    $source = if ($null -ne $timestamp) { 'lastLogonTimestamp' } else { '' }
    if ($null -ne $fromDCs -and ($null -eq $last -or $fromDCs -gt $last)) {
        $last = $fromDCs
        $source = 'lastLogon'
    }
    $created = Get-PropertyValue -InputObject $Object -Name 'whenCreated'
    $status = Get-LogonStatus -LastLogon $last -WhenCreated $created -Cutoff $Cutoff

    [pscustomobject]@{
        Name              = [string](Get-PropertyValue -InputObject $Object -Name 'Name')
        SamAccountName    = [string](Get-PropertyValue -InputObject $Object -Name 'SamAccountName')
        Enabled           = Get-PropertyValue -InputObject $Object -Name 'Enabled'
        Status            = $status
        LastLogon         = $last
        DaysSinceLogon    = $(if ($null -ne $last) { [int][math]::Floor(($Now - $last).TotalDays) } else { $null })
        Source            = $source
        WhenCreated       = $created
        DCsFailed         = ($DCsFailed -join ';')
        DistinguishedName = [string](Get-PropertyValue -InputObject $Object -Name 'DistinguishedName')
    }
}

function Get-LastLogonReport {
    <#
    .SYNOPSIS
        Collects objects, merges per-DC data when requested, classifies and filters them.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('User', 'Computer')][string]$ObjectType = 'User',
        [int]$Days = 90,
        [string]$Mode = 'Stale',
        [string]$SearchBase,
        [string[]]$Identity,
        [switch]$Accurate,
        [switch]$IncludeDisabled,
        [hashtable]$Connection = @{},
        [datetime]$Now = (Get-Date)
    )

    $cutoff = $Now.AddDays(-$Days)
    $objects = New-Object -TypeName System.Collections.Generic.List[object]
    $missing = New-Object -TypeName System.Collections.Generic.List[string]

    if ($Identity) {
        foreach ($name in ($Identity | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Select-Object -Unique)) {
            $escaped = $name -replace "'", "''"
            $found = @(if ($ObjectType -eq 'User') {
                    Get-ADUser -Filter "SamAccountName -eq '$escaped'" -Properties $script:LogonProperties @Connection
                } else {
                    Get-ADComputer -Filter "Name -eq '$escaped'" -Properties $script:LogonProperties @Connection
                })
            if ($found.Count -gt 0) { $objects.Add($found[0]) } else { $missing.Add($name) }
        }
    } else {
        $params = @{ Filter = '*'; Properties = $script:LogonProperties }
        if ($SearchBase) { $params['SearchBase'] = $SearchBase }
        $all = @(if ($ObjectType -eq 'User') { Get-ADUser @params @Connection } else { Get-ADComputer @params @Connection })
        foreach ($object in $all) { $objects.Add($object) }
    }

    $dcMap = @{}
    $dcsFailed = @()
    if ($Accurate) {
        $dcParams = @{ Filter = '*' }
        if ($Connection.ContainsKey('Server')) { $dcParams['Server'] = $Connection['Server'] }
        if ($Connection.ContainsKey('Credential')) { $dcParams['Credential'] = $Connection['Credential'] }
        $dcs = @(Get-ADDomainController @dcParams | ForEach-Object { $_.HostName })
        $merged = Get-DCLastLogonMap -DomainController $dcs -ObjectType $ObjectType -SearchBase $SearchBase -Connection $Connection
        $dcMap = $merged.Map
        $dcsFailed = $merged.Failed
    }

    foreach ($object in $objects) {
        if (-not $IncludeDisabled -and (Get-PropertyValue -InputObject $object -Name 'Enabled') -eq $false) { continue }
        $record = ConvertTo-LastLogonRecord -Object $object -Cutoff $cutoff -Now $Now -DCMap $dcMap -DCsFailed $dcsFailed
        if (Test-StatusInMode -Status $record.Status -Mode $Mode) { $record }
    }
    foreach ($name in $missing) {
        [pscustomobject]@{
            Name = $name; SamAccountName = ''; Enabled = $null; Status = 'NotFound'; LastLogon = $null
            DaysSinceLogon = $null; Source = ''; WhenCreated = $null; DCsFailed = ''; DistinguishedName = ''
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try {
        $connection = @{}
        if ($Server) { $connection['Server'] = $Server }
        if ($Credential) { $connection['Credential'] = $Credential }
        if (-not $SearchBase -and -not $Identity) {
            $SearchBase = (Get-ADDomain @connection).DistinguishedName
        }
        $report = @(Get-LastLogonReport -ObjectType $ObjectType -Days $Days -Mode $Mode -SearchBase $SearchBase `
                -Identity $Identity -Accurate:$Accurate -IncludeDisabled:$IncludeDisabled -Connection $connection |
                Sort-Object -Property @{ Expression = { if ($null -eq $_.LastLogon) { [datetime]::MinValue } else { $_.LastLogon } } }, Name)
        if ($OutputPath) {
            $report | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
            Write-Verbose "Report written to $OutputPath ($($report.Count) rows)."
        }
        $report
    } catch {
        throw "Get-ADLastLogonReport failed: $($_.Exception.Message)"
    }
}
