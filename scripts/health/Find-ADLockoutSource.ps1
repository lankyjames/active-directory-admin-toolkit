#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Finds where an account's lockouts and bad-password attempts come from.

.DESCRIPTION
    Read-only. For one account the script:
      1. reads the lockout state from every domain controller (badPwdCount, last bad
         password time, lockout time), because these attributes are not replicated;
      2. queries the Security log on each DC for
           4740  account locked out (caller computer),
           4771  Kerberos pre-authentication failed (client address),
           4625  logon failure (workstation, address, process, logon type),
         filtered on the server by event ID, time window and user name;
      3. returns the events with failure codes translated, plus a summary grouped by source
         so the machine that keeps sending a stale password is easy to spot.

    Typical sources on the offending machine: saved credentials (cmdkey /list), mapped
    drives, scheduled tasks or services running as the user, a phone or mail client with an
    old password, or a disconnected RDP session.

.PARAMETER Identity
    sAMAccountName of the account.

.PARAMETER Hours
    How far back to search. Default 24.

.PARAMETER EventType
    Lockout (4740), KerberosPreAuth (4771), NtlmFailure (4625). Default: all three.

.PARAMETER DomainController
    DCs to query. Default: every DC in the domain.

.PARAMETER MaxEvents
    Maximum events read per DC. Default 1000.

.PARAMETER Credential
    Optional credential for directory and event log queries.

.PARAMETER OutputPath
    Optional CSV path for the event list.

.EXAMPLE
    .\Find-ADLockoutSource.ps1 -Identity alex.example

    Lockout status per DC, matching events from the last 24 hours, and a source summary.

.EXAMPLE
    (.\Find-ADLockoutSource.ps1 -Identity alex.example -Hours 4 -EventType Lockout, KerberosPreAuth).Sources | Format-Table

.NOTES
    Requires the 'Audit User Account Management' (4740), 'Audit Kerberos Authentication
    Service' (4771, failure) and 'Audit Logon' (4625, failure) policies on DCs, remote Event Log access (Event Log Readers or
    administrator) and RPC connectivity to each DC.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^"/\\\[\]:;|=,+*?<>]{1,104}$')]
    [string]$Identity,

    [ValidateRange(1, 720)]
    [int]$Hours = 24,

    [ValidateSet('Lockout', 'KerberosPreAuth', 'NtlmFailure')]
    [string[]]$EventType = @('Lockout', 'KerberosPreAuth', 'NtlmFailure'),

    [string[]]$DomainController,

    [ValidateRange(1, 100000)]
    [int]$MaxEvents = 1000,

    [pscredential]$Credential,

    [string]$OutputPath
)

Set-StrictMode -Version Latest

$script:EventIdMap = @{ Lockout = 4740; KerberosPreAuth = 4771; NtlmFailure = 4625 }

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

function ConvertTo-XPathLiteral {
    <#
    .SYNOPSIS
        Quotes a value for XPath, choosing the delimiter that the value does not contain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Value)
    if ($Value -notmatch "'") { return "'$Value'" }
    if ($Value -notmatch '"') { return '"' + $Value + '"' }
    throw "Value contains both quote characters and cannot be used in an XPath filter: $Value"
}

function Get-SecurityEventXPath {
    <#
    .SYNOPSIS
        Builds the server-side XPath filter for the Security log.

    .DESCRIPTION
        XPath string comparison is case-sensitive, so every supplied name variant is included.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][int[]]$EventId,
        [Parameter(Mandatory)][string[]]$UserName,
        [Parameter(Mandatory)][int]$Hours
    )
    $ids = ($EventId | Sort-Object -Unique | ForEach-Object { "EventID=$_" }) -join ' or '
    $milliseconds = [int64]$Hours * 3600 * 1000
    $names = ($UserName | Where-Object { $_ } | Sort-Object -Unique -CaseSensitive | ForEach-Object {
            "Data[@Name='TargetUserName']=$(ConvertTo-XPathLiteral -Value $_)"
        }) -join ' or '
    return "*[System[($ids) and TimeCreated[timediff(@SystemTime) <= $milliseconds]] and EventData[$names]]"
}

function ConvertFrom-EventXml {
    <#
    .SYNOPSIS
        Turns an event's XML into a hashtable of EventData name/value pairs.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string]$Xml)
    $data = @{}
    $document = [xml]$Xml
    foreach ($node in @($document.Event.EventData.Data)) {
        $name = [string]$node.GetAttribute('Name')
        if ($name) { $data[$name] = [string]$node.InnerText }
    }
    return $data
}

function Get-FailureCodeDescription {
    <#
    .SYNOPSIS
        Translates common Kerberos and NTSTATUS failure codes.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Code)
    if ([string]::IsNullOrWhiteSpace($Code)) { return '' }
    $descriptions = @{
        '0x6'        = 'Kerberos: client not found'
        '0x12'       = 'Kerberos: account disabled, expired or locked out'
        '0x17'       = 'Kerberos: password expired'
        '0x18'       = 'Kerberos: bad password'
        '0x25'       = 'Kerberos: clock skew too great'
        '0xC000006A' = 'Bad password'
        '0xC0000064' = 'No such user'
        '0xC000006D' = 'Bad user name or password'
        '0xC000006F' = 'Logon outside allowed hours'
        '0xC0000070' = 'Workstation restriction'
        '0xC0000071' = 'Password expired'
        '0xC0000072' = 'Account disabled'
        '0xC0000193' = 'Account expired'
        '0xC0000224' = 'Password must change at next logon'
        '0xC0000234' = 'Account locked out'
    }
    $key = $Code.Trim()
    foreach ($candidate in $descriptions.Keys) {
        if ($candidate -eq $key) { return $descriptions[$candidate] }
    }
    return ''
}

function Format-SourceAddress {
    <#
    .SYNOPSIS
        Normalizes an address from an event (strips IPv4-mapped IPv6 prefix, blanks '-').
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Address)
    if ([string]::IsNullOrWhiteSpace($Address) -or $Address -eq '-') { return '' }
    return ($Address.Trim() -replace '^::ffff:', '')
}

function ConvertTo-LockoutEventRecord {
    <#
    .SYNOPSIS
        Normalizes a 4740, 4771 or 4625 event into one row shape.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $EventRecord, [string]$DomainController = '')

    $data = ConvertFrom-EventXml -Xml ($EventRecord.ToXml())
    $id = [int]$EventRecord.Id
    $get = { param($n) if ($data.ContainsKey($n)) { $data[$n] } else { '' } }
    $type = ''
    $source = ''
    $status = ''
    switch ($id) {
        4740 {
            $type = 'Lockout'
            # The 'Caller Computer Name' shown in Event Viewer is stored as TargetDomainName in the XML.
            $source = & $get 'TargetDomainName'
        }
        4771 {
            $type = 'KerberosPreAuth'
            $source = Format-SourceAddress (& $get 'IpAddress')
            $status = & $get 'Status'
        }
        4625 {
            $type = 'NtlmFailure'
            $workstation = & $get 'WorkstationName'
            $address = Format-SourceAddress (& $get 'IpAddress')
            $source = if ($workstation -and $workstation -ne '-') { $workstation } else { $address }
            $status = & $get 'SubStatus'
            if (-not $status -or $status -eq '0x0') { $status = & $get 'Status' }
        }
    }
    [pscustomobject]@{
        TimeCreated = $EventRecord.TimeCreated
        DC          = $(if ($DomainController) { $DomainController } else { [string](Get-PropertyValue -InputObject $EventRecord -Name 'MachineName') })
        EventId     = $id
        EventType   = $type
        User        = & $get 'TargetUserName'
        Source      = $source
        IpAddress   = Format-SourceAddress (& $get 'IpAddress')
        Status      = $status
        StatusText  = Get-FailureCodeDescription -Code $status
        LogonType   = & $get 'LogonType'
        ProcessName = & $get 'ProcessName'
    }
}

function Get-LockoutSourceSummary {
    <#
    .SYNOPSIS
        Groups events by source. Lockout events logged on several DCs are counted once.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Record = @())

    $unique = @{}
    foreach ($item in $Record) {
        $key = if ($item.EventId -eq 4740) {
            '4740|{0}|{1}' -f ([datetime]$item.TimeCreated).ToString('yyyyMMddHHmmss'), $item.Source
        } else {
            '{0}|{1}|{2}|{3}' -f $item.EventId, ([datetime]$item.TimeCreated).ToString('o'), $item.Source, $item.DC
        }
        if (-not $unique.ContainsKey($key)) { $unique[$key] = $item }
    }
    $unique.Values | Group-Object -Property { if ($_.Source) { $_.Source } else { '(unknown)' } } | ForEach-Object {
        $times = @($_.Group | ForEach-Object { [datetime]$_.TimeCreated } | Sort-Object)
        [pscustomobject]@{
            Source    = $_.Name
            Count     = $_.Count
            Lockouts  = @($_.Group | Where-Object EventId -eq 4740).Count
            Failures  = @($_.Group | Where-Object EventId -ne 4740).Count
            FirstSeen = $times[0]
            LastSeen  = $times[-1]
            EventIds  = (($_.Group.EventId | Sort-Object -Unique) -join ', ')
        }
    } | Sort-Object -Property Count -Descending
}

function Get-DCLockoutState {
    <#
    .SYNOPSIS
        Reads the non-replicated bad-password state of an account from each DC.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DistinguishedName,
        [Parameter(Mandatory)][string[]]$DomainController,
        [pscredential]$Credential
    )
    $properties = @('LockedOut', 'badPwdCount', 'LastBadPasswordAttempt', 'AccountLockoutTime', 'PasswordLastSet')
    foreach ($dc in $DomainController) {
        $params = @{ Identity = $DistinguishedName; Server = $dc; Properties = $properties }
        if ($Credential) { $params['Credential'] = $Credential }
        try {
            $user = Get-ADUser @params
            [pscustomobject]@{
                DC                     = $dc
                LockedOut              = Get-PropertyValue -InputObject $user -Name 'LockedOut'
                BadPwdCount            = Get-PropertyValue -InputObject $user -Name 'badPwdCount'
                LastBadPasswordAttempt = Get-PropertyValue -InputObject $user -Name 'LastBadPasswordAttempt'
                AccountLockoutTime     = Get-PropertyValue -InputObject $user -Name 'AccountLockoutTime'
                PasswordLastSet        = Get-PropertyValue -InputObject $user -Name 'PasswordLastSet'
                Error                  = ''
            }
        } catch {
            [pscustomobject]@{
                DC = $dc; LockedOut = $null; BadPwdCount = $null; LastBadPasswordAttempt = $null
                AccountLockoutTime = $null; PasswordLastSet = $null; Error = $_.Exception.Message
            }
        }
    }
}

function Get-DCSecurityEvent {
    <#
    .SYNOPSIS
        Reads matching Security events from each DC. A DC with no matches returns nothing;
        an unreachable DC produces a warning.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$DomainController,
        [Parameter(Mandatory)][string]$XPath,
        [int]$MaxEvents = 1000,
        [pscredential]$Credential
    )
    foreach ($dc in $DomainController) {
        $params = @{ ComputerName = $dc; LogName = 'Security'; FilterXPath = $XPath; MaxEvents = $MaxEvents; ErrorAction = 'Stop' }
        if ($Credential) { $params['Credential'] = $Credential }
        try {
            foreach ($record in @(Get-WinEvent @params)) { ConvertTo-LockoutEventRecord -EventRecord $record -DomainController $dc }
        } catch {
            if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -match 'No events were found') {
                Write-Verbose "No matching events on $dc."
            } else {
                Write-Warning "Could not read the Security log on ${dc}: $($_.Exception.Message)"
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try {
        $connection = @{}
        if ($Credential) { $connection['Credential'] = $Credential }
        $found = @(Get-ADUser -Filter ("SamAccountName -eq '{0}'" -f ($Identity -replace "'", "''")) -Properties UserPrincipalName @connection)
        if ($found.Count -ne 1) { throw "Account '$Identity' not found." }
        $user = $found[0]

        if (-not $DomainController) {
            $DomainController = @(Get-ADDomainController -Filter * @connection | ForEach-Object { $_.HostName })
        }
        Write-Verbose "Querying $($DomainController.Count) DC(s) for the last $Hours hour(s)."

        $names = @($Identity, $Identity.ToLowerInvariant(), $Identity.ToUpperInvariant(), [string]$user.SamAccountName)
        $upn = [string](Get-PropertyValue -InputObject $user -Name 'UserPrincipalName')
        if ($upn -and $EventType -contains 'NtlmFailure') { $names += $upn }
        $xpath = Get-SecurityEventXPath -EventId @($EventType | ForEach-Object { $script:EventIdMap[$_] }) -UserName $names -Hours $Hours
        Write-Verbose "XPath: $xpath"

        $state = @(Get-DCLockoutState -DistinguishedName $user.DistinguishedName -DomainController $DomainController -Credential $Credential)
        $events = @(Get-DCSecurityEvent -DomainController $DomainController -XPath $xpath -MaxEvents $MaxEvents -Credential $Credential |
                Sort-Object -Property TimeCreated -Descending)
        if ($OutputPath) {
            $events | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
            Write-Verbose "Events written to $OutputPath."
        }
        [pscustomobject]@{
            User          = [string]$user.SamAccountName
            LockedOutOnAny = (@($state | Where-Object LockedOut -eq $true).Count -gt 0)
            DCState       = $state
            Sources       = @(Get-LockoutSourceSummary -Record $events)
            Events        = $events
        }
    } catch {
        throw "Find-ADLockoutSource failed: $($_.Exception.Message)"
    }
}
