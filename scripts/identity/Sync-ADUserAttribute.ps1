#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Updates AD user attributes (title, department, office, manager) from an HR CSV export.

.DESCRIPTION
    Reads an HR export, matches each row to exactly one AD user, and proposes or applies
    attribute changes. Every decision is written to a CSV change log with before and after
    values, and rows that cannot be matched are written to a separate not-found log with a
    trace of every lookup that was tried.

    By default the script runs in preview mode: it makes no changes and logs the action
    'WouldUpdate' for each change it would make. Add -Apply to write to AD. With -Apply,
    every write still goes through ShouldProcess, so -WhatIf and -Confirm work as usual.

    User matching is deliberately strict so that one row can never update the wrong person:
      1. Primary: build sAMAccountName candidates from the given-name and surname columns
         using -SamAccountNameFormat (default 'first.last'). Each surname word and the joined
         surname are tried. Exactly one hit is a match; more than one is 'Ambiguous' and the
         row is skipped.
      2. Fallback (only if the primary step found nothing): parse the formatted-name column
         ('Last, First Middle') and try the same candidates.
      3. Accounts whose sAMAccountName does not match -AcceptedSamPattern (for example
         'first.last.adm' admin accounts) are never considered.
      4. If two CSV rows resolve to the same AD account, both are reported as
         'DuplicateMatch' and neither is applied.

    Manager matching uses the manager-name column ('Last, First'). It tries the sAMAccountName
    convention first, then falls back to directory searches by surname and given name, and
    narrows multiple candidates in this order: accepted sAMAccountName pattern, same
    immediate OU as the user, enabled accounts, sAMAccountName starting with the first name.
    These narrowing steps are heuristics that pick one of several people; the log records
    which steps were used. Use -StrictManagerMatch to turn them off, so any search that
    leaves more than one candidate is reported as 'Ambiguous'. If more than one candidate
    remains, the manager is not set. Names containing '*' are rejected.

    Logs are written even if the run stops part-way, and a lookup or write failure on one
    row is logged as 'Error' without stopping the other rows.

    Attribute policy: attributes listed in -OverwriteAttribute are replaced when the CSV value
    differs. All other attributes are only written when the AD value is empty
    (skip-if-populated).

.PARAMETER CsvPath
    Path to the HR export CSV.

.PARAMETER ColumnMap
    Hashtable that maps logical fields to CSV column names. Keys: GivenName, Surname,
    FormattedName, Title, Department, Office, ManagerName. Supplied keys override the
    defaults (GivenName='GivenName', Surname='Surname', FormattedName='FormattedName',
    Title='JobTitle', ManagerName='ManagerName'; Department and Office unmapped). Map a key
    to an empty string to ignore that field.

.PARAMETER SamAccountNameFormat
    Format string for sAMAccountName candidates. {0} is the normalized first name, {1} the
    normalized surname. Default '{0}.{1}'.

.PARAMETER AcceptedSamPattern
    Regular expression an account's sAMAccountName must match to be considered for users and
    managers. Default '^[^.]+\.[^.]+$' (exactly two dot-separated segments).

.PARAMETER OverwriteAttribute
    Attributes that are replaced even when already populated. Default: Title, Manager.

.PARAMETER StrictManagerMatch
    Disable the manager narrowing heuristics (same OU, enabled, first-name prefix). A
    manager is then only set when the lookup returns exactly one acceptable account.

.PARAMETER OfficeFromOU
    Derive the office (physicalDeliveryOfficeName) from the name of the user's immediate
    parent OU when the Office column is not mapped or empty.

.PARAMETER SearchBase
    Optional distinguished name that limits user and manager lookups.

.PARAMETER Server
    Optional domain controller to query and write to. Using one DC keeps reads and writes
    consistent.

.PARAMETER Credential
    Optional credential for AD operations.

.PARAMETER LogPath
    CSV change log path. Default: ADAttributeSync-<timestamp>.csv in the current directory.

.PARAMETER NotFoundLogPath
    CSV path for unmatched rows. Default: ADAttributeSync-NotFound-<timestamp>.csv in the
    current directory.

.PARAMETER Apply
    Write changes to AD. Without this switch the script only previews.

.EXAMPLE
    .\Sync-ADUserAttribute.ps1 -CsvPath .\examples\hr-export.example.csv

    Preview mode. Writes a change log showing what would be updated.

.EXAMPLE
    .\Sync-ADUserAttribute.ps1 -CsvPath .\hr.csv -ColumnMap @{ Title = 'Job Title'; ManagerName = 'Reports To' } -Apply -WhatIf

    Shows the ShouldProcess messages for every write without changing anything.

.EXAMPLE
    .\Sync-ADUserAttribute.ps1 -CsvPath .\hr.csv -OfficeFromOU -OverwriteAttribute Title -Server dc01.corp.example.com -Apply

    Applies changes on one DC, overwriting titles, setting managers and offices only when empty.

.NOTES
    Requires the ActiveDirectory module and write permission on the targeted attributes.
    Review the preview log before running with -Apply.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$CsvPath,

    [hashtable]$ColumnMap = @{},

    [ValidateNotNullOrEmpty()]
    [string]$SamAccountNameFormat = '{0}.{1}',

    [ValidateNotNullOrEmpty()]
    [string]$AcceptedSamPattern = '^[^.]+\.[^.]+$',

    [ValidateSet('Title', 'Department', 'Office', 'Manager')]
    [string[]]$OverwriteAttribute = @('Title', 'Manager'),

    [switch]$OfficeFromOU,

    [switch]$StrictManagerMatch,

    [string]$SearchBase,

    [string]$Server,

    [pscredential]$Credential,

    [string]$LogPath,

    [string]$NotFoundLogPath,

    [switch]$Apply
)

Set-StrictMode -Version Latest

# AD attribute behind each logical field.
$script:AttributeLdapName = [ordered]@{
    Title      = 'title'
    Department = 'department'
    Office     = 'physicalDeliveryOfficeName'
}

$script:UserLookupProperties = @(
    'SamAccountName', 'DisplayName', 'GivenName', 'Surname', 'DistinguishedName', 'Enabled',
    'Manager', 'title', 'department', 'physicalDeliveryOfficeName'
)

function Get-PropertyValue {
    <#
    .SYNOPSIS
        Returns a property value, or $null when the object does not have that property.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $InputObject -or [string]::IsNullOrEmpty($Name)) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-EffectiveColumnMap {
    <#
    .SYNOPSIS
        Merges a user-supplied column map over the defaults.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([hashtable]$Override = @{})

    $map = @{
        GivenName     = 'GivenName'
        Surname       = 'Surname'
        FormattedName = 'FormattedName'
        Title         = 'JobTitle'
        Department    = ''
        Office        = ''
        ManagerName   = 'ManagerName'
    }
    foreach ($key in $Override.Keys) {
        if (-not $map.ContainsKey($key)) {
            throw "Unknown ColumnMap key '$key'. Valid keys: $(($map.Keys | Sort-Object) -join ', ')."
        }
        $map[$key] = [string]$Override[$key]
    }
    return $map
}

function Get-RowValue {
    <#
    .SYNOPSIS
        Returns a trimmed CSV value for a mapped column, or an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param($Row, [string]$Column)
    if ([string]::IsNullOrWhiteSpace($Column)) { return '' }
    $value = Get-PropertyValue -InputObject $Row -Name $Column
    if ($null -eq $value) { return '' }
    return ([string]$value).Trim()
}

function Test-CsvColumn {
    <#
    .SYNOPSIS
        Verifies that every mapped column exists in the CSV header. Returns missing names.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([string[]]$Header, [hashtable]$Map)
    $missing = foreach ($key in $Map.Keys) {
        $column = $Map[$key]
        if (-not [string]::IsNullOrWhiteSpace($column) -and ($Header -notcontains $column)) {
            "$key -> '$column'"
        }
    }
    return @($missing)
}

function ConvertTo-NameToken {
    <#
    .SYNOPSIS
        Normalizes a name part for sAMAccountName construction: strips accents and anything
        that is not A-Z, then lowercases.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $decomposed = $Value.Normalize([System.Text.NormalizationForm]::FormD)
    $builder = New-Object -TypeName System.Text.StringBuilder
    foreach ($character in $decomposed.ToCharArray()) {
        $category = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($character)
        if ($category -ne [System.Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$builder.Append($character)
        }
    }
    return (($builder.ToString() -replace '[^A-Za-z]', '').ToLowerInvariant())
}

function ConvertFrom-FormattedName {
    <#
    .SYNOPSIS
        Parses 'Last, First [Middle]' into its parts. Returns $null for any other format.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Name)

    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    $parts = $Name -split ',', 2
    if ($parts.Count -lt 2) { return $null }
    $last = $parts[0].Trim()
    $firstSide = $parts[1].Trim()
    if ([string]::IsNullOrWhiteSpace($last) -or [string]::IsNullOrWhiteSpace($firstSide)) { return $null }
    [pscustomobject]@{
        Last  = $last
        First = ($firstSide -split '\s+')[0]
    }
}

function Get-SamCandidate {
    <#
    .SYNOPSIS
        Builds the ordered, de-duplicated list of sAMAccountName candidates for a person.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowEmptyString()][string]$FirstName,
        [AllowEmptyString()][string]$LastName,
        [string]$Format = '{0}.{1}'
    )

    if ([string]::IsNullOrWhiteSpace($FirstName) -or [string]::IsNullOrWhiteSpace($LastName)) { return @() }

    $firstWords = @($FirstName.Trim() -split '\s+' | Where-Object { $_ })
    $firstTokens = New-Object -TypeName System.Collections.Generic.List[string]
    $firstTokens.Add((ConvertTo-NameToken $firstWords[0]))
    if ($firstWords.Count -gt 1) { $firstTokens.Add((ConvertTo-NameToken ($firstWords -join ''))) }

    $lastWords = @($LastName.Trim() -split '\s+' | Where-Object { $_ })
    $lastTokens = New-Object -TypeName System.Collections.Generic.List[string]
    foreach ($word in $lastWords) {
        $lastTokens.Add((ConvertTo-NameToken $word))
        if ($word -match '-') {
            foreach ($piece in ($word -split '-')) { $lastTokens.Add((ConvertTo-NameToken $piece)) }
        }
    }
    if ($lastWords.Count -gt 1) { $lastTokens.Add((ConvertTo-NameToken ($lastWords -join ''))) }

    $result = New-Object -TypeName System.Collections.Generic.List[string]
    foreach ($first in $firstTokens) {
        foreach ($last in $lastTokens) {
            if ($first -and $last) {
                $candidate = $Format -f $first, $last
                if (-not $result.Contains($candidate)) { $result.Add($candidate) }
            }
        }
    }
    return $result.ToArray()
}

function Get-ImmediateOU {
    <#
    .SYNOPSIS
        Returns the name of the first OU in a distinguished name, or $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$DistinguishedName)

    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) { return $null }
    foreach ($rdn in ($DistinguishedName -split '(?<!\\),')) {
        if ($rdn -match '^\s*OU=(.+)$') { return $Matches[1].Trim() }
    }
    return $null
}

function Find-ADUserBySam {
    <#
    .SYNOPSIS
        Looks up exact sAMAccountName candidates and returns every distinct hit.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [string[]]$Candidate,
        [Parameter(Mandatory)][string]$AcceptedPattern,
        [hashtable]$QueryParams = @{},
        [System.Collections.Generic.List[string]]$Trace
    )

    $hits = New-Object -TypeName System.Collections.Generic.List[object]
    $seenDn = @{}
    foreach ($sam in @($Candidate)) {
        if ([string]::IsNullOrWhiteSpace($sam)) { continue }
        $samLower = $sam.ToLowerInvariant()
        if ($samLower -notmatch $AcceptedPattern) {
            if ($null -ne $Trace) { $Trace.Add("candidate '$samLower' rejected by accepted pattern") }
            continue
        }
        $filter = "SamAccountName -eq '{0}'" -f ($samLower -replace "'", "''")
        $found = @(Get-ADUser -Filter $filter -Properties $script:UserLookupProperties @QueryParams)
        if ($null -ne $Trace) { $Trace.Add("sam '$samLower' -> $($found.Count) hit(s)") }
        foreach ($user in $found) {
            $dn = [string](Get-PropertyValue -InputObject $user -Name 'DistinguishedName')
            if (-not $seenDn.ContainsKey($dn)) {
                $seenDn[$dn] = $true
                $hits.Add($user)
            }
        }
    }
    return $hits.ToArray()
}

function Resolve-ADUserMatch {
    <#
    .SYNOPSIS
        Deterministically matches one CSV person to one AD user.

    .OUTPUTS
        Object with Status (Matched, Ambiguous, NotFound), User and Trace.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$GivenName,
        [AllowEmptyString()][string]$Surname,
        [AllowEmptyString()][string]$FormattedName,
        [string]$SamFormat = '{0}.{1}',
        [string]$AcceptedPattern = '^[^.]+\.[^.]+$',
        [hashtable]$QueryParams = @{}
    )

    $trace = New-Object -TypeName System.Collections.Generic.List[string]

    $primary = @(Get-SamCandidate -FirstName $GivenName -LastName $Surname -Format $SamFormat)
    $trace.Add("primary candidates: [$($primary -join ', ')]")
    $hits = @(Find-ADUserBySam -Candidate $primary -AcceptedPattern $AcceptedPattern -QueryParams $QueryParams -Trace $trace)
    if ($hits.Count -eq 1) {
        return [pscustomobject]@{ Status = 'Matched'; User = $hits[0]; Trace = ($trace -join ' | ') }
    }
    if ($hits.Count -gt 1) {
        $trace.Add("primary ambiguous ($($hits.Count) accounts); row skipped")
        return [pscustomobject]@{ Status = 'Ambiguous'; User = $null; Trace = ($trace -join ' | ') }
    }

    $parsed = ConvertFrom-FormattedName -Name $FormattedName
    if ($null -eq $parsed) {
        $trace.Add('no usable formatted name for fallback')
        return [pscustomobject]@{ Status = 'NotFound'; User = $null; Trace = ($trace -join ' | ') }
    }

    $fallback = @(Get-SamCandidate -FirstName $parsed.First -LastName $parsed.Last -Format $SamFormat |
            Where-Object { $primary -notcontains $_ })
    $trace.Add("fallback candidates: [$($fallback -join ', ')]")
    $hits = @(Find-ADUserBySam -Candidate $fallback -AcceptedPattern $AcceptedPattern -QueryParams $QueryParams -Trace $trace)
    if ($hits.Count -eq 1) {
        return [pscustomobject]@{ Status = 'Matched'; User = $hits[0]; Trace = ($trace -join ' | ') }
    }
    if ($hits.Count -gt 1) {
        $trace.Add("fallback ambiguous ($($hits.Count) accounts); row skipped")
        return [pscustomobject]@{ Status = 'Ambiguous'; User = $null; Trace = ($trace -join ' | ') }
    }
    $trace.Add('no exact match')
    return [pscustomobject]@{ Status = 'NotFound'; User = $null; Trace = ($trace -join ' | ') }
}

function Resolve-ManagerDN {
    <#
    .SYNOPSIS
        Resolves a 'Last, First' manager name to a single distinguished name.

    .OUTPUTS
        Object with Status (OK, NoInput, BadFormat, NotFound, Ambiguous), DN and Note.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$ManagerName,
        [AllowEmptyString()][string]$UserOU,
        [string]$SamFormat = '{0}.{1}',
        [string]$AcceptedPattern = '^[^.]+\.[^.]+$',
        [hashtable]$QueryParams = @{},
        [switch]$Strict
    )

    $trace = New-Object -TypeName System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($ManagerName)) {
        return [pscustomobject]@{ Status = 'NoInput'; DN = $null; Note = 'No manager name in CSV' }
    }
    $parsed = ConvertFrom-FormattedName -Name $ManagerName
    if ($null -eq $parsed) {
        return [pscustomobject]@{ Status = 'BadFormat'; DN = $null; Note = "Expected 'Last, First' but got '$ManagerName'" }
    }
    if ($ManagerName -match '\*') {
        # '*' would act as a wildcard in the -like filters below and widen the search.
        return [pscustomobject]@{ Status = 'BadFormat'; DN = $null; Note = "Wildcard characters are not allowed: '$ManagerName'" }
    }

    $direct = @(Get-SamCandidate -FirstName $parsed.First -LastName $parsed.Last -Format $SamFormat)
    $directHits = @(Find-ADUserBySam -Candidate $direct -AcceptedPattern $AcceptedPattern -QueryParams $QueryParams -Trace $trace)
    if ($directHits.Count -eq 1) {
        return [pscustomobject]@{ Status = 'OK'; DN = $directHits[0].DistinguishedName; Note = 'Direct sAMAccountName match' }
    }
    if ($directHits.Count -gt 1) {
        return [pscustomobject]@{ Status = 'Ambiguous'; DN = $null; Note = "Direct sAMAccountName lookup returned $($directHits.Count) accounts" }
    }

    $last = $parsed.Last -replace "'", "''"
    $first = $parsed.First -replace "'", "''"
    $filters = @(
        "Surname -eq '$last' -and GivenName -eq '$first'"
        "Surname -eq '$last' -and GivenName -like '$first*'"
        "Surname -eq '$last' -and DisplayName -like '$last, $first*'"
        "Surname -eq '$last' -and Name -like '$first* $last*'"
    )
    $candidates = @()
    foreach ($filter in $filters) {
        $candidates = @(Get-ADUser -Filter $filter -Properties $script:UserLookupProperties @QueryParams)
        $trace.Add("filter [$filter] -> $($candidates.Count)")
        if ($candidates.Count -gt 0) { break }
    }
    if ($candidates.Count -eq 0) {
        return [pscustomobject]@{ Status = 'NotFound'; DN = $null; Note = "No account matched '$ManagerName'" }
    }

    $narrow = @($candidates | Where-Object { [string]$_.SamAccountName -match $AcceptedPattern })
    if ($narrow.Count -eq 0) {
        return [pscustomobject]@{ Status = 'NotFound'; DN = $null; Note = 'Only accounts outside the accepted sAMAccountName pattern matched' }
    }

    $steps = New-Object -TypeName System.Collections.Generic.List[string]
    if (-not $Strict) {
        if ($narrow.Count -gt 1 -and -not [string]::IsNullOrWhiteSpace($UserOU)) {
            $sameOu = @($narrow | Where-Object { (Get-ImmediateOU -DistinguishedName $_.DistinguishedName) -eq $UserOU })
            if ($sameOu.Count -gt 0 -and $sameOu.Count -lt $narrow.Count) { $narrow = $sameOu; $steps.Add('same OU') }
        }
        if ($narrow.Count -gt 1) {
            $enabled = @($narrow | Where-Object { (Get-PropertyValue -InputObject $_ -Name 'Enabled') -eq $true })
            if ($enabled.Count -gt 0 -and $enabled.Count -lt $narrow.Count) { $narrow = $enabled; $steps.Add('enabled') }
        }
        if ($narrow.Count -gt 1) {
            $firstToken = ConvertTo-NameToken $parsed.First
            $byFirst = @($narrow | Where-Object { ([string]$_.SamAccountName).ToLowerInvariant().StartsWith($firstToken) })
            if ($byFirst.Count -gt 0 -and $byFirst.Count -lt $narrow.Count) { $narrow = $byFirst; $steps.Add('first-name prefix') }
        }
    }

    if ($narrow.Count -eq 1) {
        $how = if ($steps.Count -gt 0) { "Matched by directory search; narrowed by: $($steps -join ', ')" } else { 'Matched by directory search (single candidate)' }
        return [pscustomobject]@{ Status = 'OK'; DN = $narrow[0].DistinguishedName; Note = $how }
    }
    $names = ($narrow | ForEach-Object { $_.SamAccountName }) -join ', '
    return [pscustomobject]@{ Status = 'Ambiguous'; DN = $null; Note = "Multiple candidates remain: $names" }
}

function Get-AttributeChangePlan {
    <#
    .SYNOPSIS
        Decides, per attribute, whether to update, skip or leave a value unchanged.

    .DESCRIPTION
        Actions: Update, NoChange, SkipPopulated (value present and attribute not in the
        overwrite list), NoValue (CSV gave nothing). Title, Department and Office compare
        case-sensitively so capitalization fixes are applied; Manager compares DNs
        case-insensitively.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Current,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Desired,
        [string[]]$Overwrite = @()
    )

    foreach ($attribute in $Desired.Keys) {
        $new = [string]$Desired[$attribute]
        $old = [string]$Current[$attribute]
        $action = if ([string]::IsNullOrWhiteSpace($new)) {
            'NoValue'
        } elseif ([string]::IsNullOrWhiteSpace($old)) {
            'Update'
        } elseif (($attribute -eq 'Manager' -and $old -eq $new) -or ($attribute -ne 'Manager' -and $old -ceq $new)) {
            'NoChange'
        } elseif ($Overwrite -contains $attribute) {
            'Update'
        } else {
            'SkipPopulated'
        }
        [pscustomobject]@{
            Attribute = $attribute
            Before    = $old
            After     = $new
            Action    = $action
        }
    }
}

function Set-UserAttributeValue {
    <#
    .SYNOPSIS
        Writes one attribute through ShouldProcess. Returns $true when the write happened.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$DistinguishedName,
        [Parameter(Mandatory)][ValidateSet('Title', 'Department', 'Office', 'Manager')][string]$Attribute,
        [Parameter(Mandatory)][string]$Value,
        [AllowEmptyString()][string]$Before = '',
        [hashtable]$Connection = @{}
    )

    if (-not $PSCmdlet.ShouldProcess($DistinguishedName, "Set $Attribute from '$Before' to '$Value'")) {
        return $false
    }
    if ($Attribute -eq 'Manager') {
        Set-ADUser -Identity $DistinguishedName -Manager $Value @Connection
    } else {
        Set-ADUser -Identity $DistinguishedName -Replace @{ $script:AttributeLdapName[$Attribute] = $Value } @Connection
    }
    return $true
}

function ConvertTo-ChangeLogEntry {
    <#
    .SYNOPSIS
        Builds one change-log row.
    #>
    [CmdletBinding()]
    param(
        [int]$RowNumber,
        [string]$SamAccountName = '',
        [string]$DistinguishedName = '',
        [string]$Attribute = '',
        [string]$Action,
        [string]$Before = '',
        [string]$After = '',
        [string]$Notes = ''
    )
    [pscustomobject]@{
        Timestamp         = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Row               = $RowNumber
        SamAccountName    = $SamAccountName
        DistinguishedName = $DistinguishedName
        Attribute         = $Attribute
        Action            = $Action
        Before            = $Before
        After             = $After
        Notes             = $Notes
    }
}

function Invoke-AttributeSync {
    <#
    .SYNOPSIS
        Core workflow: match every row, detect duplicates, plan and (optionally) apply changes.

    .OUTPUTS
        Object with ChangeLog and NotFound collections.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][object[]]$Rows,
        [Parameter(Mandatory)][hashtable]$Map,
        [string]$SamFormat = '{0}.{1}',
        [string]$AcceptedPattern = '^[^.]+\.[^.]+$',
        [string[]]$Overwrite = @('Title', 'Manager'),
        [switch]$DeriveOfficeFromOU,
        [hashtable]$QueryParams = @{},
        [hashtable]$Connection = @{},
        [switch]$StrictManagerMatch,
        [switch]$Apply,
        [System.Collections.Generic.List[object]]$ChangeLog,
        [System.Collections.Generic.List[object]]$NotFoundLog
    )

    # Callers may pass lists so rows survive an unexpected stop. Assign directly; an
    # if-expression would enumerate the list.
    $log = $ChangeLog
    if ($null -eq $log) { $log = New-Object -TypeName System.Collections.Generic.List[object] }
    $notFound = $NotFoundLog
    if ($null -eq $notFound) { $notFound = New-Object -TypeName System.Collections.Generic.List[object] }
    $resolved = New-Object -TypeName System.Collections.Generic.List[object]

    # Pass 1: match every row before touching anything.
    for ($index = 0; $index -lt $Rows.Count; $index++) {
        $row = $Rows[$index]
        $rowNumber = $index + 1
        $given = Get-RowValue -Row $row -Column $Map.GivenName
        $surname = Get-RowValue -Row $row -Column $Map.Surname
        $formatted = Get-RowValue -Row $row -Column $Map.FormattedName

        if (-not $given -and -not $surname -and -not $formatted) {
            $log.Add((ConvertTo-ChangeLogEntry -RowNumber $rowNumber -Action 'SkippedBlankRow' -Notes 'No name columns populated'))
            continue
        }

        try {
            $match = Resolve-ADUserMatch -GivenName $given -Surname $surname -FormattedName $formatted `
                -SamFormat $SamFormat -AcceptedPattern $AcceptedPattern -QueryParams $QueryParams
        } catch {
            $match = [pscustomobject]@{ Status = 'Error'; User = $null; Trace = "Lookup failed: $($_.Exception.Message)" }
        }
        if ($match.Status -ne 'Matched') {
            $log.Add((ConvertTo-ChangeLogEntry -RowNumber $rowNumber -Attribute 'user' -Action $match.Status -Notes $match.Trace))
            $notFound.Add([pscustomobject]@{
                    Row           = $rowNumber
                    Status        = $match.Status
                    GivenName     = $given
                    Surname       = $surname
                    FormattedName = $formatted
                    Trace         = $match.Trace
                })
            continue
        }
        $resolved.Add([pscustomobject]@{ RowNumber = $rowNumber; Row = $row; User = $match.User; Trace = $match.Trace })
    }

    # Pass 2: two rows resolving to one account means at least one is wrong. Apply neither.
    $duplicateDn = @{}
    $resolved | Group-Object -Property { [string]$_.User.DistinguishedName } |
        Where-Object { $_.Count -gt 1 } |
        ForEach-Object { $duplicateDn[$_.Name] = ($_.Group.RowNumber -join ', ') }

    foreach ($item in $resolved) {
        $dn = [string]$item.User.DistinguishedName
        $sam = [string]$item.User.SamAccountName
        if ($duplicateDn.ContainsKey($dn)) {
            $log.Add((ConvertTo-ChangeLogEntry -RowNumber $item.RowNumber -SamAccountName $sam -DistinguishedName $dn `
                        -Attribute 'user' -Action 'DuplicateMatch' -Notes "Rows $($duplicateDn[$dn]) resolve to the same account; none applied"))
            continue
        }

        try {
            # Re-read the account so before values are current.
            $user = Get-ADUser -Identity $dn -Properties $script:UserLookupProperties @Connection
            $userOu = Get-ImmediateOU -DistinguishedName $dn

            $current = [ordered]@{}
            $desired = [ordered]@{}
            foreach ($field in $script:AttributeLdapName.Keys) {
                $column = $Map[$field]
                $value = Get-RowValue -Row $item.Row -Column $column
                if ($field -eq 'Office' -and -not $value -and $DeriveOfficeFromOU) { $value = [string]$userOu }
                if ([string]::IsNullOrWhiteSpace($column) -and -not ($field -eq 'Office' -and $DeriveOfficeFromOU)) { continue }
                $current[$field] = [string](Get-PropertyValue -InputObject $user -Name $script:AttributeLdapName[$field])
                $desired[$field] = $value
            }

            if (-not [string]::IsNullOrWhiteSpace($Map.ManagerName)) {
                $managerName = Get-RowValue -Row $item.Row -Column $Map.ManagerName
                $manager = Resolve-ManagerDN -ManagerName $managerName -UserOU $userOu -SamFormat $SamFormat `
                    -AcceptedPattern $AcceptedPattern -QueryParams $QueryParams -Strict:$StrictManagerMatch
                $currentManager = [string](Get-PropertyValue -InputObject $user -Name 'Manager')
                if ($manager.Status -eq 'OK' -and $manager.DN -ne $dn) {
                    $current['Manager'] = $currentManager
                    $desired['Manager'] = [string]$manager.DN
                } elseif ($manager.Status -eq 'OK') {
                    $log.Add((ConvertTo-ChangeLogEntry -RowNumber $item.RowNumber -SamAccountName $sam -DistinguishedName $dn `
                                -Attribute 'Manager' -Action 'ManagerUnresolved' -Before $currentManager -After $currentManager `
                                -Notes 'Resolved manager is the user itself; not set'))
                } elseif ($manager.Status -ne 'NoInput') {
                    $log.Add((ConvertTo-ChangeLogEntry -RowNumber $item.RowNumber -SamAccountName $sam -DistinguishedName $dn `
                                -Attribute 'Manager' -Action 'ManagerUnresolved' -Before $currentManager -After $currentManager `
                                -Notes "$($manager.Status): $($manager.Note)"))
                }
            }

            foreach ($change in (Get-AttributeChangePlan -Current $current -Desired $desired -Overwrite $Overwrite)) {
                $action = $change.Action
                $notes = ''
                if ($action -eq 'Update') {
                    if (-not $Apply) {
                        $action = 'WouldUpdate'
                    } else {
                        try {
                            $written = Set-UserAttributeValue -DistinguishedName $dn -Attribute $change.Attribute `
                                -Value $change.After -Before $change.Before -Connection $Connection
                            $action = if ($written) { 'Updated' } else { 'WouldUpdate' }
                            if (-not $written) { $notes = 'Declined by WhatIf/Confirm' }
                        } catch {
                            $action = 'Error'
                            $notes = $_.Exception.Message
                        }
                    }
                } elseif ($action -eq 'SkipPopulated') {
                    $notes = 'AD value present and attribute not in OverwriteAttribute'
                }
                $log.Add((ConvertTo-ChangeLogEntry -RowNumber $item.RowNumber -SamAccountName $sam -DistinguishedName $dn `
                            -Attribute $change.Attribute -Action $action -Before $change.Before -After $change.After -Notes $notes))
            }
        } catch {
            # One account failing (re-read, manager lookup) must not stop the others.
            $log.Add((ConvertTo-ChangeLogEntry -RowNumber $item.RowNumber -SamAccountName $sam -DistinguishedName $dn `
                        -Attribute 'user' -Action 'Error' -Notes $_.Exception.Message))
        }
    }

    [pscustomobject]@{
        ChangeLog = $log.ToArray()
        NotFound  = $notFound.ToArray()
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    if (-not $LogPath) { $LogPath = Join-Path -Path (Get-Location) -ChildPath "ADAttributeSync-$stamp.csv" }
    if (-not $NotFoundLogPath) { $NotFoundLogPath = Join-Path -Path (Get-Location) -ChildPath "ADAttributeSync-NotFound-$stamp.csv" }
    $changeLog = New-Object -TypeName System.Collections.Generic.List[object]
    $notFoundLog = New-Object -TypeName System.Collections.Generic.List[object]
    try {
        if (-not (Test-Path -LiteralPath $CsvPath -PathType Leaf)) {
            throw "CSV file not found: $CsvPath"
        }
        $map = Get-EffectiveColumnMap -Override $ColumnMap
        $rows = @(Import-Csv -LiteralPath $CsvPath)
        if ($rows.Count -eq 0) {
            throw "The CSV contains a header but no data rows: $CsvPath"
        }
        $header = @($rows[0].PSObject.Properties.Name)
        $missing = @(Test-CsvColumn -Header $header -Map $map)
        if ($missing.Count -gt 0) {
            throw "Mapped columns missing from CSV: $($missing -join '; '). Adjust -ColumnMap."
        }
        if ([string]::IsNullOrWhiteSpace($map.GivenName) -or [string]::IsNullOrWhiteSpace($map.Surname)) {
            throw 'ColumnMap must map GivenName and Surname; they are required for matching.'
        }

        $connection = @{}
        if ($Server) { $connection['Server'] = $Server }
        if ($Credential) { $connection['Credential'] = $Credential }
        $query = $connection.Clone()
        if ($SearchBase) { $query['SearchBase'] = $SearchBase }

        $mode = if ($Apply) { 'apply' } else { 'preview (no changes; add -Apply to write)' }
        Write-Verbose "Processing $($rows.Count) row(s) in $mode mode."

        $null = Invoke-AttributeSync -Rows $rows -Map $map -SamFormat $SamAccountNameFormat `
            -AcceptedPattern $AcceptedSamPattern -Overwrite $OverwriteAttribute -DeriveOfficeFromOU:$OfficeFromOU `
            -StrictManagerMatch:$StrictManagerMatch -QueryParams $query -Connection $connection -Apply:$Apply `
            -ChangeLog $changeLog -NotFoundLog $notFoundLog
        $changeLog.ToArray()
    } catch {
        throw "Sync-ADUserAttribute failed: $($_.Exception.Message)"
    } finally {
        # Written in finally so applied changes are always recorded, even after a failure.
        if ($changeLog.Count -gt 0) {
            $changeLog | Export-Csv -LiteralPath $LogPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
            Write-Verbose "Change log: $LogPath"
        }
        if ($notFoundLog.Count -gt 0) {
            $notFoundLog | Export-Csv -LiteralPath $NotFoundLogPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
            Write-Verbose "Not-found log: $NotFoundLogPath ($($notFoundLog.Count) row(s))"
        }
    }
}
