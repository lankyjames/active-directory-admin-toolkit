#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    OU-driven user offboarding: disable, strip groups, move, and delete after a retention period.

.DESCRIPTION
    Stage 1 (disable) processes every user in the offboarding OU:
      - records the user's details and group memberships in a tracking CSV;
      - resets the password to a long random value (enabled accounts only) and disables it;
      - removes the user from every group except the primary group;
      - stamps the description with the offboarding date;
      - moves the account to the disabled-users OU.

    Every pass through stage 1 starts a new retention period: if the account already has a
    tracking record (for example it was restored and is now offboarded again), the old
    record is closed as 'Superseded' and a new one is written with today's date.

    Stage 2 (retention) checks every user in the disabled-users OU against the tracking CSV:
      - accounts disabled more than -RetentionDays ago are due for deletion;
      - accounts due within -WarningDays are listed as upcoming;
      - accounts without a tracking record, with an unreadable date, that were re-enabled,
        or that stage 1 processed in the same run are never deleted;
      - open records whose account is no longer in the disabled-users OU are closed as
        'Restored', so a later return cannot reuse the old date.

    SAFETY: The script previews by default and changes nothing. -Apply performs stage 1 and
    updates the tracking file. Deletion additionally requires -AllowDeletion. Every change
    goes through ShouldProcess, so -WhatIf and -Confirm work; deletion has ConfirmImpact
    High and prompts for each account unless -Confirm:$false is given.

    Guard rails: the two OUs must differ and must not be well-known containers (Users,
    Computers, Builtin, Domain Controllers and similar). If stage 1 would process more than
    -MaxAccounts accounts, the run stops before any change; if more than -MaxAccounts
    accounts are due for deletion, none is deleted. With -Apply, the tracking file and the
    action log are written even if the run fails part-way.

    The tracking CSV is written with Export-Csv, so values that contain commas (group DNs)
    are quoted correctly, and dates are stored in ISO 8601 round-trip format.

.PARAMETER OffboardingOU
    Distinguished name of the OU where accounts are placed for offboarding.

.PARAMETER DisabledOU
    Distinguished name of the OU that holds disabled accounts until deletion.

.PARAMETER TrackingCsvPath
    Path of the tracking CSV. Created on first -Apply run.

.PARAMETER RetentionDays
    Days an account stays disabled before it is due for deletion. Default 30.

.PARAMETER WarningDays
    Accounts due for deletion within this many days are listed as upcoming. Default 7.

.PARAMETER SkipPasswordReset
    Do not reset the password of enabled accounts before disabling them.

.PARAMETER Apply
    Perform stage 1 changes and update the tracking file. Without it, nothing changes.

.PARAMETER AllowDeletion
    Permit stage 2 deletions. Has no effect without -Apply.

.PARAMETER MaxAccounts
    Safety threshold. Stage 1 aborts before any change if the offboarding OU holds more
    accounts than this, and stage 2 deletes nothing if more accounts than this are due.
    Default 25.

.PARAMETER LogPath
    CSV path for the per-action log (includes previous descriptions). With -Apply and no
    -LogPath, the log is written next to the tracking file as
    offboarding-actions-<timestamp>.csv.

.PARAMETER SmtpServer
    Optional SMTP relay for a summary email. Requires -MailFrom and -MailTo.

.PARAMETER MailFrom
    Sender address for the summary email.

.PARAMETER MailTo
    Recipient addresses for the summary email.

.PARAMETER Server
    Optional domain controller for all reads and writes.

.PARAMETER Credential
    Optional credential for AD operations.

.EXAMPLE
    .\Invoke-ADUserOffboarding.ps1 -OffboardingOU 'OU=Offboarding,DC=corp,DC=example,DC=com' -DisabledOU 'OU=Disabled Users,DC=corp,DC=example,DC=com' -TrackingCsvPath .\offboarding-tracking.csv

    Preview: lists what would be disabled, moved and deleted. Changes nothing.

.EXAMPLE
    .\Invoke-ADUserOffboarding.ps1 -OffboardingOU 'OU=Offboarding,DC=corp,DC=example,DC=com' -DisabledOU 'OU=Disabled Users,DC=corp,DC=example,DC=com' -TrackingCsvPath .\offboarding-tracking.csv -Apply

    Disables and moves accounts. Accounts past retention are reported, not deleted.

.EXAMPLE
    .\Invoke-ADUserOffboarding.ps1 -OffboardingOU 'OU=Offboarding,DC=corp,DC=example,DC=com' -DisabledOU 'OU=Disabled Users,DC=corp,DC=example,DC=com' -TrackingCsvPath .\offboarding-tracking.csv -Apply -AllowDeletion -Confirm:$false -LogPath .\offboarding-log.csv

    Unattended run including deletions past retention.

.NOTES
    Requires rights to reset passwords, disable, modify group membership, move and delete
    user objects in the two OUs. Send-MailMessage is marked obsolete by Microsoft; it is used
    here only when -SmtpServer is supplied, for compatibility with internal relays.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^(OU|CN)=.+,DC=.+')]
    [string]$OffboardingOU,

    [Parameter(Mandatory)]
    [ValidatePattern('^(OU|CN)=.+,DC=.+')]
    [string]$DisabledOU,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$TrackingCsvPath,

    [ValidateRange(1, 3650)]
    [int]$RetentionDays = 30,

    [ValidateRange(0, 365)]
    [int]$WarningDays = 7,

    [switch]$SkipPasswordReset,

    [switch]$Apply,

    [switch]$AllowDeletion,

    [ValidateRange(1, 10000)]
    [int]$MaxAccounts = 25,

    [string]$LogPath,

    [string]$SmtpServer,

    [string]$MailFrom,

    [string[]]$MailTo,

    [string]$Server,

    [pscredential]$Credential
)

Set-StrictMode -Version Latest

# Tracking records in these states are history only and never drive a deletion.
$script:ClosedStatuses = @('Deleted', 'Superseded', 'Restored')

$script:WellKnownContainerPattern = '^(CN=(Users|Computers|Builtin|System|ForeignSecurityPrincipals|Managed Service Accounts|Program Data|LostAndFound)|OU=Domain Controllers),DC='

$script:TrackingColumns = @(
    'SamAccountName', 'ObjectGuid', 'Name', 'Mail', 'Title', 'OriginalDN', 'Groups',
    'DisabledDate', 'ScheduledDeletionDate', 'DeletionDate', 'Status'
)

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

function ConvertTo-TrackingDate {
    <#
    .SYNOPSIS
        Formats a date for the tracking file (ISO 8601 round-trip).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][datetime]$Date)
    return $Date.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
}

function ConvertFrom-TrackingDate {
    <#
    .SYNOPSIS
        Parses a tracking-file date. Returns $null when the value is not a date.

    .DESCRIPTION
        Accepts ISO 8601 first, then falls back to an invariant-culture parse so older files
        are still readable. Values such as a stray DN fragment return $null.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParseExact($Value.Trim(), 'o', $invariant, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) {
        return $parsed
    }
    if ([datetime]::TryParse($Value.Trim(), $invariant, [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) {
        return $parsed
    }
    return $null
}

function Import-TrackingFile {
    <#
    .SYNOPSIS
        Loads the tracking CSV into a list. Returns an empty list when the file is absent.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $list = New-Object -TypeName System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return , $list }
    foreach ($row in @(Import-Csv -LiteralPath $Path)) {
        $entry = [ordered]@{}
        foreach ($column in $script:TrackingColumns) { $entry[$column] = [string](Get-PropertyValue -InputObject $row -Name $column) }
        $list.Add([pscustomobject]$entry)
    }
    return , $list
}

function Export-TrackingFile {
    <#
    .SYNOPSIS
        Writes the tracking CSV via a temporary file so a failure never leaves it half-written.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Entries
    )
    if (-not $PSCmdlet.ShouldProcess($Path, 'Write offboarding tracking file')) { return }
    $directory = Split-Path -Path $Path -Parent
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -Path $directory -ItemType Directory -Force -WhatIf:$false | Out-Null
    }
    $temp = "$Path.tmp"
    $Entries | Select-Object -Property $script:TrackingColumns |
        Export-Csv -LiteralPath $temp -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    Move-Item -LiteralPath $temp -Destination $Path -Force -WhatIf:$false
}

function Find-TrackingEntry {
    <#
    .SYNOPSIS
        Finds the active tracking entry for a user, by object GUID first, then sAMAccountName.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Entries = @(), [string]$ObjectGuid, [string]$SamAccountName)

    $open = @($Entries | Where-Object { [string]::IsNullOrWhiteSpace($_.DeletionDate) -and $script:ClosedStatuses -notcontains $_.Status })
    if ($ObjectGuid) {
        $byGuid = @($open | Where-Object { $_.ObjectGuid -eq $ObjectGuid })
        if ($byGuid.Count -gt 0) { return $byGuid[-1] }
    }
    $bySam = @($open | Where-Object { [string]::IsNullOrWhiteSpace($_.ObjectGuid) -and $_.SamAccountName -eq $SamAccountName })
    if ($bySam.Count -gt 0) { return $bySam[-1] }
    return $null
}

function Test-OffboardingScope {
    <#
    .SYNOPSIS
        Throws when the OU parameters are unsafe: identical, or a well-known container.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OffboardingOU, [Parameter(Mandatory)][string]$DisabledOU)

    $normalize = { param($dn) (($dn -split '(?<!\\),') | ForEach-Object { $_.Trim() }) -join ',' }
    $offboard = & $normalize $OffboardingOU
    $disabled = & $normalize $DisabledOU
    if ($offboard -ieq $disabled) {
        throw '-OffboardingOU and -DisabledOU must be different OUs.'
    }
    foreach ($dn in @($offboard, $disabled)) {
        if ($dn -imatch $script:WellKnownContainerPattern) {
            throw "Refusing to use the well-known container '$dn'. Use a dedicated OU."
        }
    }
}

function Get-OffboardingStep {
    <#
    .SYNOPSIS
        Decides which disable-stage steps apply to one user.

    .OUTPUTS
        Ordered list of step names: ResetPassword, Disable, RemoveGroup:<dn>, SetDescription, Move.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] $User,
        [switch]$SkipPasswordReset
    )

    $steps = New-Object -TypeName System.Collections.Generic.List[string]
    $enabled = (Get-PropertyValue -InputObject $User -Name 'Enabled') -eq $true
    if ($enabled -and -not $SkipPasswordReset) { $steps.Add('ResetPassword') }
    if ($enabled) { $steps.Add('Disable') }
    foreach ($group in @(Get-PropertyValue -InputObject $User -Name 'MemberOf')) {
        if (-not [string]::IsNullOrWhiteSpace([string]$group)) { $steps.Add("RemoveGroup:$group") }
    }
    $steps.Add('SetDescription')
    $steps.Add('Move')
    return $steps.ToArray()
}

function Get-RetentionDecision {
    <#
    .SYNOPSIS
        Decides what happens to one account in the disabled-users OU.

    .OUTPUTS
        Object with Decision (Delete, Upcoming, Retain, NoRecord, InvalidDate, ReEnabled),
        DueDate and DaysRemaining.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $Entry,
        [bool]$AccountEnabled = $false,
        [Parameter(Mandatory)][datetime]$Now,
        [int]$RetentionDays = 30,
        [int]$WarningDays = 7
    )

    $result = [ordered]@{ Decision = ''; DueDate = $null; DaysRemaining = $null }
    if ($null -eq $Entry) {
        $result.Decision = 'NoRecord'
        return [pscustomobject]$result
    }
    $disabled = ConvertFrom-TrackingDate -Value ([string]$Entry.DisabledDate)
    if ($null -eq $disabled) {
        $result.Decision = 'InvalidDate'
        return [pscustomobject]$result
    }
    $due = $disabled.AddDays($RetentionDays)
    $result.DueDate = $due
    $result.DaysRemaining = [math]::Round(($due - $Now).TotalDays, 1)
    if ($AccountEnabled) {
        $result.Decision = 'ReEnabled'
    } elseif ($Now -ge $due) {
        $result.Decision = 'Delete'
    } elseif ($Now.AddDays($WarningDays) -ge $due) {
        $result.Decision = 'Upcoming'
    } else {
        $result.Decision = 'Retain'
    }
    return [pscustomobject]$result
}

function Get-RandomPassword {
    <#
    .SYNOPSIS
        Generates a cryptographically random password as a SecureString. Never logged.
    #>
    [CmdletBinding()]
    [OutputType([securestring])]
    param([ValidateRange(16, 256)][int]$Length = 32)

    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+[]{}'
    $secure = New-Object -TypeName System.Security.SecureString
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $buffer = New-Object -TypeName byte[] -ArgumentList 4
        for ($i = 0; $i -lt $Length; $i++) {
            $rng.GetBytes($buffer)
            $index = [BitConverter]::ToUInt32($buffer, 0) % [uint32]$alphabet.Length
            $secure.AppendChar($alphabet[[int]$index])
        }
    } finally {
        $rng.Dispose()
    }
    $secure.MakeReadOnly()
    return $secure
}

function ConvertTo-ActionLogEntry {
    <#
    .SYNOPSIS
        Builds one action-log row.
    #>
    [CmdletBinding()]
    param([string]$Stage, [string]$SamAccountName, [string]$Action, [string]$Target = '', [string]$Result, [string]$Detail = '')
    [pscustomobject]@{
        Timestamp      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Stage          = $Stage
        SamAccountName = $SamAccountName
        Action         = $Action
        Target         = $Target
        Result         = $Result
        Detail         = $Detail
    }
}

function Invoke-DisableStage {
    <#
    .SYNOPSIS
        Stage 1: disables, strips, stamps and moves every user in the offboarding OU.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][string]$OffboardingOU,
        [Parameter(Mandatory)][string]$DisabledOU,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Tracking,
        [Parameter(Mandatory)][datetime]$Now,
        [int]$RetentionDays = 30,
        [int]$MaxAccounts = 25,
        [switch]$SkipPasswordReset,
        [switch]$Apply,
        [hashtable]$Connection = @{},
        [System.Collections.Generic.List[object]]$Log
    )

    # Assign directly: an if-expression would enumerate (and empty) the shared list.
    $log = $Log
    if ($null -eq $log) { $log = New-Object -TypeName System.Collections.Generic.List[object] }
    $processed = New-Object -TypeName System.Collections.Generic.List[string]
    $processedKeys = New-Object -TypeName System.Collections.Generic.List[string]
    $properties = @('SamAccountName', 'Name', 'Mail', 'Title', 'MemberOf', 'Enabled', 'Description', 'ObjectGuid', 'DistinguishedName')
    $users = @(Get-ADUser -Filter * -SearchBase $OffboardingOU -SearchScope OneLevel -Properties $properties @Connection)
    Write-Verbose "Disable stage: $($users.Count) account(s) in the offboarding OU."
    if ($Apply -and $users.Count -gt $MaxAccounts) {
        throw "The offboarding OU holds $($users.Count) accounts, more than -MaxAccounts $MaxAccounts. No changes made. Check -OffboardingOU or raise -MaxAccounts."
    }

    foreach ($user in $users) {
        $sam = [string]$user.SamAccountName
        $dn = [string]$user.DistinguishedName
        $guid = [string](Get-PropertyValue -InputObject $user -Name 'ObjectGuid')
        $groups = @(Get-PropertyValue -InputObject $user -Name 'MemberOf' | Where-Object { $_ })
        $steps = Get-OffboardingStep -User $user -SkipPasswordReset:$SkipPasswordReset
        $failed = $false

        foreach ($step in $steps) {
            $target = $dn
            $action = $step
            if ($step -like 'RemoveGroup:*') {
                $action = 'RemoveGroup'
                $target = $step.Substring('RemoveGroup:'.Length)
            }
            if (-not $Apply) {
                $log.Add((ConvertTo-ActionLogEntry -Stage 'Disable' -SamAccountName $sam -Action $action -Target $target -Result 'Preview'))
                continue
            }
            if ($action -eq 'Move' -and $failed) {
                $log.Add((ConvertTo-ActionLogEntry -Stage 'Disable' -SamAccountName $sam -Action 'Move' -Target $DisabledOU -Result 'Skipped' -Detail 'Earlier step failed; account left in the offboarding OU for review'))
                continue
            }
            try {
                $done = $false
                switch ($action) {
                    'ResetPassword' {
                        if ($PSCmdlet.ShouldProcess($sam, 'Reset password to a random value')) {
                            Set-ADAccountPassword -Identity $dn -Reset -NewPassword (Get-RandomPassword) @Connection
                            $done = $true
                        }
                    }
                    'Disable' {
                        if ($PSCmdlet.ShouldProcess($sam, 'Disable account')) {
                            Disable-ADAccount -Identity $dn @Connection
                            $done = $true
                        }
                    }
                    'RemoveGroup' {
                        if ($PSCmdlet.ShouldProcess($sam, "Remove from group '$target'")) {
                            Remove-ADGroupMember -Identity $target -Members $dn -Confirm:$false @Connection
                            $done = $true
                        }
                    }
                    'SetDescription' {
                        $description = 'Offboarded {0}' -f $Now.ToString('yyyy-MM-dd')
                        if ($PSCmdlet.ShouldProcess($sam, "Set description to '$description'")) {
                            Set-ADUser -Identity $dn -Description $description @Connection
                            $done = $true
                        }
                    }
                    'Move' {
                        $target = $DisabledOU
                        if ($PSCmdlet.ShouldProcess($sam, "Move to '$DisabledOU'")) {
                            Move-ADObject -Identity $dn -TargetPath $DisabledOU @Connection
                            $done = $true
                        }
                    }
                }
                $result = if ($done) { 'Done' } else { 'Declined' }
                $detail = if ($action -eq 'SetDescription') { "Previous: $([string](Get-PropertyValue -InputObject $user -Name 'Description'))" } else { '' }
                $log.Add((ConvertTo-ActionLogEntry -Stage 'Disable' -SamAccountName $sam -Action $action -Target $target -Result $result -Detail $detail))
                if (-not $done -and $action -in @('ResetPassword', 'Disable')) { $failed = $true }
            } catch {
                $failed = $true
                $log.Add((ConvertTo-ActionLogEntry -Stage 'Disable' -SamAccountName $sam -Action $action -Target $target -Result 'Error' -Detail $_.Exception.Message))
            }
        }

        if ($Apply) {
            $status = $(if ($failed) { 'DisableIncomplete' } else { 'Disabled' })
            $existing = Find-TrackingEntry -Entries $Tracking.ToArray() -ObjectGuid $guid -SamAccountName $sam
            if ($null -ne $existing -and $existing.Status -eq 'DisableIncomplete') {
                # Retry of an unfinished disable: the retention clock starts now, when it completes.
                $existing.Groups = (@($existing.Groups -split ';' | Where-Object { $_ }) + $groups | Select-Object -Unique) -join ';'
                $existing.DisabledDate = ConvertTo-TrackingDate -Date $Now
                $existing.ScheduledDeletionDate = ConvertTo-TrackingDate -Date $Now.AddDays($RetentionDays)
                $existing.Status = $status
            } else {
                if ($null -ne $existing) {
                    # The account was restored and is offboarded again: close the old record so
                    # its date can never shorten the new retention period.
                    $existing.Status = 'Superseded'
                    $log.Add((ConvertTo-ActionLogEntry -Stage 'Disable' -SamAccountName $sam -Action 'Tracking' -Target $dn -Result 'Superseded' -Detail "Previous record dated $($existing.DisabledDate) closed; new retention period starts now"))
                }
                $Tracking.Add([pscustomobject][ordered]@{
                        SamAccountName        = $sam
                        ObjectGuid            = $guid
                        Name                  = [string](Get-PropertyValue -InputObject $user -Name 'Name')
                        Mail                  = [string](Get-PropertyValue -InputObject $user -Name 'Mail')
                        Title                 = [string](Get-PropertyValue -InputObject $user -Name 'Title')
                        OriginalDN            = $dn
                        Groups                = ($groups -join ';')
                        DisabledDate          = ConvertTo-TrackingDate -Date $Now
                        ScheduledDeletionDate = ConvertTo-TrackingDate -Date $Now.AddDays($RetentionDays)
                        DeletionDate          = ''
                        Status                = $status
                    })
            }
        }
        if ($guid) { $processedKeys.Add("guid:$guid") }
        $processedKeys.Add("sam:$sam")
        $processed.Add(('{0} - {1}' -f $sam, [string](Get-PropertyValue -InputObject $user -Name 'Name')))
    }

    [pscustomobject]@{ Log = $log.ToArray(); Processed = $processed.ToArray(); ProcessedKeys = $processedKeys.ToArray() }
}

function Remove-OffboardedUser {
    <#
    .SYNOPSIS
        Deletes one offboarded account. ConfirmImpact High: prompts unless -Confirm:$false.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$DistinguishedName,
        [Parameter(Mandatory)][string]$SamAccountName,
        [hashtable]$Connection = @{}
    )
    if (-not $PSCmdlet.ShouldProcess("$SamAccountName ($DistinguishedName)", 'Permanently delete user account')) {
        return $false
    }
    Remove-ADUser -Identity $DistinguishedName -Confirm:$false @Connection
    return $true
}

function Invoke-RetentionStage {
    <#
    .SYNOPSIS
        Stage 2: evaluates every account in the disabled-users OU against the tracking data.

    .DESCRIPTION
        Decisions are made for all accounts first. Accounts that stage 1 processed in this
        run (-SkipKey) are never deleted. If more accounts are due than -MaxAccounts, no
        account is deleted. With -Apply, open records whose account has left the
        disabled-users OU are closed as 'Restored'.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$DisabledOU,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Tracking,
        [Parameter(Mandatory)][datetime]$Now,
        [int]$RetentionDays = 30,
        [int]$WarningDays = 7,
        [int]$MaxAccounts = 25,
        [string[]]$SkipKey = @(),
        [switch]$Apply,
        [switch]$AllowDeletion,
        [hashtable]$Connection = @{},
        [System.Collections.Generic.List[object]]$Log
    )

    # Assign directly: an if-expression would enumerate (and empty) the shared list.
    $log = $Log
    if ($null -eq $log) { $log = New-Object -TypeName System.Collections.Generic.List[object] }
    $deleted = New-Object -TypeName System.Collections.Generic.List[string]
    $due = New-Object -TypeName System.Collections.Generic.List[string]
    $upcoming = New-Object -TypeName System.Collections.Generic.List[string]
    $users = @(Get-ADUser -Filter * -SearchBase $DisabledOU -SearchScope OneLevel -Properties @('SamAccountName', 'Name', 'Enabled', 'ObjectGuid', 'DistinguishedName') @Connection)
    Write-Verbose "Retention stage: $($users.Count) account(s) in the disabled-users OU."

    # Pass 1: decide for every account.
    $items = New-Object -TypeName System.Collections.Generic.List[object]
    $seenEntries = New-Object -TypeName System.Collections.Generic.List[object]
    foreach ($user in $users) {
        $sam = [string]$user.SamAccountName
        $guid = [string](Get-PropertyValue -InputObject $user -Name 'ObjectGuid')
        $entry = Find-TrackingEntry -Entries $Tracking.ToArray() -ObjectGuid $guid -SamAccountName $sam
        if ($null -ne $entry) { $seenEntries.Add($entry) }
        $touched = ($guid -and $SkipKey -contains "guid:$guid") -or ($SkipKey -contains "sam:$sam")
        $decision = if ($touched) {
            [pscustomobject]@{ Decision = 'DisabledThisRun'; DueDate = $null; DaysRemaining = $null }
        } else {
            Get-RetentionDecision -Entry $entry -AccountEnabled ((Get-PropertyValue -InputObject $user -Name 'Enabled') -eq $true) `
                -Now $Now -RetentionDays $RetentionDays -WarningDays $WarningDays
        }
        $items.Add([pscustomobject]@{
                User     = $user
                Sam      = $sam
                DN       = [string]$user.DistinguishedName
                Entry    = $entry
                Decision = $decision
                Label    = ('{0} - {1}' -f $sam, [string](Get-PropertyValue -InputObject $user -Name 'Name'))
            })
    }

    $dueCount = @($items | Where-Object { $_.Decision.Decision -eq 'Delete' }).Count
    $overThreshold = $Apply -and $AllowDeletion -and $dueCount -gt $MaxAccounts
    if ($overThreshold) {
        Write-Warning "$dueCount accounts are due for deletion, more than -MaxAccounts $MaxAccounts. No account will be deleted in this run."
    }

    # Pass 2: act.
    foreach ($item in $items) {
        $sam = $item.Sam
        $dn = $item.DN
        $decision = $item.Decision
        switch ($decision.Decision) {
            'Delete' {
                $due.Add($item.Label)
                if (-not $Apply) {
                    $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'Delete' -Target $dn -Result 'Preview' -Detail "Due $($decision.DueDate)"))
                } elseif (-not $AllowDeletion) {
                    $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'Delete' -Target $dn -Result 'NotAllowed' -Detail 'Past retention; rerun with -AllowDeletion to delete'))
                } elseif ($overThreshold) {
                    $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'Delete' -Target $dn -Result 'ThresholdExceeded' -Detail "$dueCount accounts due; limit is $MaxAccounts"))
                } else {
                    try {
                        if (Remove-OffboardedUser -DistinguishedName $dn -SamAccountName $sam -Connection $Connection) {
                            $item.Entry.DeletionDate = ConvertTo-TrackingDate -Date $Now
                            $item.Entry.Status = 'Deleted'
                            $deleted.Add($item.Label)
                            $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'Delete' -Target $dn -Result 'Done'))
                        } else {
                            $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'Delete' -Target $dn -Result 'Declined'))
                        }
                    } catch {
                        $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'Delete' -Target $dn -Result 'Error' -Detail $_.Exception.Message))
                    }
                }
            }
            'Upcoming' {
                $upcoming.Add(('{0} (due in {1} days)' -f $item.Label, $decision.DaysRemaining))
                $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'None' -Target $dn -Result 'Upcoming' -Detail "Due $($decision.DueDate)"))
            }
            'Retain' { Write-Verbose "$sam retained until $($decision.DueDate)." }
            'DisabledThisRun' { Write-Verbose "$sam was disabled in this run; retention starts now." }
            default {
                $reason = switch ($decision.Decision) {
                    'NoRecord' { 'No tracking record; never deleted automatically' }
                    'InvalidDate' { 'Tracking record has no readable DisabledDate; never deleted automatically' }
                    'ReEnabled' { 'Account is enabled again; never deleted automatically' }
                }
                Write-Warning "$sam skipped: $reason."
                $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $sam -Action 'None' -Target $dn -Result $decision.Decision -Detail $reason))
            }
        }
    }

    # Close open records whose account left the disabled-users OU (restored or moved by hand).
    if ($Apply) {
        foreach ($entry in @($Tracking.ToArray())) {
            if ($entry.Status -ne 'Disabled' -or -not [string]::IsNullOrWhiteSpace($entry.DeletionDate)) { continue }
            if ($seenEntries.Contains($entry)) { continue }
            if (($entry.ObjectGuid -and $SkipKey -contains "guid:$($entry.ObjectGuid)") -or $SkipKey -contains "sam:$($entry.SamAccountName)") { continue }
            $entry.Status = 'Restored'
            $log.Add((ConvertTo-ActionLogEntry -Stage 'Retention' -SamAccountName $entry.SamAccountName -Action 'Tracking' -Target $DisabledOU -Result 'Restored' -Detail 'Account no longer in the disabled-users OU; record closed'))
        }
    }

    [pscustomobject]@{ Log = $log.ToArray(); Deleted = $deleted.ToArray(); Due = $due.ToArray(); Upcoming = $upcoming.ToArray() }
}

function Format-OffboardingSummary {
    <#
    .SYNOPSIS
        Builds the plain-text summary used for the console and email.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$Mode, [string[]]$Disabled = @(), [string[]]$Deleted = @(), [string[]]$Due = @(), [string[]]$Upcoming = @())

    $lines = New-Object -TypeName System.Collections.Generic.List[string]
    $lines.Add("AD offboarding summary ($Mode)")
    $lines.Add('')
    $lines.Add("Accounts processed in offboarding OU: $($Disabled.Count)")
    foreach ($item in $Disabled) { $lines.Add("  $item") }
    $lines.Add("Accounts deleted: $($Deleted.Count)")
    foreach ($item in $Deleted) { $lines.Add("  $item") }
    $pending = @($Due | Where-Object { $Deleted -notcontains $_ })
    $lines.Add("Accounts past retention and not deleted: $($pending.Count)")
    foreach ($item in $pending) { $lines.Add("  $item") }
    $lines.Add("Accounts due for deletion soon: $($Upcoming.Count)")
    foreach ($item in $Upcoming) { $lines.Add("  $item") }
    return ($lines -join [Environment]::NewLine)
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    $tracking = $null
    $actionLog = New-Object -TypeName System.Collections.Generic.List[object]
    try {
        if ($SmtpServer -and (-not $MailFrom -or -not $MailTo)) {
            throw '-SmtpServer requires -MailFrom and -MailTo.'
        }
        Test-OffboardingScope -OffboardingOU $OffboardingOU -DisabledOU $DisabledOU
        if ($AllowDeletion -and -not $Apply) {
            Write-Warning '-AllowDeletion has no effect without -Apply. Running in preview mode.'
        }
        $connection = @{}
        if ($Server) { $connection['Server'] = $Server }
        if ($Credential) { $connection['Credential'] = $Credential }

        $now = Get-Date
        if ($Apply -and -not $LogPath) {
            $logDirectory = Split-Path -Path $TrackingCsvPath -Parent
            if (-not $logDirectory) { $logDirectory = (Get-Location).Path }
            $LogPath = Join-Path -Path $logDirectory -ChildPath ('offboarding-actions-{0}.csv' -f $now.ToString('yyyyMMdd-HHmmss'))
        }
        $tracking = Import-TrackingFile -Path $TrackingCsvPath
        $mode = if (-not $Apply) { 'PREVIEW - no changes made' } elseif ($AllowDeletion) { 'APPLY with deletion' } else { 'APPLY without deletion' }
        Write-Verbose "Mode: $mode"

        $disable = Invoke-DisableStage -OffboardingOU $OffboardingOU -DisabledOU $DisabledOU -Tracking $tracking -Now $now `
            -RetentionDays $RetentionDays -MaxAccounts $MaxAccounts -SkipPasswordReset:$SkipPasswordReset -Apply:$Apply `
            -Connection $connection -Log $actionLog
        $retention = Invoke-RetentionStage -DisabledOU $DisabledOU -Tracking $tracking -Now $now -RetentionDays $RetentionDays `
            -WarningDays $WarningDays -MaxAccounts $MaxAccounts -SkipKey $disable.ProcessedKeys -Apply:$Apply `
            -AllowDeletion:$AllowDeletion -Connection $connection -Log $actionLog

        $summary = Format-OffboardingSummary -Mode $mode -Disabled $disable.Processed -Deleted $retention.Deleted `
            -Due $retention.Due -Upcoming $retention.Upcoming
        Write-Information -MessageData $summary

        if ($SmtpServer -and $PSCmdlet.ShouldProcess(($MailTo -join ', '), 'Send offboarding summary email')) {
            Send-MailMessage -SmtpServer $SmtpServer -From $MailFrom -To $MailTo -Subject "AD offboarding summary ($mode)" -Body $summary
        }

        [pscustomobject]@{
            Mode      = $mode
            Summary   = $summary
            Processed = $disable.Processed
            Deleted   = $retention.Deleted
            Due       = $retention.Due
            Upcoming  = $retention.Upcoming
            Actions   = $actionLog.ToArray()
        }
    } catch {
        throw "Invoke-ADUserOffboarding failed: $($_.Exception.Message)"
    } finally {
        # Record whatever happened, even if a stage failed part-way.
        if ($Apply -and $null -ne $tracking) {
            Export-TrackingFile -Path $TrackingCsvPath -Entries $tracking.ToArray()
        }
        if ($LogPath -and $actionLog.Count -gt 0) {
            $actionLog | Export-Csv -LiteralPath $LogPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
            Write-Verbose "Action log: $LogPath"
        }
    }
}
