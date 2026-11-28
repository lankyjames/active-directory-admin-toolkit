#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Forces a password change at next logon for users from a CSV or an OU.

.DESCRIPTION
    For each targeted user, the script clears the two settings that block a forced change
    ('User cannot change password' and 'Password never expires'), then sets 'User must
    change password at next logon', and reads the account back to verify the result.

    SAFETY: Preview is the default. The script lists the planned changes and changes nothing.
    Add -Apply to make the changes; each change goes through ShouldProcess, so -WhatIf and
    -Confirm work. Disabled accounts are skipped unless -IncludeDisabled is given.
    Accounts protected by AdminSDHolder (adminCount = 1) are flagged, because SDProp can
    restore the 'cannot change password' permission on them.

    All reads and writes go to one domain controller (the PDC emulator unless -Server is
    given), so the verification does not read stale values from a DC that has not yet
    received the change.

.PARAMETER CsvPath
    CSV with one sAMAccountName per row. Blank rows and duplicates are ignored.

.PARAMETER Column
    CSV column that holds the sAMAccountName. Default 'SamAccountName'.

.PARAMETER SearchBase
    Distinguished name of an OU whose users (subtree) are targeted.

.PARAMETER IncludeDisabled
    Also process disabled accounts.

.PARAMETER Server
    Domain controller for all reads and writes. Default: the PDC emulator.

.PARAMETER Credential
    Optional credential for AD operations.

.PARAMETER ResultPath
    Optional CSV path for the per-user results.

.PARAMETER Apply
    Make the changes. Without it, the script only previews.

.EXAMPLE
    .\Set-ADUserPasswordChangeRequired.ps1 -CsvPath .\examples\password-change-users.example.csv

    Preview: shows which flags would change for each user.

.EXAMPLE
    .\Set-ADUserPasswordChangeRequired.ps1 -SearchBase 'OU=Staff,DC=corp,DC=example,DC=com' -Apply -ResultPath .\results.csv

    Applies to every enabled user in the OU and writes a verification report.

.NOTES
    Exclude service, shared and application accounts from the target list; forcing a change
    on them breaks whatever uses them. Requires rights to reset password flags and to modify
    the DACL (for 'User cannot change password').
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Csv')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Csv')]
    [ValidateNotNullOrEmpty()]
    [string]$CsvPath,

    [Parameter(ParameterSetName = 'Csv')]
    [ValidateNotNullOrEmpty()]
    [string]$Column = 'SamAccountName',

    [Parameter(Mandatory, ParameterSetName = 'OU')]
    [ValidatePattern('^(OU|CN)=.+,DC=.+')]
    [string]$SearchBase,

    [switch]$IncludeDisabled,

    [string]$Server,

    [pscredential]$Credential,

    [string]$ResultPath,

    [switch]$Apply
)

Set-StrictMode -Version Latest

$script:PasswordProperties = @('SamAccountName', 'Enabled', 'CannotChangePassword', 'PasswordNeverExpires', 'pwdLastSet', 'adminCount', 'DistinguishedName')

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

function Read-TargetCsv {
    <#
    .SYNOPSIS
        Reads and validates the target CSV. Returns unique, trimmed sAMAccountNames.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$Path, [string]$Column = 'SamAccountName')

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "CSV file not found: $Path" }
    $rows = @(Import-Csv -LiteralPath $Path)
    if ($rows.Count -eq 0) {
        throw "The CSV has no data rows (only a header, or empty): $Path"
    }
    $header = @($rows[0].PSObject.Properties.Name | ForEach-Object { $_.Trim().TrimStart([char]0xFEFF) })
    $position = [array]::IndexOf([string[]]($header | ForEach-Object { $_.ToLowerInvariant() }), $Column.ToLowerInvariant())
    if ($position -lt 0) {
        throw "The CSV does not contain a '$Column' column. Found: $($header -join ', ')"
    }
    # Use the raw header name so a byte-order mark or stray spaces do not break the lookup.
    $actual = @($rows[0].PSObject.Properties.Name)[$position]
    $names = New-Object -TypeName System.Collections.Generic.List[string]
    foreach ($row in $rows) {
        $value = [string](Get-PropertyValue -InputObject $row -Name $actual)
        $value = $value.Trim()
        if ($value -and -not ($names -contains $value)) { $names.Add($value) }
    }
    if ($names.Count -eq 0) { throw "The '$Column' column is empty in: $Path" }
    return $names.ToArray()
}

function Test-MustChangePassword {
    <#
    .SYNOPSIS
        True when 'must change password at next logon' is in effect (pwdLastSet = 0).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $User)
    $value = Get-PropertyValue -InputObject $User -Name 'pwdLastSet'
    return ($null -ne $value -and [int64]$value -eq 0)
}

function Get-PasswordChangePlan {
    <#
    .SYNOPSIS
        Decides which changes one user needs.

    .OUTPUTS
        Object with Steps (ClearCannotChangePassword, ClearPasswordNeverExpires,
        SetChangePasswordAtLogon), Skip reason and Notes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $User, [switch]$IncludeDisabled)

    $steps = New-Object -TypeName System.Collections.Generic.List[string]
    $notes = New-Object -TypeName System.Collections.Generic.List[string]
    $skip = ''
    if ((Get-PropertyValue -InputObject $User -Name 'Enabled') -ne $true -and -not $IncludeDisabled) {
        $skip = 'Disabled'
    } else {
        if ((Get-PropertyValue -InputObject $User -Name 'CannotChangePassword') -eq $true) { $steps.Add('ClearCannotChangePassword') }
        if ((Get-PropertyValue -InputObject $User -Name 'PasswordNeverExpires') -eq $true) { $steps.Add('ClearPasswordNeverExpires') }
        if (-not (Test-MustChangePassword -User $User)) { $steps.Add('SetChangePasswordAtLogon') }
        if ($steps.Count -eq 0) { $skip = 'AlreadyCompliant' }
    }
    if ((Get-PropertyValue -InputObject $User -Name 'adminCount') -eq 1) {
        $notes.Add('Protected account (adminCount=1): SDProp may restore the cannot-change-password ACE')
    }
    [pscustomobject]@{ Steps = $steps.ToArray(); Skip = $skip; Notes = ($notes -join '; ') }
}

function Set-PasswordChangeRequirement {
    <#
    .SYNOPSIS
        Applies the planned steps to one user through ShouldProcess.

    .DESCRIPTION
        The blocking flags are cleared before 'change at next logon' is set, because AD
        rejects that setting while 'password never expires' is on.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$DistinguishedName,
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string[]]$Steps,
        [hashtable]$Connection = @{}
    )

    if (-not $PSCmdlet.ShouldProcess($SamAccountName, "Require password change ($($Steps -join ', '))")) { return $false }
    $clear = @{}
    if ($Steps -contains 'ClearCannotChangePassword') { $clear['CannotChangePassword'] = $false }
    if ($Steps -contains 'ClearPasswordNeverExpires') { $clear['PasswordNeverExpires'] = $false }
    if ($clear.Count -gt 0) {
        Set-ADUser -Identity $DistinguishedName @clear @Connection
    }
    if ($Steps -contains 'SetChangePasswordAtLogon') {
        Set-ADUser -Identity $DistinguishedName -ChangePasswordAtLogon $true @Connection
    }
    return $true
}

function Invoke-PasswordChangeRequirement {
    <#
    .SYNOPSIS
        Plans, applies (with -Apply) and verifies the change for each user.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Users,
        [string[]]$NotFound = @(),
        [switch]$IncludeDisabled,
        [switch]$Apply,
        [hashtable]$Connection = @{}
    )

    foreach ($name in $NotFound) {
        [pscustomobject]@{
            SamAccountName = $name; Status = 'NotFound'; PlannedSteps = ''; CannotChangePassword = $null
            PasswordNeverExpires = $null; MustChangePassword = $null; Verified = $false; Notes = 'No such account'
        }
    }

    foreach ($user in $Users) {
        $sam = [string]$user.SamAccountName
        $dn = [string]$user.DistinguishedName
        $plan = Get-PasswordChangePlan -User $user -IncludeDisabled:$IncludeDisabled
        $status = ''
        $notes = $plan.Notes
        $final = $user
        if ($plan.Skip) {
            $status = $plan.Skip
        } elseif (-not $Apply) {
            $status = 'Preview'
        } else {
            try {
                if (Set-PasswordChangeRequirement -DistinguishedName $dn -SamAccountName $sam -Steps $plan.Steps -Connection $Connection) {
                    $final = Get-ADUser -Identity $dn -Properties $script:PasswordProperties @Connection
                    $status = 'Applied'
                } else {
                    $status = 'Declined'
                }
            } catch {
                $status = 'Error'
                $notes = (@($notes, $_.Exception.Message) | Where-Object { $_ }) -join '; '
            }
        }
        $cannot = Get-PropertyValue -InputObject $final -Name 'CannotChangePassword'
        $never = Get-PropertyValue -InputObject $final -Name 'PasswordNeverExpires'
        $must = Test-MustChangePassword -User $final
        $verified = ($cannot -ne $true) -and ($never -ne $true) -and $must
        if ($status -eq 'Applied' -and -not $verified) {
            $status = 'VerifyFailed'
            $notes = (@($notes, 'Read-back does not show the expected flags; check permissions or a process that reapplies them') | Where-Object { $_ }) -join '; '
        }
        [pscustomobject]@{
            SamAccountName       = $sam
            Status               = $status
            PlannedSteps         = ($plan.Steps -join ', ')
            CannotChangePassword = $cannot
            PasswordNeverExpires = $never
            MustChangePassword   = $must
            Verified             = $verified
            Notes                = $notes
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try {
        $connection = @{}
        if ($Credential) { $connection['Credential'] = $Credential }
        if (-not $Server) {
            $Server = (Get-ADDomain @connection).PDCEmulator
            Write-Verbose "Using PDC emulator $Server for reads and writes."
        }
        $connection['Server'] = $Server

        $users = New-Object -TypeName System.Collections.Generic.List[object]
        $notFound = New-Object -TypeName System.Collections.Generic.List[string]
        if ($PSCmdlet.ParameterSetName -eq 'Csv') {
            foreach ($name in (Read-TargetCsv -Path $CsvPath -Column $Column)) {
                $filter = "SamAccountName -eq '{0}'" -f ($name -replace "'", "''")
                $found = @(Get-ADUser -Filter $filter -Properties $script:PasswordProperties @connection)
                if ($found.Count -eq 1) { $users.Add($found[0]) } else { $notFound.Add($name) }
            }
        } else {
            foreach ($user in @(Get-ADUser -Filter * -SearchBase $SearchBase -SearchScope Subtree -Properties $script:PasswordProperties @connection)) {
                $users.Add($user)
            }
        }
        Write-Verbose "Targets: $($users.Count) found, $($notFound.Count) not found."
        if (-not $Apply) { Write-Verbose 'Preview mode: no changes will be made. Add -Apply to make changes.' }

        $results = @(Invoke-PasswordChangeRequirement -Users $users.ToArray() -NotFound $notFound.ToArray() `
                -IncludeDisabled:$IncludeDisabled -Apply:$Apply -Connection $connection)
        if ($ResultPath) {
            $results | Export-Csv -LiteralPath $ResultPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
            Write-Verbose "Results: $ResultPath"
        }
        $results
    } catch {
        throw "Set-ADUserPasswordChangeRequired failed: $($_.Exception.Message)"
    }
}
