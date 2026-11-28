#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Explains why user accounts are (or were) protected by AdminSDHolder/SDProp.

.DESCRIPTION
    Read-only diagnostics for accounts that keep getting adminCount=1 and inheritance
    disabled, or that still carry those settings after leaving privileged groups.

    For each user the script reports:
      - adminCount and whether ACL inheritance is disabled;
      - the protected groups the user is effectively a member of, based on the tokenGroups
        attribute (which includes membership through the user's primary group);
      - protected groups that appear in tokenGroups but not in a normal nested-membership
        search (LDAP_MATCHING_RULE_IN_CHAIN), which points at membership inherited through
        the primary group, for example 'Domain Users' nested in a protected group;
      - a classification:
          Protected           adminCount=1 and a protected membership exists (SDProp will
                              keep re-applying the AdminSDHolder ACL)
          OrphanedAdminCount  adminCount=1 but no protected membership remains; SDProp no
                              longer touches the account, so adminCount and the disabled
                              inheritance stay until someone clears them
          PendingSDProp       protected membership but adminCount not yet set
          NotProtected        neither

    The protected group list is built from well-known SIDs and RIDs (domain and forest root)
    and honours the dSHeuristics exclusion mask (dwAdminSDExMask), which can remove Account,
    Server, Print and Backup Operators from protection.

    With -CompareWith, the script instead lists the token groups that every -Identity
    account has and none of the -CompareWith accounts have. Use it to compare affected users
    with similar users that are not affected.

    The script does not change anything. Clearing adminCount or re-enabling inheritance is a
    deliberate manual step and should only be done for OrphanedAdminCount accounts.

.PARAMETER Identity
    sAMAccountNames to examine. Default: every user with adminCount=1.

.PARAMETER CompareWith
    Reference sAMAccountNames for the token-group comparison. Requires -Identity.

.PARAMETER Server
    Domain controller to query. Default: the PDC emulator, which runs SDProp.

.PARAMETER Credential
    Optional credential.

.PARAMETER OutputPath
    Optional CSV path for the results.

.EXAMPLE
    .\Get-ADProtectedAccountReport.ps1 | Where-Object Classification -eq 'OrphanedAdminCount'

    Lists accounts that keep adminCount=1 without any protected membership.

.EXAMPLE
    .\Get-ADProtectedAccountReport.ps1 -Identity alex.example

    Shows why one account is protected, including memberships through the primary group.

.EXAMPLE
    .\Get-ADProtectedAccountReport.ps1 -Identity alex.example, sam.test -CompareWith jordan.sample

    Lists groups shared by the affected accounts that the reference account does not have.

.NOTES
    Requires read access to user and group objects, the configuration partition and the
    nTSecurityDescriptor attribute.
#>
[CmdletBinding(DefaultParameterSetName = 'Report')]
param(
    [Parameter(ParameterSetName = 'Report')]
    [Parameter(Mandatory, ParameterSetName = 'Compare')]
    [ValidateNotNullOrEmpty()]
    [string[]]$Identity,

    [Parameter(Mandatory, ParameterSetName = 'Compare')]
    [ValidateNotNullOrEmpty()]
    [string[]]$CompareWith,

    [string]$Server,

    [pscredential]$Credential,

    [string]$OutputPath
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

function ConvertTo-SidString {
    <#
    .SYNOPSIS
        Converts a SecurityIdentifier (or string) to its string form.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Sid)
    if ($null -eq $Sid) { return $null }
    $value = Get-PropertyValue -InputObject $Sid -Name 'Value'
    if ($value) { return [string]$value }
    return [string]$Sid
}

function Get-AdminSDExMask {
    <#
    .SYNOPSIS
        Returns the dwAdminSDExMask value (16th character of dSHeuristics, hex), or 0.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()][AllowEmptyString()][string]$DsHeuristics)
    if ([string]::IsNullOrEmpty($DsHeuristics) -or $DsHeuristics.Length -lt 16) { return 0 }
    $character = [string]$DsHeuristics[15]
    $value = 0
    if ([int]::TryParse($character, [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$value)) {
        return $value
    }
    return 0
}

function Get-ProtectedGroupSid {
    <#
    .SYNOPSIS
        Builds the list of protected group SIDs for a domain, minus any dSHeuristics exclusions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DomainSid,
        [Parameter(Mandatory)][string]$RootDomainSid,
        [int]$ExclusionMask = 0
    )

    $groups = @(
        [pscustomobject]@{ Sid = 'S-1-5-32-544'; Name = 'Administrators'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = 'S-1-5-32-548'; Name = 'Account Operators'; ExcludeBit = 1 }
        [pscustomobject]@{ Sid = 'S-1-5-32-549'; Name = 'Server Operators'; ExcludeBit = 2 }
        [pscustomobject]@{ Sid = 'S-1-5-32-550'; Name = 'Print Operators'; ExcludeBit = 4 }
        [pscustomobject]@{ Sid = 'S-1-5-32-551'; Name = 'Backup Operators'; ExcludeBit = 8 }
        [pscustomobject]@{ Sid = 'S-1-5-32-552'; Name = 'Replicator'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = "$DomainSid-512"; Name = 'Domain Admins'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = "$DomainSid-516"; Name = 'Domain Controllers'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = "$DomainSid-521"; Name = 'Read-only Domain Controllers'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = "$DomainSid-526"; Name = 'Key Admins'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = "$RootDomainSid-518"; Name = 'Schema Admins'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = "$RootDomainSid-519"; Name = 'Enterprise Admins'; ExcludeBit = 0 }
        [pscustomobject]@{ Sid = "$RootDomainSid-527"; Name = 'Enterprise Key Admins'; ExcludeBit = 0 }
    )
    foreach ($group in $groups) {
        if ($group.ExcludeBit -ne 0 -and ($ExclusionMask -band $group.ExcludeBit)) { continue }
        [pscustomobject]@{ Sid = $group.Sid; Name = $group.Name }
    }
}

function Get-ProtectedAccountClassification {
    <#
    .SYNOPSIS
        Classifies an account from its adminCount and protected memberships.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $AdminCount, [int]$ProtectedMembershipCount = 0, [bool]$IsProtectedAccount = $false)
    $flagged = ($null -ne $AdminCount -and [int]$AdminCount -eq 1)
    $member = ($ProtectedMembershipCount -gt 0 -or $IsProtectedAccount)
    if ($flagged -and $member) { return 'Protected' }
    if ($flagged) { return 'OrphanedAdminCount' }
    if ($member) { return 'PendingSDProp' }
    return 'NotProtected'
}

function Get-UserTokenGroupSid {
    <#
    .SYNOPSIS
        Returns the SIDs in a user's tokenGroups attribute.

    .DESCRIPTION
        tokenGroups is a constructed attribute and is only returned by a base-scope search,
        so the user is read by distinguished name.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$DistinguishedName, [hashtable]$Connection = @{})
    $user = Get-ADUser -Identity $DistinguishedName -Properties tokenGroups @Connection
    return @(@(Get-PropertyValue -InputObject $user -Name 'tokenGroups') | ForEach-Object { ConvertTo-SidString $_ } | Where-Object { $_ })
}

function Get-UserInChainGroupSid {
    <#
    .SYNOPSIS
        Returns SIDs of groups that contain the user through direct or nested membership
        (LDAP_MATCHING_RULE_IN_CHAIN). Does not follow the primary group.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$DistinguishedName, [hashtable]$Connection = @{})
    $escaped = $DistinguishedName -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a'
    $groups = @(Get-ADGroup -LDAPFilter "(member:1.2.840.113556.1.4.1941:=$escaped)" -Properties objectSid @Connection)
    return @($groups | ForEach-Object { ConvertTo-SidString (Get-PropertyValue -InputObject $_ -Name 'objectSid') } | Where-Object { $_ })
}

function Get-ProtectedAccountRecord {
    <#
    .SYNOPSIS
        Builds the diagnostic record for one user.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $User,
        [Parameter(Mandatory)][object[]]$ProtectedGroup,
        [hashtable]$Connection = @{}
    )

    $dn = [string]$User.DistinguishedName
    $token = @(Get-UserTokenGroupSid -DistinguishedName $dn -Connection $Connection)
    $chain = @(Get-UserInChainGroupSid -DistinguishedName $dn -Connection $Connection)
    $viaToken = @($ProtectedGroup | Where-Object { $token -contains $_.Sid })
    $viaPrimaryOnly = @($viaToken | Where-Object { $chain -notcontains $_.Sid })

    $sid = ConvertTo-SidString (Get-PropertyValue -InputObject $User -Name 'SID')
    $isBuiltInProtected = ($sid -match '-(500|502)$')
    $adminCount = Get-PropertyValue -InputObject $User -Name 'adminCount'
    $descriptor = Get-PropertyValue -InputObject $User -Name 'nTSecurityDescriptor'
    $inheritanceDisabled = [bool](Get-PropertyValue -InputObject $descriptor -Name 'AreAccessRulesProtected')
    $classification = Get-ProtectedAccountClassification -AdminCount $adminCount -ProtectedMembershipCount $viaToken.Count -IsProtectedAccount $isBuiltInProtected

    $notes = New-Object -TypeName System.Collections.Generic.List[string]
    if ($isBuiltInProtected) { $notes.Add('Built-in Administrator or krbtgt account; always protected') }
    if ($viaPrimaryOnly.Count -gt 0) { $notes.Add('Protected membership only visible through tokenGroups; check groups nested via the primary group') }
    if ($classification -eq 'OrphanedAdminCount' -and $inheritanceDisabled) { $notes.Add('Inheritance still disabled; consider clearing adminCount and re-enabling inheritance after review') }
    if ($classification -eq 'Protected' -and -not $inheritanceDisabled) { $notes.Add('Inheritance enabled now; SDProp will disable it on its next run') }

    [pscustomobject]@{
        SamAccountName        = [string]$User.SamAccountName
        Classification        = $classification
        AdminCount            = $adminCount
        InheritanceDisabled   = $inheritanceDisabled
        PrimaryGroupId        = Get-PropertyValue -InputObject $User -Name 'primaryGroupID'
        ProtectedGroups       = (($viaToken | ForEach-Object { $_.Name }) -join '; ')
        ViaPrimaryGroupOnly   = (($viaPrimaryOnly | ForEach-Object { $_.Name }) -join '; ')
        Notes                 = ($notes -join '; ')
        DistinguishedName     = $dn
    }
}

function Compare-TokenGroup {
    <#
    .SYNOPSIS
        Returns SIDs present in every affected account's token and in no reference account's token.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)][hashtable]$Affected,
        [Parameter(Mandatory)][hashtable]$Reference
    )
    if ($Affected.Count -eq 0) { return @() }
    $common = @()
    $first = $true
    foreach ($key in $Affected.Keys) {
        $set = @($Affected[$key] | Sort-Object -Unique)
        if ($first) {
            $common = $set
            $first = $false
        } else {
            $common = @($common | Where-Object { $set -contains $_ })
        }
    }
    $excluded = @($Reference.Values | ForEach-Object { $_ } | Sort-Object -Unique)
    return @($common | Where-Object { $excluded -notcontains $_ })
}

function Resolve-SidName {
    <#
    .SYNOPSIS
        Resolves a group SID to a name and adminCount; returns placeholders when unresolvable.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Sid, [object[]]$ProtectedGroup = @(), [hashtable]$Connection = @{})
    $known = @($ProtectedGroup | Where-Object { $_.Sid -eq $Sid })
    try {
        $group = Get-ADGroup -Identity $Sid -Properties adminCount @Connection
        [pscustomobject]@{
            Sid = $Sid; Name = [string]$group.Name; AdminCount = Get-PropertyValue -InputObject $group -Name 'adminCount'
            IsProtectedGroup = ($known.Count -gt 0); DistinguishedName = [string]$group.DistinguishedName
        }
    } catch {
        [pscustomobject]@{
            Sid = $Sid; Name = $(if ($known.Count) { $known[0].Name } else { '(unresolved)' }); AdminCount = $null
            IsProtectedGroup = ($known.Count -gt 0); DistinguishedName = ''
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try {
        $connection = @{}
        if ($Credential) { $connection['Credential'] = $Credential }
        $domain = Get-ADDomain @connection
        if (-not $Server) { $Server = $domain.PDCEmulator }
        $connection['Server'] = $Server
        Write-Verbose "Querying $Server."

        $forest = Get-ADForest @connection
        $rootParams = @{ Server = $forest.RootDomain }
        if ($Credential) { $rootParams['Credential'] = $Credential }
        $rootSid = ConvertTo-SidString (Get-ADDomain -Identity $forest.RootDomain @rootParams).DomainSID
        $configNc = (Get-ADRootDSE @connection).configurationNamingContext
        $directoryService = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$configNc" -Properties dSHeuristics @connection
        $mask = Get-AdminSDExMask -DsHeuristics ([string](Get-PropertyValue -InputObject $directoryService -Name 'dSHeuristics'))
        if ($mask -ne 0) { Write-Verbose "dSHeuristics excludes operator groups from protection (mask $mask)." }
        $protected = @(Get-ProtectedGroupSid -DomainSid (ConvertTo-SidString $domain.DomainSID) -RootDomainSid $rootSid -ExclusionMask $mask)

        $properties = @('SamAccountName', 'DistinguishedName', 'adminCount', 'primaryGroupID', 'nTSecurityDescriptor', 'SID')
        $resolveUser = {
            param([string]$Name)
            $found = @(Get-ADUser -Filter ("SamAccountName -eq '{0}'" -f ($Name -replace "'", "''")) -Properties $properties @connection)
            if ($found.Count -ne 1) { throw "User '$Name' not found." }
            $found[0]
        }

        if ($PSCmdlet.ParameterSetName -eq 'Compare') {
            $affected = @{}
            foreach ($name in $Identity) { $affected[$name] = Get-UserTokenGroupSid -DistinguishedName (& $resolveUser $name).DistinguishedName -Connection $connection }
            $reference = @{}
            foreach ($name in $CompareWith) { $reference[$name] = Get-UserTokenGroupSid -DistinguishedName (& $resolveUser $name).DistinguishedName -Connection $connection }
            $results = @(Compare-TokenGroup -Affected $affected -Reference $reference | ForEach-Object { Resolve-SidName -Sid $_ -ProtectedGroup $protected -Connection $connection })
        } else {
            $users = if ($Identity) {
                @($Identity | ForEach-Object { & $resolveUser $_ })
            } else {
                @(Get-ADUser -LDAPFilter '(adminCount=1)' -Properties $properties @connection)
            }
            $results = @($users | ForEach-Object { Get-ProtectedAccountRecord -User $_ -ProtectedGroup $protected -Connection $connection })
        }

        if ($OutputPath) {
            $results | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
            Write-Verbose "Results written to $OutputPath."
        }
        $results
    } catch {
        throw "Get-ADProtectedAccountReport failed: $($_.Exception.Message)"
    }
}
