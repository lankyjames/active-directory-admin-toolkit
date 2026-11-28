#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Reports which patching groups each computer in an OU subtree belongs to.

.DESCRIPTION
    Read-only. Lists every computer object under -SearchBase (including child OUs) and the
    groups whose names match -GroupNamePattern. Each computer gets a status so gaps and
    conflicts stand out:
      OK                   exactly one matching group
      NoPatchGroup         no matching group
      MultiplePatchGroups  more than one matching group

    Group names are resolved once per distinct group and cached, so large OUs do not cause
    one directory lookup per computer per group. With -Recursive, nested membership is
    evaluated with the LDAP_MATCHING_RULE_IN_CHAIN rule.

.PARAMETER SearchBase
    Distinguished name of the OU to report on (subtree).

.PARAMETER GroupNamePattern
    Regular expression that identifies patching groups by name,
    for example '^[^-]+-PATCH-(STANDARD|MANUAL)$' or '(?i)^wsus-'.

.PARAMETER Recursive
    Include groups the computer belongs to through nested groups.

.PARAMETER IncludeDisabled
    Include disabled computer accounts. Default: enabled only.

.PARAMETER Server
    Optional domain controller.

.PARAMETER Credential
    Optional credential.

.PARAMETER OutputPath
    Optional CSV path for the report.

.EXAMPLE
    .\Get-ADComputerPatchGroupReport.ps1 -SearchBase 'OU=Servers,DC=corp,DC=example,DC=com' -GroupNamePattern '^[^-]+-PATCH-(STANDARD|MANUAL)$' -OutputPath .\patch-groups.csv

.EXAMPLE
    .\Get-ADComputerPatchGroupReport.ps1 -SearchBase 'OU=Servers,DC=corp,DC=example,DC=com' -GroupNamePattern '(?i)patch' | Where-Object Status -ne 'OK'

    Shows only servers with no patching group or with conflicting groups.

.NOTES
    Requires read access to computer and group objects.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^(OU|CN)=.+,DC=.+')]
    [string]$SearchBase,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$GroupNamePattern,

    [switch]$Recursive,

    [switch]$IncludeDisabled,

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

function Resolve-GroupName {
    <#
    .SYNOPSIS
        Returns a group's name from its DN, using and filling a cache.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$DistinguishedName,
        [Parameter(Mandatory)][hashtable]$Cache,
        [hashtable]$Connection = @{}
    )
    if ($Cache.ContainsKey($DistinguishedName)) { return $Cache[$DistinguishedName] }
    $name = $null
    try {
        $name = [string](Get-ADGroup -Identity $DistinguishedName @Connection).Name
    } catch {
        Write-Verbose "Could not resolve group '$DistinguishedName': $($_.Exception.Message)"
    }
    $Cache[$DistinguishedName] = $name
    return $name
}

function Get-PatchGroupStatus {
    <#
    .SYNOPSIS
        Classifies a computer by its number of matching groups.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string[]]$GroupName = @())
    $count = @($GroupName | Where-Object { $_ }).Count
    if ($count -eq 0) { return 'NoPatchGroup' }
    if ($count -eq 1) { return 'OK' }
    return 'MultiplePatchGroups'
}

function Get-PatchGroupReport {
    <#
    .SYNOPSIS
        Builds the report rows.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SearchBase,
        [Parameter(Mandatory)][string]$GroupNamePattern,
        [switch]$Recursive,
        [switch]$IncludeDisabled,
        [hashtable]$Connection = @{}
    )

    # Fail early on an invalid pattern rather than once per group.
    $null = [regex]::new($GroupNamePattern)
    $cache = @{}
    $computers = @(Get-ADComputer -SearchBase $SearchBase -SearchScope Subtree -Filter * `
            -Properties @('Name', 'MemberOf', 'Enabled', 'OperatingSystem', 'DistinguishedName') @Connection |
            Sort-Object -Property Name)

    foreach ($computer in $computers) {
        if (-not $IncludeDisabled -and (Get-PropertyValue -InputObject $computer -Name 'Enabled') -eq $false) { continue }

        $names = New-Object -TypeName System.Collections.Generic.List[string]
        if ($Recursive) {
            $filter = '(member:1.2.840.113556.1.4.1941:={0})' -f ($computer.DistinguishedName -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a')
            foreach ($group in @(Get-ADGroup -LDAPFilter $filter @Connection)) { $names.Add([string]$group.Name) }
        } else {
            foreach ($dn in @(Get-PropertyValue -InputObject $computer -Name 'MemberOf')) {
                if ([string]::IsNullOrWhiteSpace([string]$dn)) { continue }
                $name = Resolve-GroupName -DistinguishedName ([string]$dn) -Cache $cache -Connection $Connection
                if ($name) { $names.Add($name) }
            }
        }
        $matching = @($names | Where-Object { $_ -match $GroupNamePattern } | Sort-Object -Unique)

        [pscustomobject]@{
            ComputerName      = [string]$computer.Name
            Enabled           = Get-PropertyValue -InputObject $computer -Name 'Enabled'
            OperatingSystem   = [string](Get-PropertyValue -InputObject $computer -Name 'OperatingSystem')
            PatchGroups       = ($matching -join '; ')
            PatchGroupCount   = $matching.Count
            Status            = Get-PatchGroupStatus -GroupName $matching
            DistinguishedName = [string]$computer.DistinguishedName
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try {
        $connection = @{}
        if ($Server) { $connection['Server'] = $Server }
        if ($Credential) { $connection['Credential'] = $Credential }
        $report = @(Get-PatchGroupReport -SearchBase $SearchBase -GroupNamePattern $GroupNamePattern -Recursive:$Recursive `
                -IncludeDisabled:$IncludeDisabled -Connection $connection)
        if ($OutputPath) {
            $report | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
            Write-Verbose "Report written to $OutputPath ($($report.Count) rows)."
        }
        $report
    } catch {
        throw "Get-ADComputerPatchGroupReport failed: $($_.Exception.Message)"
    }
}
