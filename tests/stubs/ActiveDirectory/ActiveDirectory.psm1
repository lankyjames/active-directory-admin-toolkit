<#
.SYNOPSIS
    Test-only stand-in for the ActiveDirectory module.

.DESCRIPTION
    The real ActiveDirectory module is not available in the isolated test container or
    on CI runners. This stub exports functions with the same names and the parameters the
    toolkit uses, so that '#Requires -Modules ActiveDirectory' is satisfied and Pester can
    Mock each command. Every stub throws when it is called without a Mock, so a test can
    never silently reach a real directory or pass by accident.

.NOTES
    Never install this module outside the test suite.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Stub signatures exist only so Pester can mock and filter on parameters.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'Stubs never change state; they throw when not mocked.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '',
    Justification = 'Stubs declare SupportsShouldProcess only to mirror the real cmdlet signatures.')]
param()

function Get-StubError {
    param([string]$Name)
    "Stub '$Name' was called without a Pester Mock."
}

function Get-ADUser {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)] $Identity,
        [string]$Filter,
        [string]$LDAPFilter,
        [string[]]$Properties,
        [string]$SearchBase,
        [string]$SearchScope,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Get-ADUser')
}

function Set-ADUser {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)] $Identity,
        [hashtable]$Replace,
        [string[]]$Clear,
        $Manager,
        [string]$Description,
        [Nullable[bool]]$CannotChangePassword,
        [Nullable[bool]]$PasswordNeverExpires,
        [Nullable[bool]]$ChangePasswordAtLogon,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Set-ADUser')
}

function Get-ADComputer {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)] $Identity,
        [string]$Filter,
        [string]$LDAPFilter,
        [string[]]$Properties,
        [string]$SearchBase,
        [string]$SearchScope,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Get-ADComputer')
}

function Get-ADGroup {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)] $Identity,
        [string]$Filter,
        [string]$LDAPFilter,
        [string[]]$Properties,
        [string]$SearchBase,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Get-ADGroup')
}

function Get-ADObject {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)] $Identity,
        [string]$Filter,
        [string]$LDAPFilter,
        [string[]]$Properties,
        [string]$SearchBase,
        [string]$SearchScope,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Get-ADObject')
}

function Get-ADDomain {
    [CmdletBinding()]
    param([Parameter(Position = 0)] $Identity, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Get-ADDomain')
}

function Get-ADForest {
    [CmdletBinding()]
    param([Parameter(Position = 0)] $Identity, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Get-ADForest')
}

function Get-ADDomainController {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)] $Identity,
        [string]$Filter,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Get-ADDomainController')
}

function Get-ADRootDSE {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Get-ADRootDSE')
}

function Get-ADReplicationSite {
    [CmdletBinding()]
    param([string]$Filter, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Get-ADReplicationSite')
}

function Get-ADReplicationSubnet {
    [CmdletBinding()]
    param([string]$Filter, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Get-ADReplicationSubnet')
}

function Get-ADReplicationSiteLink {
    [CmdletBinding()]
    param([string]$Filter, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Get-ADReplicationSiteLink')
}

function Get-ADReplicationConnection {
    [CmdletBinding()]
    param([string]$Filter, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Get-ADReplicationConnection')
}

function Set-ADAccountPassword {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)] $Identity,
        [securestring]$NewPassword,
        [switch]$Reset,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Set-ADAccountPassword')
}

function Disable-ADAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Position = 0)] $Identity, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Disable-ADAccount')
}

function Remove-ADGroupMember {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)] $Identity,
        $Members,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Remove-ADGroupMember')
}

function Move-ADObject {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)] $Identity,
        [string]$TargetPath,
        [string]$Server,
        [pscredential]$Credential
    )
    throw (Get-StubError 'Move-ADObject')
}

function Remove-ADUser {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Position = 0)] $Identity, [string]$Server, [pscredential]$Credential)
    throw (Get-StubError 'Remove-ADUser')
}

Export-ModuleMember -Function @(
    'Get-ADUser', 'Set-ADUser', 'Get-ADComputer', 'Get-ADGroup', 'Get-ADObject', 'Get-ADDomain',
    'Get-ADForest', 'Get-ADDomainController', 'Get-ADRootDSE', 'Get-ADReplicationSite',
    'Get-ADReplicationSubnet', 'Get-ADReplicationSiteLink', 'Get-ADReplicationConnection',
    'Set-ADAccountPassword', 'Disable-ADAccount', 'Remove-ADGroupMember', 'Move-ADObject',
    'Remove-ADUser'
)
