<#
.SYNOPSIS
    Shared setup for the Pester suite.

.DESCRIPTION
    Dot-source this file from BeforeAll. It puts the ActiveDirectory stub module first on
    PSModulePath so that '#Requires -Modules ActiveDirectory' resolves to the stub, and it
    defines throwing stand-ins for Windows-only commands that do not exist in PowerShell on
    Linux, so they can be mocked.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'Stand-in signatures exist only so Pester can mock them.')]
param()

$stubRoot = Join-Path -Path $PSScriptRoot -ChildPath 'stubs'
$separator = [System.IO.Path]::PathSeparator
if (-not (($env:PSModulePath -split [regex]::Escape($separator)) -contains $stubRoot)) {
    $env:PSModulePath = $stubRoot + $separator + $env:PSModulePath
}
Import-Module -Name (Join-Path -Path $stubRoot -ChildPath 'ActiveDirectory') -Force

$script:RepoRoot = Split-Path -Path $PSScriptRoot -Parent

function Get-ToolkitScriptPath {
    param([Parameter(Mandatory)][string]$RelativePath)
    Join-Path -Path $script:RepoRoot -ChildPath $RelativePath
}

if (-not (Get-Command -Name Get-WinEvent -ErrorAction SilentlyContinue)) {
    function global:Get-WinEvent {
        [CmdletBinding()]
        param([string]$ComputerName, [string]$LogName, [string]$FilterXPath, [int]$MaxEvents)
        throw "Stand-in 'Get-WinEvent' was called without a Pester Mock."
    }
}

if (-not (Get-Command -Name Resolve-DnsName -ErrorAction SilentlyContinue)) {
    function global:Resolve-DnsName {
        [CmdletBinding()]
        param([Parameter(Position = 0)][string]$Name, [string]$Type, [string]$Server, [switch]$DnsOnly)
        throw "Stand-in 'Resolve-DnsName' was called without a Pester Mock."
    }
}
