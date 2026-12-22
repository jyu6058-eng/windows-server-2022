# Child process for the contract suite. Its only entry point is parse-only JSON.
param(
    [Parameter(Mandatory)][string]$FixtureRoot,
    [string]$InputPath,
    [switch]$Skip
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$entry = Join-Path $PSScriptRoot '..\..\Invoke-WindowsServer2022.ps1'
$params = @{ ParseReadmeOnly = $true; ReadmeJson = $true }
if ($InputPath) { $params.ReadmePath = $InputPath }
if ($Skip) { $params.NoReadme = $true }

# Find-CyberPatriotReadme probes several workstation-wide discovery directories.
# Expose only the synthetic Public\Desktop. File probes use the native cmdlet.
$env:PUBLIC = $FixtureRoot
$desktop = Join-Path $FixtureRoot 'Desktop'
function Test-Path {
    param([string]$LiteralPath, [string]$PathType)
    if ($PathType -eq 'Container' -and $LiteralPath -ne $desktop) { return $false }
    Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
}

$global:LASTEXITCODE = 0
& $entry @params
exit $LASTEXITCODE
