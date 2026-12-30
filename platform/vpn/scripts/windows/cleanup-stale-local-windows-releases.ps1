#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$KeepReleaseLabel
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$releaseRoot =
    Join-Path $repoRoot 'client\windows\artifacts\release'
$releaseRoot = (Resolve-Path -LiteralPath $releaseRoot).Path
$expectedReleaseRoot =
    [IO.Path]::GetFullPath(
        (Join-Path $repoRoot 'client\windows\artifacts\release')).
        TrimEnd('\')
if (-not $releaseRoot.TrimEnd('\').Equals(
        $expectedReleaseRoot,
        [StringComparison]::OrdinalIgnoreCase)) {
    throw "Unexpected release root: $releaseRoot"
}
if ($KeepReleaseLabel -notmatch
        '^windows-client-\d+\.\d+\.\d+-(?:local|generic)-\d{8}T\d{6}Z$') {
    throw "Unexpected keep release label: $KeepReleaseLabel"
}

$keepNames = @(
    $KeepReleaseLabel,
    "$KeepReleaseLabel-package.zip",
    "$KeepReleaseLabel-package.zip.sha256.txt"
)
$prefix = $releaseRoot.TrimEnd('\') + '\'
$removed = @()
foreach ($item in Get-ChildItem -LiteralPath $releaseRoot -Force) {
    if ($item.Name -notlike 'windows-client-*' -or
        $keepNames -contains $item.Name) {
        continue
    }
    $fullPath = [IO.Path]::GetFullPath($item.FullName)
    if (-not $fullPath.StartsWith(
            $prefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove path outside release root: $fullPath"
    }
    Remove-Item -LiteralPath $fullPath -Recurse -Force
    $removed += $item.Name
}

[pscustomobject]@{
    release_root = $releaseRoot
    kept = $keepNames
    removed = $removed
} | ConvertTo-Json -Depth 4
