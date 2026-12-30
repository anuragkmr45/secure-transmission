[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$installScript = Join-Path $PSScriptRoot 'Install-LocalWindowsClient.ps1'
if (-not (Test-Path -LiteralPath $installScript -PathType Leaf)) {
    throw "Install/repair helper was not found: $installScript"
}

& $installScript -SkipMsiInstall
exit $LASTEXITCODE
