#Requires -Version 5.1

# Stable operator entry point. The maintained implementation lives under
# scripts\demo so the scripts root remains easy to navigate.
$implementation = Join-Path $PSScriptRoot 'demo\demo-windows.ps1'
if (-not (Test-Path -LiteralPath $implementation -PathType Leaf)) {
    throw "The Windows demo implementation is missing: $implementation"
}

& $implementation @args
