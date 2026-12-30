#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$PackageRoot,
    [Parameter(Mandatory)]
    [string]$InteractiveUserSid,
    [Parameter(Mandatory)]
    [int]$InteractiveSessionId,
    [switch]$StartService
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-ProcessArgument {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    if ($Value.Length -eq 0) {
        return '""'
    }
    if ($Value -notmatch '[\s"]') {
        return $Value
    }
    return '"' + $Value.Replace('"', '\"') + '"'
}

if (-not (Test-IsAdministrator)) {
    throw 'The local Windows client install test harness requires elevation.'
}

$resolvedPackageRoot = (Resolve-Path -LiteralPath $PackageRoot).Path
$installerScript =
    Join-Path $resolvedPackageRoot 'Install-LocalWindowsClient.ps1'
if (-not (Test-Path -LiteralPath $installerScript -PathType Leaf)) {
    throw "Installer helper is missing: $installerScript"
}
if ($InteractiveUserSid -notmatch
        '^S-[1-9][0-9]*(?:-[0-9]+){1,15}$' -or
    $InteractiveSessionId -lt 1) {
    throw 'The commissioned interactive Windows identity is invalid.'
}

$outputPath = Join-Path $resolvedPackageRoot 'install-test-output.log'
$errorPath = Join-Path $resolvedPackageRoot 'install-test-error.log'
$resultPath = Join-Path $resolvedPackageRoot 'install-test-result.json'
$powerShell = Join-Path `
    $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$arguments = @(
    '-NoLogo',
    '-NoProfile',
    '-ExecutionPolicy', 'Bypass',
    '-File', $installerScript,
    '-InteractiveUserSid', $InteractiveUserSid,
    '-InteractiveSessionId', [string]$InteractiveSessionId
)
if (-not $StartService) {
    $arguments += '-SkipServiceStart'
}

$startInfo = [Diagnostics.ProcessStartInfo]::new()
$startInfo.FileName = $powerShell
$startInfo.Arguments = (($arguments | ForEach-Object {
    ConvertTo-ProcessArgument -Value ([string]$_)
}) -join ' ')
$startInfo.UseShellExecute = $false
$startInfo.CreateNoWindow = $true
$startInfo.RedirectStandardOutput = $true
$startInfo.RedirectStandardError = $true
$process = [Diagnostics.Process]::new()
$process.StartInfo = $startInfo
try {
    if (-not $process.Start()) {
        throw 'Could not start the installer test child process.'
    }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(180000)) {
        $process.Kill()
        $process.WaitForExit()
        throw 'The installer test child process timed out.'
    }
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    [IO.File]::WriteAllText(
        $outputPath,
        $stdout,
        [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText(
        $errorPath,
        $stderr,
        [Text.UTF8Encoding]::new($false))
    $result = [ordered]@{
        kind = 'secure-transmission.local-windows-install-test.v1'
        generated_at_utc = [DateTime]::UtcNow.ToString('o')
        exit_code = $process.ExitCode
        service_start_requested = [bool]$StartService
        output_log = $outputPath
        error_log = $errorPath
    }
    [IO.File]::WriteAllText(
        $resultPath,
        (($result | ConvertTo-Json -Depth 4) + [Environment]::NewLine),
        [Text.UTF8Encoding]::new($false))
    exit $process.ExitCode
}
finally {
    $process.Dispose()
}
