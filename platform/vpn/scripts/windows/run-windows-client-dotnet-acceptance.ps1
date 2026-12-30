[CmdletBinding()]
param(
    [string]$DotnetPath,
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$clientRoot = Join-Path $root 'client\windows'
$solution = Join-Path $clientRoot 'SecureTransmission.Client.slnx'

function Assert-True {
    param(
        [Parameter(Mandatory)]
        [bool]$Condition,
        [Parameter(Mandatory)]
        [string]$Message
    )

    if (-not $Condition) {
        throw $Message
    }
}

function Resolve-Dotnet {
    if ($DotnetPath) {
        Assert-True (Test-Path -LiteralPath $DotnetPath -PathType Leaf) "Configured dotnet path does not exist: $DotnetPath"
        return (Resolve-Path -LiteralPath $DotnetPath).Path
    }

    $local = Join-Path $root '.dotnet\dotnet.exe'
    if (Test-Path -LiteralPath $local -PathType Leaf) {
        return (Resolve-Path -LiteralPath $local).Path
    }

    $command = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($null -ne $command -and $command.Source) {
        return [string]$command.Source
    }

    throw "No dotnet executable was found. Install the pinned SDK with client\windows\README.md's workspace-local .dotnet instructions."
}

function ConvertTo-CommandLineArgument {
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )

    if ($Value -notmatch '[\s"]') {
        return $Value
    }
    return '"' + ($Value -replace '"', '\"') + '"'
}

function Invoke-CapturedCommand {
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$FilePath,
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [Parameter(Mandatory)]
        [string]$WorkingDirectory,
        [Parameter(Mandatory)]
        [string]$LogDirectory
    )

    $safeName = $Name -replace '[^A-Za-z0-9._-]', '-'
    $logPath = Join-Path $LogDirectory "$safeName.log"
    $startedAt = (Get-Date).ToUniversalTime().ToString('o')
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
    $process.StartInfo.FileName = $FilePath
    $process.StartInfo.Arguments = (($Arguments | ForEach-Object { ConvertTo-CommandLineArgument -Value ([string]$_) }) -join ' ')
    $process.StartInfo.WorkingDirectory = $WorkingDirectory
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.RedirectStandardError = $true
    $process.StartInfo.CreateNoWindow = $true
    [void]$process.Start()
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $stdout = [string]$stdoutTask.Result
    $stderr = [string]$stderrTask.Result
    $endedAt = (Get-Date).ToUniversalTime().ToString('o')

    $log = @()
    if ($stdout) {
        $log += @($stdout -split "`r?`n" | Where-Object { $_ -ne '' })
    }
    if ($stderr) {
        $log += '--- stderr ---'
        $log += @($stderr -split "`r?`n" | Where-Object { $_ -ne '' })
    }
    [System.IO.File]::WriteAllLines($logPath, [string[]]$log, (New-Object System.Text.UTF8Encoding($false)))

    [pscustomobject]@{
        name = $Name
        started_at_utc = $startedAt
        ended_at_utc = $endedAt
        exit_code = [int]$process.ExitCode
        log = $logPath
        log_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $logPath).Hash.ToLowerInvariant()
        stdout = $stdout
        stderr = $stderr
    }
}

function ConvertTo-CommandEvidence {
    param(
        [Parameter(Mandatory)]
        [object]$Command
    )

    [pscustomobject]@{
        name = [string]$Command.name
        started_at_utc = [string]$Command.started_at_utc
        ended_at_utc = [string]$Command.ended_at_utc
        exit_code = [int]$Command.exit_code
        log = [string]$Command.log
        log_sha256 = [string]$Command.log_sha256
    }
}

function Read-TrxSummary {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    [xml]$trx = Get-Content -Raw -LiteralPath $Path
    $counters = $trx.TestRun.ResultSummary.Counters
    [pscustomobject]@{
        total = [int]$counters.total
        executed = [int]$counters.executed
        passed = [int]$counters.passed
        failed = [int]$counters.failed
        error = [int]$counters.error
        timeout = [int]$counters.timeout
        aborted = [int]$counters.aborted
        inconclusive = [int]$counters.inconclusive
        passed_but_run_aborted = [int]$counters.passedButRunAborted
        not_runnable = [int]$counters.notRunnable
        not_executed = [int]$counters.notExecuted
        disconnected = [int]$counters.disconnected
        warning = [int]$counters.warning
        completed = [int]$counters.completed
        in_progress = [int]$counters.inProgress
        pending = [int]$counters.pending
    }
}

$dotnet = Resolve-Dotnet
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $clientRoot 'test-evidence'
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$logDirectory = Join-Path $OutputDirectory "windows-client-dotnet-acceptance-$timestamp-logs"
New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null
$trxPath = Join-Path $logDirectory 'windows-client-tests.trx'
$evidencePath = Join-Path $OutputDirectory "windows-client-dotnet-acceptance-$timestamp.json"

$info = Invoke-CapturedCommand -Name 'dotnet-info' -FilePath $dotnet -Arguments @('--info') -WorkingDirectory $clientRoot -LogDirectory $logDirectory
Assert-True ($info.exit_code -eq 0) 'dotnet --info failed.'

$restore = Invoke-CapturedCommand -Name 'restore' -FilePath $dotnet -Arguments @('restore', $solution) -WorkingDirectory $clientRoot -LogDirectory $logDirectory
Assert-True ($restore.exit_code -eq 0) 'Windows client restore failed.'

$build = Invoke-CapturedCommand -Name 'release-build' -FilePath $dotnet -Arguments @('build', $solution, '--no-restore', '--configuration', 'Release') -WorkingDirectory $clientRoot -LogDirectory $logDirectory
Assert-True ($build.exit_code -eq 0) 'Windows client Release build failed.'

$test = Invoke-CapturedCommand -Name 'release-test' -FilePath $dotnet -Arguments @('test', $solution, '--no-build', '--configuration', 'Release', '--logger', "trx;LogFileName=$trxPath") -WorkingDirectory $clientRoot -LogDirectory $logDirectory
Assert-True ($test.exit_code -eq 0) 'Windows client Release tests failed.'
Assert-True (Test-Path -LiteralPath $trxPath -PathType Leaf) 'Windows client test TRX was not retained.'
$testSummary = Read-TrxSummary -Path $trxPath
Assert-True ([int]$testSummary.total -ge 204) 'Windows client test suite retained too few tests.'
Assert-True ([int]$testSummary.passed -eq [int]$testSummary.total) 'Windows client test suite did not pass all tests.'
Assert-True ([int]$testSummary.failed -eq 0) 'Windows client test suite retained failed tests.'

$format = Invoke-CapturedCommand -Name 'format-verify' -FilePath $dotnet -Arguments @('format', $solution, '--verify-no-changes', '--verbosity', 'minimal') -WorkingDirectory $clientRoot -LogDirectory $logDirectory
Assert-True ($format.exit_code -eq 0) 'Windows client dotnet format verification failed.'

$audit = Invoke-CapturedCommand -Name 'nuget-vulnerability-audit' -FilePath $dotnet -Arguments @('list', $solution, 'package', '--vulnerable', '--include-transitive') -WorkingDirectory $clientRoot -LogDirectory $logDirectory
Assert-True ($audit.exit_code -eq 0) 'Windows client NuGet vulnerability audit failed.'
Assert-True ($audit.stdout -match 'has no vulnerable packages') 'Windows client NuGet vulnerability audit did not retain no-vulnerable-package evidence.'
Assert-True ($audit.stdout -notmatch 'has the following vulnerable packages') 'Windows client NuGet vulnerability audit retained vulnerable package findings.'

$sdkVersion = (& $dotnet --version).Trim()
Assert-True ($sdkVersion -eq '10.0.302') "Windows client did not use pinned .NET SDK 10.0.302; used $sdkVersion."

$commands = @($info, $restore, $build, $test, $format, $audit)
$checks = @(
    [pscustomobject]@{ name = 'pinned .NET SDK 10.0.302 is used'; passed = ($sdkVersion -eq '10.0.302') },
    [pscustomobject]@{ name = 'restore exits zero'; passed = ($restore.exit_code -eq 0) },
    [pscustomobject]@{ name = 'Release build exits zero'; passed = ($build.exit_code -eq 0) },
    [pscustomobject]@{ name = 'Release test exits zero'; passed = ($test.exit_code -eq 0) },
    [pscustomobject]@{ name = 'Release test TRX retained and all tests pass'; passed = ([int]$testSummary.total -ge 204 -and [int]$testSummary.passed -eq [int]$testSummary.total -and [int]$testSummary.failed -eq 0) },
    [pscustomobject]@{ name = 'format verify exits zero'; passed = ($format.exit_code -eq 0) },
    [pscustomobject]@{ name = 'transitive NuGet vulnerability audit exits zero with no vulnerable packages'; passed = ($audit.exit_code -eq 0 -and $audit.stdout -match 'has no vulnerable packages' -and $audit.stdout -notmatch 'has the following vulnerable packages') }
)
foreach ($check in $checks) {
    Assert-True ([bool]$check.passed) "Windows client dotnet acceptance check failed: $($check.name)"
}

$evidence = [pscustomobject]@{
    kind = 'secure-transmission.windows-client-dotnet-acceptance-result.v1'
    generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    checked_files = [pscustomobject]@{
        solution = $solution
        global_json = (Join-Path $clientRoot 'global.json')
        directory_packages = (Join-Path $clientRoot 'Directory.Packages.props')
        directory_build_props = (Join-Path $clientRoot 'Directory.Build.props')
    }
    dotnet = [pscustomobject]@{
        path = $dotnet
        sdk_version = $sdkVersion
    }
    test_summary = $testSummary
    retained_trx = [pscustomobject]@{
        path = $trxPath
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $trxPath).Hash.ToLowerInvariant()
    }
    command_logs = @($commands | ForEach-Object { ConvertTo-CommandEvidence -Command $_ })
    checks = $checks
    result = 'pass'
    proof_boundary = 'Local Windows client source/build/test/audit evidence only. It proves the pinned SDK can restore, build, test, format-check, and vulnerability-audit the current Windows client source in this workspace. It does not replace signed MSI execution, target-host WFP/DNS/packet-path evidence, TPM attestation, production IdP, or IKEv2/IPsec runtime acceptance.'
    evidence_file = $evidencePath
}

$json = $evidence | ConvertTo-Json -Depth 16
[System.IO.File]::WriteAllText($evidencePath, ($json + "`n"), (New-Object System.Text.UTF8Encoding($false)))
$evidence | ConvertTo-Json -Compress -Depth 16
