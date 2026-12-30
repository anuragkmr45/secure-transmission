#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$InteractiveUserSid,
    [int]$InteractiveSessionId = -1,
    [switch]$ElevatedChild
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$installRoot = $PSScriptRoot
$serviceExe =
    Join-Path $installRoot 'SecureTransmission.VpnClient.Service.exe'
$uiExe = Join-Path $installRoot 'SecureTransmission.VpnClient.Ui.exe'
$preEnrollmentPath =
    Join-Path $env:ProgramData 'Secure Transmission\pre-enrollment.json'
$commissionedPath =
    Join-Path $env:ProgramData 'Secure Transmission\client-service.json'
$serviceName = 'Secure Transmission VPN Client'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-InteractiveIdentity {
    if ($InteractiveUserSid -notmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$' -or
        $InteractiveSessionId -lt 1) {
        throw 'The interactive Windows user/session identity is invalid.'
    }
}

function Set-PinnedHostsEntry {
    $configuration =
        Get-Content -LiteralPath $preEnrollmentPath -Raw | ConvertFrom-Json
    $serverName = [string]$configuration.expectedServerName
    $endpoint = @($configuration.preEnrollmentNetworkPolicy.controlEndpoints |
        Where-Object { $_.role -eq 'deviceEnrollment' } |
        Select-Object -First 1)
    $parsed = $null
    if ($endpoint.Count -ne 1 -or
        $serverName -notmatch
            '^[A-Za-z0-9](?:[A-Za-z0-9.-]{1,251}[A-Za-z0-9])$' -or
        -not [Net.IPAddress]::TryParse(
            [string]$endpoint[0].address,
            [ref]$parsed)) {
        throw 'The installed pre-enrollment endpoint is invalid.'
    }

    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($line in [IO.File]::ReadAllLines($hostsPath)) {
        $tokens = @($line.Trim() -split '\s+')
        if ($tokens.Count -ge 2 -and
            [string]::Equals(
                $tokens[1],
                $serverName,
                [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        $lines.Add($line)
    }
    $lines.Add(
        "$($parsed.ToString())`t$serverName`t# Secure Transmission pre-enrollment")
    [IO.File]::WriteAllLines(
        $hostsPath,
        $lines,
        [Text.ASCIIEncoding]::new())
    if (Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue) {
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    }
}

function Invoke-AttestedCommissioning {
    $secureActivation = Read-Host `
        'Enter the one-time device activation code supplied by the administrator' `
        -AsSecureString
    $bstr = [IntPtr]::Zero
    $activationCode = $null
    try {
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR(
            $secureActivation)
        $activationCode =
            [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        if ($activationCode -notmatch
                '^st_activate_[A-Za-z0-9_-]{43}$') {
            throw 'The one-time device activation code is malformed.'
        }

        $startInfo = [Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = $serviceExe
        $startInfo.Arguments = @(
            '--enroll-generic-pre-enrollment',
            ('"{0}"' -f $preEnrollmentPath.Replace('"', '\"')),
            $InteractiveUserSid,
            [string]$InteractiveSessionId
        ) -join ' '
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardInput = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $startInfo
        try {
            if (-not $process.Start()) {
                throw 'Could not start generic device commissioning.'
            }
            $stdoutTask = $process.StandardOutput.ReadToEndAsync()
            $stderrTask = $process.StandardError.ReadToEndAsync()
            $process.StandardInput.Write($activationCode)
            $process.StandardInput.Close()
            if (-not $process.WaitForExit(90000)) {
                $process.Kill()
                $process.WaitForExit()
                throw 'Generic device commissioning timed out.'
            }
            $stdout = $stdoutTask.GetAwaiter().GetResult()
            $stderr = $stderrTask.GetAwaiter().GetResult()
            if ($process.ExitCode -ne 0) {
                $safe = ($stderr -replace '[\r\n]+', ' ').Trim()
                throw "Generic device commissioning remained fail-closed: $safe"
            }
            $result = $stdout | ConvertFrom-Json
            $assuranceSatisfied =
                ($result.commissioning_assurance_mode -eq 'raVerified' -and
                    [bool]$result.enrollment_attestation_verified) -or
                ($result.commissioning_assurance_mode -eq
                    'demoLocalCaHardwareKey' -and
                    -not [bool]$result.enrollment_attestation_verified)
            if ($result.status -ne 'commissioned' -or
                -not $assuranceSatisfied -or
                -not [bool]$result.issuing_trust_anchor_commissioned -or
                -not [bool]$result.commissioned_configuration_written) {
                throw 'Generic device commissioning returned incomplete proof.'
            }
        }
        finally {
            $process.Dispose()
        }
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        $activationCode = $null
        if ($null -ne $secureActivation) {
            $secureActivation.Dispose()
        }
    }
}

if (Test-Path -LiteralPath $commissionedPath -PathType Leaf) {
    Start-Process -FilePath $uiExe
    exit 0
}

if (-not (Test-IsAdministrator)) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $InteractiveUserSid = $identity.User.Value
    $InteractiveSessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    Assert-InteractiveIdentity
    $arguments = @(
        '-NoLogo', '-NoProfile', '-ExecutionPolicy', 'AllSigned',
        '-File', ('"{0}"' -f $PSCommandPath),
        '-InteractiveUserSid', $InteractiveUserSid,
        '-InteractiveSessionId', [string]$InteractiveSessionId,
        '-ElevatedChild'
    )
    $elevated = Start-Process `
        -FilePath 'powershell.exe' `
        -ArgumentList ($arguments -join ' ') `
        -Verb RunAs `
        -Wait `
        -PassThru
    if ($elevated.ExitCode -eq 0 -and
        (Test-Path -LiteralPath $commissionedPath -PathType Leaf)) {
        Start-Process -FilePath $uiExe
    }
    exit $elevated.ExitCode
}

Assert-InteractiveIdentity
foreach ($path in @($serviceExe, $preEnrollmentPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "The generic installation is incomplete: $path"
    }
}

Set-PinnedHostsEntry
Start-Service -Name $serviceName -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
& $serviceExe '--pre-enrollment-wfp-self-check' $preEnrollmentPath
if ($LASTEXITCODE -ne 0) {
    throw 'The control-plane-only pre-enrollment WFP posture is not active.'
}

Invoke-AttestedCommissioning
if (-not (Test-Path -LiteralPath $commissionedPath -PathType Leaf)) {
    throw 'Attested commissioning did not atomically create runtime configuration.'
}
Restart-Service -Name $serviceName -Force
if (-not $ElevatedChild) {
    Start-Process -FilePath $uiExe
}
