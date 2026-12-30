[CmdletBinding()]
param(
    [string]$LanAddress,
    [string]$OutputDirectory,
    [switch]$IncludeAccessToggle,
    [string]$DeviceId,
    [string]$DeviceExternalId,
    [switch]$IncludeUserScopeToggle,
    [string]$IdentityId,
    [string]$IdentityUsername,
    [string]$OtherIdentityUsername,
    [switch]$IncludeTunnelLoginProof,
    [string]$LoginUsername,
    [string]$LoginPasswordFile,
    [string]$LoginMfaCode,
    [string]$LoginTotpSecretFile,
    [switch]$RequirePromptFreeDemoRoot,
    [switch]$SkipApiImageRefresh
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$helper = Join-Path $PSScriptRoot 'setup-secure-app-demo.ps1'
$envFile = Join-Path $root '.env.demo'
$baseCompose = Join-Path $root 'compose.yaml'
$buildCompose = Join-Path $root 'compose.build.yaml'
$demoCompose = Join-Path $root 'compose.demo-access.yaml'
if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) {
    throw "Required helper is missing: $helper"
}
foreach ($requiredPath in @($envFile, $baseCompose, $buildCompose, $demoCompose)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) {
        throw "Required demo file is missing: $requiredPath"
    }
}

function Resolve-RegularNonSymlinkFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description was not found: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq [IO.FileAttributes]::ReparsePoint)) {
        throw "$Description must identify a regular, non-symlink file: $Path"
    }
    return $item.FullName
}

if ($IncludeAccessToggle -and -not ($DeviceId -or $DeviceExternalId)) {
    throw '-IncludeAccessToggle requires -DeviceId or -DeviceExternalId.'
}
if ($IncludeUserScopeToggle) {
    if (-not ($DeviceId -or $DeviceExternalId)) { throw '-IncludeUserScopeToggle requires -DeviceId or -DeviceExternalId.' }
    if (-not $IdentityId) { throw '-IncludeUserScopeToggle requires -IdentityId.' }
    if (-not $IdentityUsername) { throw '-IncludeUserScopeToggle requires -IdentityUsername.' }
    if (-not $OtherIdentityUsername) { throw '-IncludeUserScopeToggle requires -OtherIdentityUsername.' }
}
if ($IncludeTunnelLoginProof) {
    if (-not ($DeviceId -or $DeviceExternalId)) { throw '-IncludeTunnelLoginProof requires -DeviceId or -DeviceExternalId.' }
    if (-not $IdentityId) { throw '-IncludeTunnelLoginProof requires -IdentityId.' }
    if (-not $LoginUsername) { throw '-IncludeTunnelLoginProof requires -LoginUsername.' }
    if (-not $LoginPasswordFile) { throw '-IncludeTunnelLoginProof requires -LoginPasswordFile.' }
    $LoginPasswordFile = Resolve-RegularNonSymlinkFile -Path $LoginPasswordFile -Description 'Login password file'
    $loginMfaInputCount = 0
    if ($LoginMfaCode) { $loginMfaInputCount++ }
    if ($LoginTotpSecretFile) { $loginMfaInputCount++ }
    if ($loginMfaInputCount -ne 1) { throw '-IncludeTunnelLoginProof requires exactly one of -LoginMfaCode or -LoginTotpSecretFile.' }
    if ($LoginMfaCode -and $LoginMfaCode -notmatch '^\d{6}$') { throw '-IncludeTunnelLoginProof requires a six-digit -LoginMfaCode.' }
    if ($LoginTotpSecretFile) {
        $LoginTotpSecretFile = Resolve-RegularNonSymlinkFile -Path $LoginTotpSecretFile -Description 'Login TOTP secret file'
    }
}

if (-not $OutputDirectory) {
    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $OutputDirectory = Join-Path $root "deploy\runtime\tunnel\evidence\demo-acceptance-$timestamp"
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$trustedPowerShell = [IO.Path]::GetFullPath(
    [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
)
$steps = [System.Collections.Generic.List[object]]::new()

function Get-CommonHelperArguments {
    param(
        [Parameter(Mandatory)]
        [string]$Action
    )

    $arguments = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $helper,
        '-Action', $Action
    )
    if ($LanAddress) {
        $arguments += @('-LanAddress', $LanAddress)
    }
    return $arguments
}

function Add-DeviceSelector {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments
    )

    $result = @($Arguments)
    if ($DeviceId) { $result += @('-DeviceId', $DeviceId) }
    if ($DeviceExternalId) { $result += @('-DeviceExternalId', $DeviceExternalId) }
    return $result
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

function Invoke-EvidenceStep {
    param(
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string[]]$Arguments,
        [string]$FilePath,
        [bool]$MutatesAccessState = $false
    )

    $safeName = $Name -replace '[^A-Za-z0-9._-]', '-'
    $logPath = Join-Path $OutputDirectory "$safeName.log"
    Write-Host "Running $Name..."
    $startedAt = (Get-Date).ToUniversalTime().ToString('o')
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
    if (-not $FilePath) { $FilePath = $trustedPowerShell }
    $process.StartInfo.FileName = $FilePath
    $process.StartInfo.Arguments = (($Arguments | ForEach-Object { ConvertTo-CommandLineArgument -Value ([string]$_) }) -join ' ')
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.RedirectStandardError = $true
    $process.StartInfo.CreateNoWindow = $true
    [void]$process.Start()
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    $exitCode = $process.ExitCode
    $endedAt = (Get-Date).ToUniversalTime().ToString('o')
    $output = @()
    if ($stdout) { $output += @($stdout -split "`r?`n" | Where-Object { $_ -ne '' }) }
    if ($stderr) {
        $output += '--- stderr ---'
        $output += @($stderr -split "`r?`n" | Where-Object { $_ -ne '' })
    }
    [System.IO.File]::WriteAllLines($logPath, [string[]]$output, (New-Object System.Text.UTF8Encoding($false)))

    $jsonRecord = $null
    $stdoutLines = @()
    if ($stdout) { $stdoutLines = @($stdout -split "`r?`n" | Where-Object { $_ -ne '' }) }
    $jsonLine = @($stdoutLines | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)
    if ($jsonLine.Count -gt 0) {
        try {
            $jsonRecord = $jsonLine[-1] | ConvertFrom-Json
        }
        catch {
            $jsonRecord = $null
        }
    }

    $record = [pscustomobject]@{
        name = $Name
        mutates_access_state = $MutatesAccessState
        started_at_utc = $startedAt
        ended_at_utc = $endedAt
        exit_code = $exitCode
        log = $logPath
        parsed_json = $jsonRecord
    }
    $steps.Add($record)
    if ($exitCode -ne 0) {
        throw "Step '$Name' failed with exit code $exitCode. Evidence retained at $logPath"
    }
}

function Get-DemoEnvironmentValue {
    param(
        [Parameter(Mandatory)]
        [string]$Name
    )

    $line = Get-Content -LiteralPath $envFile |
        Where-Object { $_ -match "^$([Regex]::Escape($Name))=" } |
        Select-Object -Last 1
    if (-not $line) {
        return $null
    }
    return ($line -split '=', 2)[1]
}

function Copy-ClientBundleForDiagnosis {
    param(
        [Parameter(Mandatory)]
        [string]$BundleDirectory,
        [Parameter(Mandatory)]
        [string]$StagingRoot
    )

    $bundleName = Split-Path -Leaf -Path $BundleDirectory
    if ($bundleName -notmatch '^[A-Za-z0-9._-]{3,128}$') {
        throw "Generated client bundle directory has an unsafe name: $bundleName"
    }
    $stagedDirectory = Join-Path $StagingRoot $bundleName
    New-Item -ItemType Directory -Force -Path $stagedDirectory | Out-Null
    foreach ($name in @(
            'tunnel-ca.cer',
            'device-client.pfx',
            'device-client-compatible.pfx',
            'demo-bundle-password.txt',
            'client-bundle-manifest.sha256',
            'install-secure-app-client.ps1'
        )) {
        Copy-Item `
            -LiteralPath (Join-Path $BundleDirectory $name) `
            -Destination (Join-Path $stagedDirectory $name) `
            -Force
    }

    [pscustomobject]@{
        Directory = $stagedDirectory
        Installer = Join-Path $stagedDirectory 'install-secure-app-client.ps1'
    }
}

function Invoke-ClientBundleDiagnosisEvidence {
    $safeName = 'diagnose-client-bundles'
    $logPath = Join-Path $OutputDirectory "$safeName.log"
    $startedAt = (Get-Date).ToUniversalTime().ToString('o')
    $serverAddress = if ($LanAddress) { $LanAddress } else { Get-DemoEnvironmentValue -Name 'PUBLIC_FQDN' }
    if (-not $serverAddress) {
        throw 'Cannot diagnose client bundles because neither -LanAddress nor PUBLIC_FQDN is available.'
    }

    $clientRoot = Join-Path $root 'deploy\runtime\tunnel\clients'
    $installers = @(Get-ChildItem -LiteralPath $clientRoot -Recurse -Filter 'install-secure-app-client.ps1' -File -ErrorAction SilentlyContinue |
        Sort-Object FullName)
    if ($installers.Count -eq 0) {
        throw "No generated client bundle installers were found under $clientRoot."
    }

    $output = [System.Collections.Generic.List[string]]::new()
    $results = @()
    $stagingRoot = Join-Path ([IO.Path]::GetTempPath()) "secure-transmission-demo-bundle-diagnosis-$([Guid]::NewGuid())"
    New-Item -ItemType Directory -Force -Path $stagingRoot | Out-Null
    try {
        foreach ($installer in $installers) {
            $bundleDirectory = Split-Path -Parent -Path $installer.FullName
            $stagedBundle = Copy-ClientBundleForDiagnosis `
                -BundleDirectory $bundleDirectory `
                -StagingRoot $stagingRoot
            $diagnosisArguments = @(
                '-NoProfile',
                '-ExecutionPolicy', 'Bypass',
                '-File', $helper,
                '-Action', 'diagnose-client-bundle',
                '-LanAddress', $serverAddress,
                '-ClientBundlePath', $stagedBundle.Installer
            )
            if ($RequirePromptFreeDemoRoot) {
                $diagnosisArguments += '-RequirePromptFreeDemoRoot'
            }
            $process = New-Object System.Diagnostics.Process
            $process.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
            $process.StartInfo.FileName = $trustedPowerShell
            $process.StartInfo.Arguments = (($diagnosisArguments | ForEach-Object { ConvertTo-CommandLineArgument -Value ([string]$_) }) -join ' ')
            $process.StartInfo.UseShellExecute = $false
            $process.StartInfo.RedirectStandardOutput = $true
            $process.StartInfo.RedirectStandardError = $true
            $process.StartInfo.CreateNoWindow = $true
            [void]$process.Start()
            $stdout = $process.StandardOutput.ReadToEnd()
            $stderr = $process.StandardError.ReadToEnd()
            $process.WaitForExit()

            $stdoutLines = @()
            if ($stdout) { $stdoutLines = @($stdout -split "`r?`n" | Where-Object { $_ -ne '' }) }
            $stderrLines = @()
            if ($stderr) { $stderrLines = @($stderr -split "`r?`n" | Where-Object { $_ -ne '' }) }
            $jsonLine = @($stdoutLines | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)
            $parsed = $null
            if ($jsonLine.Count -gt 0) {
                $parsed = $jsonLine[-1] | ConvertFrom-Json
            }

            $bundleResult = [pscustomobject]@{
                bundle_directory = $bundleDirectory
                staged_bundle_directory = $stagedBundle.Directory
                exit_code = [int]$process.ExitCode
                parsed_json = $parsed
            }
            $results += $bundleResult
            $output.Add("## $($installer.FullName)")
            $output.Add("diagnosis_staged_bundle_directory=$($stagedBundle.Directory)")
            foreach ($line in $stdoutLines) { $output.Add($line) }
            if ($stderrLines.Count -gt 0) {
                $output.Add('--- stderr ---')
                foreach ($line in $stderrLines) { $output.Add($line) }
            }

            $innerDiagnosis = if ($parsed) { $parsed.diagnosis } else { $null }
            if ($process.ExitCode -ne 0) {
                [System.IO.File]::WriteAllLines($logPath, [string[]]$output, (New-Object System.Text.UTF8Encoding($false)))
                if ($RequirePromptFreeDemoRoot -and
                    $parsed -and
                    -not [bool]$parsed.prompt_free_demo_root_ready) {
                    throw "Prompt-free demo root readiness was required, but $($installer.FullName) did not prove the demo root is already trusted or installable without a client prompt. Predeploy tunnel-ca.cer through GPO/MDM or run the installer elevated as the same browser user. Evidence retained at $logPath"
                }
                throw "Client bundle diagnosis failed for $($installer.FullName). Evidence retained at $logPath"
            }
            if (-not $parsed -or
                -not [bool]$parsed.required_evidence_present -or
                -not [bool]$parsed.required_demo_tcp_reachability_present -or
                $null -eq $parsed.PSObject.Properties['prompt_free_demo_root_ready'] -or
                -not [bool]$parsed.ready_for_browser_demo -or
                -not $innerDiagnosis -or
                -not [bool]$innerDiagnosis.required_files_present -or
                -not [bool]$innerDiagnosis.integrity_manifest_verified -or
                -not [bool]$innerDiagnosis.bundled_password_shape_valid -or
                -not [bool]$innerDiagnosis.pfx_password_matches_any_bundle -or
                $null -eq $innerDiagnosis.PSObject.Properties['prompt_free_demo_root_ready'] -or
                -not [bool]$innerDiagnosis.admin_portal_tcp_reachable -or
                -not [bool]$innerDiagnosis.protected_application_tcp_reachable -or
                [bool]$innerDiagnosis.certificate_import_attempted) {
                [System.IO.File]::WriteAllLines($logPath, [string[]]$output, (New-Object System.Text.UTF8Encoding($false)))
                throw "Client bundle diagnosis did not prove complete integrity-verified no-import PFX/password readiness, prompt-free demo root readiness status retention, and TCP 8443/9443 browser-demo reachability for $($installer.FullName). Evidence retained at $logPath"
            }
            if ($RequirePromptFreeDemoRoot -and (
                    -not [bool]$parsed.prompt_free_demo_root_ready -or
                    -not [bool]$innerDiagnosis.prompt_free_demo_root_ready
                )) {
                [System.IO.File]::WriteAllLines($logPath, [string[]]$output, (New-Object System.Text.UTF8Encoding($false)))
                throw "Prompt-free demo root readiness was required, but $($installer.FullName) did not prove the demo root is already trusted or installable without a client prompt. Predeploy tunnel-ca.cer through GPO/MDM or run the installer elevated as the same browser user. Evidence retained at $logPath"
            }

            $guardProcess = New-Object System.Diagnostics.Process
            $guardProcess.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
            $guardProcess.StartInfo.FileName = $trustedPowerShell
            $guardProcess.StartInfo.Arguments = (($(
                '-NoProfile',
                '-ExecutionPolicy', 'Bypass',
                '-File', $stagedBundle.Installer,
                '-RequireProductionEnrollment'
            ) | ForEach-Object { ConvertTo-CommandLineArgument -Value ([string]$_) }) -join ' ')
            $guardProcess.StartInfo.UseShellExecute = $false
            $guardProcess.StartInfo.RedirectStandardOutput = $true
            $guardProcess.StartInfo.RedirectStandardError = $true
            $guardProcess.StartInfo.CreateNoWindow = $true
            [void]$guardProcess.Start()
            $guardStdout = $guardProcess.StandardOutput.ReadToEnd()
            $guardStderr = $guardProcess.StandardError.ReadToEnd()
            $guardProcess.WaitForExit()
            $guardOutput = "$guardStdout`n$guardStderr"
            $guardRejectedDemoBundle = [bool](
                $guardProcess.ExitCode -ne 0 -and
                $guardOutput -match 'disposable LAN-demo PFX client bundle' -and
                $guardOutput -match 'Production enrollment must be prompt-free' -and
                $guardOutput -match 'Refusing to run this demo installer because -RequireProductionEnrollment was'
            )
            $bundleResult | Add-Member -NotePropertyName production_enrollment_guard_exit_code -NotePropertyValue ([int]$guardProcess.ExitCode)
            $bundleResult | Add-Member -NotePropertyName production_enrollment_guard_rejected_demo_bundle -NotePropertyValue $guardRejectedDemoBundle
            $bundleResult | Add-Member -NotePropertyName production_enrollment_guard_certificate_import_attempted -NotePropertyValue $false
            $output.Add("## production-enrollment guard: $($installer.FullName)")
            if ($guardStdout) {
                foreach ($line in @($guardStdout -split "`r?`n" | Where-Object { $_ -ne '' })) { $output.Add($line) }
            }
            if ($guardStderr) {
                $output.Add('--- production-enrollment guard stderr ---')
                foreach ($line in @($guardStderr -split "`r?`n" | Where-Object { $_ -ne '' })) { $output.Add($line) }
            }
            if (-not $guardRejectedDemoBundle) {
                [System.IO.File]::WriteAllLines($logPath, [string[]]$output, (New-Object System.Text.UTF8Encoding($false)))
                throw "Client bundle production-enrollment guard did not reject the demo PFX bundle before import for $($installer.FullName). Evidence retained at $logPath"
            }
        }
    }
    finally {
        if (Test-Path -LiteralPath $stagingRoot) {
            Remove-Item -LiteralPath $stagingRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $endedAt = (Get-Date).ToUniversalTime().ToString('o')
    $productionEnrollmentGuardRejectedAllBundles = [bool](
        $results.Count -gt 0 -and
        @($results | Where-Object { -not [bool]$_.production_enrollment_guard_rejected_demo_bundle }).Count -eq 0
    )
    $productionEnrollmentGuardCertificateImportAttempted = [bool](
        @($results | Where-Object { [bool]$_.production_enrollment_guard_certificate_import_attempted }).Count -gt 0
    )
    $requiredDemoTcpReachabilityPresentAllBundles = [bool](
        $results.Count -gt 0 -and
        @($results | Where-Object {
            -not [bool]$_.parsed_json.required_demo_tcp_reachability_present
        }).Count -eq 0
    )
    $promptFreeDemoRootReadyAllBundles = [bool](
        $results.Count -gt 0 -and
        @($results | Where-Object {
            -not [bool]$_.parsed_json.prompt_free_demo_root_ready -or
            -not [bool]$_.parsed_json.diagnosis.prompt_free_demo_root_ready
        }).Count -eq 0
    )
    $readyForBrowserDemoAllBundles = [bool](
        $results.Count -gt 0 -and
        $requiredDemoTcpReachabilityPresentAllBundles -and
        @($results | Where-Object {
            -not [bool]$_.parsed_json.ready_for_browser_demo
        }).Count -eq 0
    )
    $aggregate = [pscustomobject]@{
        action = 'diagnose-client-bundles'
        checked_bundles = $results.Count
        server_address = $serverAddress
        require_prompt_free_demo_root = [bool]$RequirePromptFreeDemoRoot
        integrity_manifest_verified_all_bundles = $true
        pfx_password_matches_all_bundles = $true
        required_demo_tcp_reachability_present_all_bundles = $requiredDemoTcpReachabilityPresentAllBundles
        prompt_free_demo_root_ready_all_bundles = $promptFreeDemoRootReadyAllBundles
        ready_for_browser_demo_all_bundles = $readyForBrowserDemoAllBundles
        certificate_import_attempted = $false
        production_enrollment_guard_rejected_all_bundles = $productionEnrollmentGuardRejectedAllBundles
        production_enrollment_guard_certificate_import_attempted = $productionEnrollmentGuardCertificateImportAttempted
        results = $results
        result = 'success'
    }
    $output.Add(($aggregate | ConvertTo-Json -Compress -Depth 8))
    [System.IO.File]::WriteAllLines($logPath, [string[]]$output, (New-Object System.Text.UTF8Encoding($false)))
    $steps.Add([pscustomobject]@{
        name = $safeName
        mutates_access_state = $false
        started_at_utc = $startedAt
        ended_at_utc = $endedAt
        exit_code = 0
        log = $logPath
        parsed_json = $aggregate
    })
}

try {
    if (-not $SkipApiImageRefresh) {
        Invoke-EvidenceStep `
            -Name 'refresh-demo-images' `
            -FilePath 'docker' `
            -Arguments @(
                'compose',
                '--env-file', $envFile,
                '-f', $baseCompose,
                '-f', $buildCompose,
                '-f', $demoCompose,
                '--profile', 'local-db',
                'build', 'api-a', 'api-b', 'demo-app', 'demo-gateway'
            )
        Invoke-EvidenceStep `
            -Name 'migrate-demo-database' `
            -FilePath 'docker' `
            -Arguments @(
                'compose',
                '--env-file', $envFile,
                '-f', $baseCompose,
                '-f', $buildCompose,
                '--profile', 'local-db',
                '--profile', 'operations',
                'run', '--rm', 'migrate'
            )
        Invoke-EvidenceStep `
            -Name 'refresh-demo-containers' `
            -FilePath 'docker' `
            -Arguments @(
                'compose',
                '--env-file', $envFile,
                '-f', $baseCompose,
                '-f', $buildCompose,
                '-f', $demoCompose,
                '--profile', 'local-db',
                'up', '-d', '--wait', '--wait-timeout', '90',
                'api-a', 'api-b', 'demo-app', 'demo-gateway'
            )
    }

    Invoke-EvidenceStep -Name 'status' -Arguments (Get-CommonHelperArguments -Action 'status')
    Invoke-EvidenceStep -Name 'access-list' -Arguments (Get-CommonHelperArguments -Action 'access-list')
    Invoke-ClientBundleDiagnosisEvidence
    Invoke-EvidenceStep -Name 'verify-direct-denied' -Arguments (Get-CommonHelperArguments -Action 'verify-direct-denied')
    Invoke-EvidenceStep -Name 'verify-all-bundles' -Arguments (Get-CommonHelperArguments -Action 'verify-all-bundles')

    if ($IncludeAccessToggle) {
        Invoke-EvidenceStep `
            -Name 'prove-access-toggle' `
            -Arguments (Add-DeviceSelector -Arguments (Get-CommonHelperArguments -Action 'prove-access-toggle')) `
            -MutatesAccessState $true
    }

    if ($IncludeUserScopeToggle) {
        $arguments = Add-DeviceSelector -Arguments (Get-CommonHelperArguments -Action 'prove-user-scope-toggle')
        $arguments += @(
            '-IdentityId', $IdentityId,
            '-IdentityUsername', $IdentityUsername,
            '-OtherIdentityUsername', $OtherIdentityUsername
        )
        Invoke-EvidenceStep -Name 'prove-user-scope-toggle' -Arguments $arguments -MutatesAccessState $true
    }

    if ($IncludeTunnelLoginProof) {
        $arguments = Add-DeviceSelector -Arguments (Get-CommonHelperArguments -Action 'verify-tunnel-login')
        $arguments += @(
            '-IdentityId', $IdentityId,
            '-LoginUsername', $LoginUsername,
            '-LoginPasswordFile', $LoginPasswordFile,
            '-ExpectedDecision', 'allow'
        )
        if ($LoginMfaCode) { $arguments += @('-LoginMfaCode', $LoginMfaCode) }
        if ($LoginTotpSecretFile) { $arguments += @('-LoginTotpSecretFile', $LoginTotpSecretFile) }
        Invoke-EvidenceStep -Name 'verify-tunnel-login' -Arguments $arguments
    }

    $summary = [pscustomobject]@{
        kind = 'secure-transmission.demo-acceptance-evidence.v1'
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        output_directory = $OutputDirectory
        default_mode = 'non-access-mutating: optionally refresh demo images, migrate demo database, wait for demo containers, then status, access-list, no-import client bundle diagnosis, direct no-certificate denial, all current client bundles against current policy'
        state_changing_steps_requested = [bool]($IncludeAccessToggle -or $IncludeUserScopeToggle)
        tunnel_login_proof_requested = [bool]$IncludeTunnelLoginProof
        require_prompt_free_demo_root = [bool]$RequirePromptFreeDemoRoot
        steps = @($steps)
        result = 'success'
    }
    $summaryPath = Join-Path $OutputDirectory 'summary.json'
    $summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Write-Host "Demo acceptance evidence written to $OutputDirectory"
    $summary | ConvertTo-Json -Compress -Depth 12
}
catch {
    $summary = [pscustomobject]@{
        kind = 'secure-transmission.demo-acceptance-evidence.v1'
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        output_directory = $OutputDirectory
        state_changing_steps_requested = [bool]($IncludeAccessToggle -or $IncludeUserScopeToggle)
        tunnel_login_proof_requested = [bool]$IncludeTunnelLoginProof
        require_prompt_free_demo_root = [bool]$RequirePromptFreeDemoRoot
        steps = @($steps)
        result = 'failed'
        error = $_.Exception.Message
    }
    $summaryPath = Join-Path $OutputDirectory 'summary.json'
    $summary | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Write-Error $_
    exit 1
}
