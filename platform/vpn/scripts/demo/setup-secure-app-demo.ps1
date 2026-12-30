[CmdletBinding()]
param(
    [ValidateSet('setup', 'prepare-gateway', 'start', 'stop', 'status', 'logs', 'access-list', 'grant-device', 'revoke-device', 'check-access', 'allow-any-user-on-device', 'restrict-to-identity', 'diagnose-client-bundle', 'verify-tunnel', 'verify-tunnel-login', 'verify-direct-denied', 'verify-all-bundles', 'prove-access-toggle', 'prove-user-scope-toggle')]
    [string]$Action = 'setup',
    [string]$LanAddress,
    [string]$DeviceId,
    [string]$DeviceExternalId,
    [string]$ClientBundlePath,
    [string]$IdentityId,
    [string]$IdentityUsername,
    [string]$OtherIdentityUsername,
    [string]$LoginUsername,
    [string]$LoginPasswordFile,
    [string]$LoginMfaCode,
    [string]$LoginTotpSecretFile,
    [switch]$RequirePromptFreeDemoRoot,
    [ValidateSet('allow', 'deny', 'any')]
    [string]$ExpectedDecision = 'any',
    [long]$ExpectedGatewayPolicyEpoch = 0
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$envFile = Join-Path $root '.env.demo'
$baseCompose = Join-Path $root 'compose.yaml'
$buildCompose = Join-Path $root 'compose.build.yaml'
$demoCompose = Join-Path $root 'compose.demo-access.yaml'
$runtime = Join-Path $root 'deploy\runtime\tunnel'
$gatewayTokenPath = Join-Path $runtime 'demo-gateway-token.json'

if (-not (Test-Path $envFile)) { throw 'Run scripts\demo-windows.ps1 -Action setup first.' }

$baseArgs = @('compose', '--env-file', $envFile, '-f', $baseCompose, '-f', $buildCompose, '--profile', 'local-db')
$demoArgs = @('compose', '--env-file', $envFile, '-f', $baseCompose, '-f', $buildCompose, '-f', $demoCompose, '--profile', 'local-db')
function Invoke-Docker([string[]]$Arguments) {
    & docker @Arguments
    if ($LASTEXITCODE -ne 0) { throw "docker $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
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

function Assert-DemoGatewayTokenFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "The demo gateway credential is not ready: $Path. Run this helper with -Action prepare-gateway first."
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.LinkType) {
        throw "The demo gateway credential must be a regular file, not a directory or link: $Path"
    }
    if ($item.Length -lt 1 -or $item.Length -gt 65536) {
        throw "The demo gateway credential has an invalid size: $Path"
    }
    try {
        $document = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "The demo gateway credential is not valid JSON: $Path"
    }
    $token = [string]$document.token
    if ([string]::IsNullOrWhiteSpace($token) -or $token.Length -gt 8192) {
        throw "The demo gateway credential JSON does not contain a bounded token: $Path"
    }
}

if ($Action -eq 'stop') {
    Invoke-Docker ($demoArgs + @('stop', 'demo-gateway', 'demo-app'))
    exit 0
}
if ($Action -eq 'status') {
    Invoke-Docker ($demoArgs + @('ps'))
    exit 0
}
if ($Action -eq 'logs') {
    Invoke-Docker ($demoArgs + @('logs', '--tail', '100', 'demo-gateway', 'demo-app'))
    exit 0
}
function Invoke-DemoDeviceAccess {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('grant', 'revoke', 'list', 'check', 'set-user-scope')]
        [string]$AccessAction,
        [string]$SelectedDeviceId,
        [ValidateSet('any_authenticated_on_device', 'selected_identity')]
        [string]$UserScope,
        [string]$SelectedIdentityId,
        [string]$SelectedIdentityUsername
    )

    $arguments = $demoArgs + @(
        'run', '--rm', '--no-deps',
        '-e', 'DEMO_BOOTSTRAP_ENABLED=true',
        '-e', 'NODE_ENV=development',
        'api-a', 'node', 'dist/cli/demo-device-access.js',
        '--action', $AccessAction
    )
    if ($SelectedDeviceId) {
        $arguments += @('--device-id', $SelectedDeviceId)
    }
    if ($UserScope) {
        $arguments += @('--user-scope', $UserScope)
    }
    if ($SelectedIdentityId) {
        $arguments += @('--identity-id', $SelectedIdentityId)
    }
    if ($SelectedIdentityUsername) {
        $arguments += @('--identity-username', $SelectedIdentityUsername)
    }
    Invoke-Docker $arguments
}
function Convert-DemoJsonOutput {
    param(
        [Parameter(Mandatory)]
        [object[]]$Output,
        [Parameter(Mandatory)]
        [string]$Operation
    )

    $jsonLine = @($Output | ForEach-Object { [string]$_ } |
        Where-Object { $_.TrimStart().StartsWith('{', [StringComparison]::Ordinal) }) |
        Select-Object -Last 1
    if (-not $jsonLine) {
        throw "$Operation did not return a JSON record."
    }
    return $jsonLine | ConvertFrom-Json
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
function Get-DemoGatewayPolicyEpoch {
    param(
        [Parameter(Mandatory)]
        $Record,
        [Parameter(Mandatory)]
        [string]$Operation
    )

    $epoch = [long]($Record.gateway_policy_epoch)
    if ($epoch -le 0) {
        throw "$Operation returned no positive gateway_policy_epoch."
    }
    return $epoch
}
function Assert-DemoAccessDecision {
    param(
        [Parameter(Mandatory)]
        [object[]]$Output,
        [Parameter(Mandatory)]
        [string]$Operation,
        [Parameter(Mandatory)]
        [ValidateSet('allow', 'deny')]
        [string]$ExpectedDecision
    )

    $record = Convert-DemoJsonOutput -Output $Output -Operation $Operation
    $actual = [string]($record.decision.decision)
    if ($actual -ne $ExpectedDecision) {
        $reason = [string]($record.decision.reason)
        throw "$Operation expected decision $ExpectedDecision but received $actual ($reason)."
    }
    return $record
}
function Resolve-DemoDeviceId {
    param(
        [string]$SelectedDeviceId,
        [string]$SelectedDeviceExternalId,
        [Parameter(Mandatory)]
        [string]$Operation
    )

    if ($SelectedDeviceId) {
        return $SelectedDeviceId
    }
    if (-not $SelectedDeviceExternalId) {
        throw "-DeviceId or -DeviceExternalId is required for $Operation."
    }
    $inventory = Join-Path $runtime 'devices.tsv'
    if (-not (Test-Path -LiteralPath $inventory -PathType Leaf)) {
        throw 'devices.tsv was not found. Run setup first.'
    }
    $matches = @(Get-Content -LiteralPath $inventory | ForEach-Object {
            $parts = $_ -split "`t"
            if ($parts.Count -ge 2 -and $parts[1] -eq $SelectedDeviceExternalId) { $parts[0] }
        } | Where-Object { $_ })
    if ($matches.Count -ne 1) {
        throw "Expected exactly one devices.tsv entry for external id $SelectedDeviceExternalId."
    }
    return $matches[0]
}
function Get-DemoDeviceInventory {
    $inventory = Join-Path $runtime 'devices.tsv'
    if (-not (Test-Path -LiteralPath $inventory -PathType Leaf)) {
        throw 'devices.tsv was not found. Run setup first.'
    }
    $records = @(Get-Content -LiteralPath $inventory | ForEach-Object {
            $parts = $_ -split "`t"
            if ($parts.Count -ge 2 -and $parts[0] -and $parts[1]) {
                [pscustomobject]@{
                    id = $parts[0]
                    external_id = $parts[1]
                    hostname = if ($parts.Count -ge 3) { $parts[2] } else { $parts[1] }
                    certificate_serial = if ($parts.Count -ge 4) { $parts[3] } else { $null }
                }
            }
        })
    if ($records.Count -eq 0) {
        throw 'devices.tsv contains no demo client records.'
    }
    return $records
}
if ($Action -eq 'access-list') {
    Invoke-DemoDeviceAccess -AccessAction 'list'
    exit 0
}
if ($Action -eq 'grant-device') {
    $resolvedDeviceId = Resolve-DemoDeviceId -SelectedDeviceId $DeviceId -SelectedDeviceExternalId $DeviceExternalId -Operation 'grant-device'
    Invoke-DemoDeviceAccess -AccessAction 'grant' -SelectedDeviceId $resolvedDeviceId
    exit 0
}
if ($Action -eq 'revoke-device') {
    $resolvedDeviceId = Resolve-DemoDeviceId -SelectedDeviceId $DeviceId -SelectedDeviceExternalId $DeviceExternalId -Operation 'revoke-device'
    Invoke-DemoDeviceAccess -AccessAction 'revoke' -SelectedDeviceId $resolvedDeviceId
    exit 0
}
if ($Action -eq 'check-access') {
    $resolvedDeviceId = Resolve-DemoDeviceId -SelectedDeviceId $DeviceId -SelectedDeviceExternalId $DeviceExternalId -Operation 'check-access'
    Invoke-DemoDeviceAccess -AccessAction 'check' -SelectedDeviceId $resolvedDeviceId -SelectedIdentityUsername $IdentityUsername
    exit 0
}
if ($Action -eq 'allow-any-user-on-device') {
    Invoke-DemoDeviceAccess -AccessAction 'set-user-scope' -UserScope 'any_authenticated_on_device'
    exit 0
}
if ($Action -eq 'restrict-to-identity') {
    if (-not $IdentityId) { throw '-IdentityId is required for restrict-to-identity.' }
    Invoke-DemoDeviceAccess -AccessAction 'set-user-scope' -UserScope 'selected_identity' -SelectedIdentityId $IdentityId
    exit 0
}
function Get-DemoEnvironmentValue {
    param(
        [Parameter(Mandatory)]
        [string]$Name
    )

    $prefix = "$Name="
    $matches = @(Get-Content $envFile |
        Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) })
    if ($matches.Count -ne 1) {
        throw "The demo environment must contain exactly one $Name value."
    }

    $value = $matches[0].Substring($prefix.Length)
    if ([string]::IsNullOrWhiteSpace($value)) {
        throw "The demo environment contains an empty $Name value."
    }
    return $value
}

function Resolve-DemoClientDirectory {
    param(
        [string]$SelectedDeviceId,
        [string]$SelectedDeviceExternalId
    )

    if ($SelectedDeviceExternalId) {
        $directory = Join-Path (Join-Path $runtime 'clients') $SelectedDeviceExternalId
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
            throw "Client directory was not found for external id $SelectedDeviceExternalId."
        }
        return $directory
    }

    if (-not $SelectedDeviceId) {
        throw '-DeviceId or -DeviceExternalId is required for verify-tunnel.'
    }
    $inventory = Join-Path $runtime 'devices.tsv'
    if (-not (Test-Path -LiteralPath $inventory -PathType Leaf)) {
        throw 'devices.tsv was not found. Run setup first.'
    }
    $matches = @(Get-Content -LiteralPath $inventory | ForEach-Object {
            $parts = $_ -split "`t"
            if ($parts.Count -ge 2 -and $parts[0] -eq $SelectedDeviceId) { $parts[1] }
        } | Where-Object { $_ })
    if ($matches.Count -ne 1) {
        throw "Expected exactly one devices.tsv entry for device id $SelectedDeviceId."
    }
    $directory = Join-Path (Join-Path $runtime 'clients') $matches[0]
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "Client directory was not found for device id $SelectedDeviceId."
    }
    return $directory
}

$publicFqdn = Get-DemoEnvironmentValue -Name 'PUBLIC_FQDN'
$publicBaseUrl = Get-DemoEnvironmentValue -Name 'PUBLIC_BASE_URL'
$httpsBindAddress = Get-DemoEnvironmentValue -Name 'HTTPS_BIND_ADDRESS'
$httpsPort = Get-DemoEnvironmentValue -Name 'HTTPS_PORT'
$tunnelBindAddress = Get-DemoEnvironmentValue -Name 'DEMO_TUNNEL_BIND_ADDRESS'
$demoLanCidr = Get-DemoEnvironmentValue -Name 'METRICS_ALLOW_CIDR'
if (-not $LanAddress) {
    $LanAddress = $httpsBindAddress
}
if ($LanAddress -ne $httpsBindAddress -or
    $LanAddress -ne $tunnelBindAddress) {
    throw 'LanAddress must exactly match the previously commissioned HTTPS and tunnel listener bind addresses. In-place address changes are unsupported.'
}
if ($httpsPort -cne '8443' -or
    $publicBaseUrl -cne "https://${publicFqdn}:8443") {
    throw 'The commissioned HTTPS_PORT and PUBLIC_BASE_URL must exactly match PUBLIC_FQDN on the TCP 8443 demo listener.'
}

function Resolve-DemoClientBundleInstaller {
    param(
        [string]$SelectedDeviceId,
        [string]$SelectedDeviceExternalId,
        [string]$SelectedClientBundlePath
    )

    if ($SelectedClientBundlePath -and ($SelectedDeviceId -or $SelectedDeviceExternalId)) {
        throw '-ClientBundlePath cannot be combined with -DeviceId or -DeviceExternalId for diagnose-client-bundle.'
    }

    if ($SelectedClientBundlePath) {
        if (-not (Test-Path -LiteralPath $SelectedClientBundlePath)) {
            throw "Client bundle path was not found: $SelectedClientBundlePath"
        }
        $item = Get-Item -LiteralPath $SelectedClientBundlePath -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq [IO.FileAttributes]::ReparsePoint) {
            throw "Client bundle path must not be a symlink or reparse point: $SelectedClientBundlePath"
        }
        if ($item.PSIsContainer) {
            return Resolve-RegularNonSymlinkFile `
                -Path (Join-Path $item.FullName 'install-secure-app-client.ps1') `
                -Description 'Client bundle installer'
        }
        if ($item.Name -cne 'install-secure-app-client.ps1') {
            throw '-ClientBundlePath must be a generated client bundle directory or install-secure-app-client.ps1.'
        }
        return Resolve-RegularNonSymlinkFile -Path $item.FullName -Description 'Client bundle installer'
    }

    $clientDirectory = Resolve-DemoClientDirectory `
        -SelectedDeviceId $SelectedDeviceId `
        -SelectedDeviceExternalId $SelectedDeviceExternalId
    $directoryItem = Get-Item -LiteralPath $clientDirectory -Force -ErrorAction Stop
    if (($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq [IO.FileAttributes]::ReparsePoint) {
        throw "Client bundle directory must not be a symlink or reparse point: $clientDirectory"
    }
    return Resolve-RegularNonSymlinkFile `
        -Path (Join-Path $clientDirectory 'install-secure-app-client.ps1') `
        -Description 'Client bundle installer'
}

function Invoke-DemoClientBundleDiagnosis {
    param(
        [string]$SelectedDeviceId,
        [string]$SelectedDeviceExternalId,
        [string]$SelectedClientBundlePath,
        [switch]$RequirePromptFreeRoot
    )

    $installer = Resolve-DemoClientBundleInstaller `
        -SelectedDeviceId $SelectedDeviceId `
        -SelectedDeviceExternalId $SelectedDeviceExternalId `
        -SelectedClientBundlePath $SelectedClientBundlePath
    $powerShell = [IO.Path]::GetFullPath(
        [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    )
    if (-not (Test-Path -LiteralPath $powerShell -PathType Leaf)) {
        throw 'The trusted Windows PowerShell executable is unavailable.'
    }

    $installerArguments = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $installer,
        '-ServerAddress', $LanAddress,
        '-DiagnoseOnly'
    )
    if ($RequirePromptFreeRoot) {
        $installerArguments += '-RequirePromptFreeDemoRoot'
    }

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
    $process.StartInfo.FileName = $powerShell
    $process.StartInfo.Arguments = (($installerArguments | ForEach-Object { ConvertTo-CommandLineArgument -Value ([string]$_) }) -join ' ')
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.RedirectStandardError = $true
    $process.StartInfo.CreateNoWindow = $true
    [void]$process.Start()
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    $exitCode = $process.ExitCode
    $stdoutLines = @()
    if ($stdout) { $stdoutLines = @($stdout -split "`r?`n" | Where-Object { $_ -ne '' }) }
    $stderrLines = @()
    if ($stderr) { $stderrLines = @($stderr -split "`r?`n" | Where-Object { $_ -ne '' }) }
    $outputLines = @($stdoutLines + $stderrLines)
    $jsonLine = @($stdoutLines |
        Where-Object { $_.TrimStart().StartsWith('{', [StringComparison]::Ordinal) } |
        Select-Object -Last 1)
    if ($jsonLine.Count -eq 0) {
        throw "Client bundle diagnosis returned no JSON. Output: $($outputLines -join ' | ')"
    }
    $diagnosis = $jsonLine[-1] | ConvertFrom-Json

    $requiredEvidencePresent = [bool](
        [bool]$diagnosis.required_files_present -and
        [bool]$diagnosis.integrity_manifest_verified -and
        [bool]$diagnosis.bundled_password_shape_valid -and
        [bool]$diagnosis.pfx_password_matches_any_bundle -and
        -not [bool]$diagnosis.certificate_import_attempted
    )
    $requiredDemoTcpReachabilityPresent = [bool](
        [bool]$diagnosis.admin_portal_tcp_reachable -and
        [bool]$diagnosis.protected_application_tcp_reachable
    )
    $promptFreeDemoRootReady = [bool]$diagnosis.prompt_free_demo_root_ready
    $readyForBrowserDemo = [bool](
        $requiredEvidencePresent -and
        $requiredDemoTcpReachabilityPresent
    )

    [pscustomobject]@{
        action = 'diagnose-client-bundle'
        server_address = $LanAddress
        client_bundle_installer = (Resolve-Path -LiteralPath $installer).Path
        bundle_directory = (Split-Path -Parent -Path $installer)
        required_evidence_present = $requiredEvidencePresent
        required_demo_tcp_reachability_present = $requiredDemoTcpReachabilityPresent
        require_prompt_free_demo_root = [bool]$RequirePromptFreeRoot
        prompt_free_demo_root_ready = $promptFreeDemoRootReady
        demo_root_installation_mode = [string]$diagnosis.demo_root_installation_mode
        ready_for_browser_demo = $readyForBrowserDemo
        installer_exit_code = [int]$exitCode
        diagnosis = $diagnosis
        browser_400_guidance = 'A browser 400 usually means the wrong scheme, host, or port was opened. Use https://<commissioned-LAN-address>:8443/ for the admin portal and https://<commissioned-LAN-address>:9443/ for the protected app after this certificate is installed.'
        listener_reachability_guidance = 'For a live browser demo, both TCP 8443 and TCP 9443 must be reachable from the client PC. If only 8443 works, rerun configure-demo-firewall.ps1 on the administrator host and confirm the protected application gateway is running.'
        root_trust_guidance = 'For a prompt-free browser demo, the demo root must already be trusted through GPO/MDM or this installer must run elevated as the same Windows user who will browse the protected app. Do not ask an ordinary user to approve an unknown root-certificate dialog.'
        next_step = if (-not $requiredEvidencePresent) {
            'Copy the complete per-device bundle again from deploy\runtime\tunnel\clients\<device-external-id>; do not type a new PFX password or mix files from different setup runs.'
        }
        elseif (-not $requiredDemoTcpReachabilityPresent) {
            'Fix LAN listener/firewall reachability for both TCP 8443 and TCP 9443 before the browser demo. Run configure-demo-firewall.ps1 on the administrator host and verify the demo gateway is running.'
        }
        elseif (-not $promptFreeDemoRootReady) {
            'Bundle and TCP readiness passed. To make installation prompt-free, predeploy the demo root through GPO/MDM or rerun the installer from an elevated PowerShell as the same Windows user who will browse the protected app; do not ask the user to approve a root-certificate prompt.'
        }
        else {
            'Copy/use this exact complete bundle on the matching client PC. If the browser shows 400, use the HTTPS URLs and ports from diagnosis.browser_url_guidance.'
        }
        result = if ($RequirePromptFreeRoot -and -not $promptFreeDemoRootReady) {
            'prompt_free_demo_root_required'
        }
        elseif ($exitCode -eq 0 -and $readyForBrowserDemo) {
            'success'
        }
        elseif ($exitCode -eq 0 -and $requiredEvidencePresent) {
            'partial_network_reachability'
        }
        else {
            'failed'
        }
    } | ConvertTo-Json -Compress -Depth 8

    if ($RequirePromptFreeRoot -and
        -not $promptFreeDemoRootReady -and
        $requiredEvidencePresent -and
        $requiredDemoTcpReachabilityPresent) {
        throw "Client bundle diagnosis did not prove prompt-free demo root readiness for $installer. Predeploy the demo root through GPO/MDM or rerun from an elevated PowerShell as the same browser user."
    }
    if ($exitCode -ne 0) {
        throw "Client bundle diagnosis failed for $installer."
    }
    if ($RequirePromptFreeRoot -and -not $promptFreeDemoRootReady) {
        throw "Client bundle diagnosis did not prove prompt-free demo root readiness for $installer. Predeploy the demo root through GPO/MDM or rerun from an elevated PowerShell as the same browser user."
    }
    if (-not $requiredEvidencePresent) {
        throw "Client bundle diagnosis did not prove complete integrity-verified no-import PFX/password readiness for $installer."
    }
}

if ($Action -eq 'diagnose-client-bundle') {
    Invoke-DemoClientBundleDiagnosis `
        -SelectedDeviceId $DeviceId `
        -SelectedDeviceExternalId $DeviceExternalId `
        -SelectedClientBundlePath $ClientBundlePath `
        -RequirePromptFreeRoot:$RequirePromptFreeDemoRoot
    exit 0
}

function Invoke-SecureTunnelVerification {
    param(
        [string]$SelectedDeviceId,
        [string]$SelectedDeviceExternalId,
        [Parameter(Mandatory)]
        [ValidateSet('allow', 'deny', 'any')]
        [string]$SelectedExpectedDecision,
        [long]$SelectedExpectedGatewayPolicyEpoch = 0,
        [string]$SelectedLoginUsername,
        [string]$SelectedLoginPasswordFile,
        [string]$SelectedLoginMfaCode,
        [string]$SelectedLoginTotpSecretFile,
        [string]$SelectedExpectedIdentityId,
        [string]$SelectedExpectedIdentitySource
    )

    if ($SelectedExpectedGatewayPolicyEpoch -lt 0) {
        throw '-ExpectedGatewayPolicyEpoch must be zero or a positive integer.'
    }
    $clientDirectory = Resolve-DemoClientDirectory -SelectedDeviceId $SelectedDeviceId -SelectedDeviceExternalId $SelectedDeviceExternalId
    $clientPfx = Join-Path $clientDirectory 'device-client.pfx'
    $tunnelCa = Join-Path $runtime 'tunnel-ca.pem'
    $passwordFile = Join-Path $runtime 'client-bundle-password.txt'
    foreach ($path in @($clientPfx, $tunnelCa, $passwordFile)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Required tunnel verification file is missing: $path"
        }
    }
    $previousClientPfx = $env:DEMO_CLIENT_PFX
    $previousTunnelCa = $env:DEMO_TUNNEL_CA
    $previousPasswordFile = $env:DEMO_CLIENT_PASSWORD_FILE
    $previousTunnelHost = $env:DEMO_TUNNEL_HOST
    $previousExpectedDecision = $env:DEMO_EXPECTED_DECISION
    $previousExpectedGatewayPolicyEpoch = $env:DEMO_EXPECTED_GATEWAY_POLICY_EPOCH
    $previousLoginUsername = $env:DEMO_TUNNEL_LOGIN_USERNAME
    $previousLoginPasswordFile = $env:DEMO_TUNNEL_LOGIN_PASSWORD_FILE
    $previousLoginMfaCode = $env:DEMO_TUNNEL_LOGIN_MFA_CODE
    $previousLoginTotpSecretFile = $env:DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE
    $previousExpectedIdentityId = $env:DEMO_EXPECTED_IDENTITY_ID
    $previousExpectedIdentitySource = $env:DEMO_EXPECTED_IDENTITY_SOURCE
    try {
        $env:DEMO_CLIENT_PFX = (Resolve-Path -LiteralPath $clientPfx).Path
        $env:DEMO_TUNNEL_CA = (Resolve-Path -LiteralPath $tunnelCa).Path
        $env:DEMO_CLIENT_PASSWORD_FILE = (Resolve-Path -LiteralPath $passwordFile).Path
        $env:DEMO_TUNNEL_HOST = $LanAddress
        $env:DEMO_EXPECTED_DECISION = $SelectedExpectedDecision
        if ($SelectedExpectedGatewayPolicyEpoch -gt 0) {
            $env:DEMO_EXPECTED_GATEWAY_POLICY_EPOCH = [string]$SelectedExpectedGatewayPolicyEpoch
        }
        else {
            $env:DEMO_EXPECTED_GATEWAY_POLICY_EPOCH = $null
        }
        if ($SelectedLoginUsername -or $SelectedLoginPasswordFile -or $SelectedLoginMfaCode -or $SelectedLoginTotpSecretFile) {
            $selectedLoginMfaInputCount = 0
            if ($SelectedLoginMfaCode) { $selectedLoginMfaInputCount++ }
            if ($SelectedLoginTotpSecretFile) { $selectedLoginMfaInputCount++ }
            if (-not $SelectedLoginUsername -or -not $SelectedLoginPasswordFile -or $selectedLoginMfaInputCount -ne 1) {
                throw '-LoginUsername, -LoginPasswordFile, and exactly one of -LoginMfaCode or -LoginTotpSecretFile must be supplied together.'
            }
            $resolvedLoginPasswordFile = Resolve-RegularNonSymlinkFile -Path $SelectedLoginPasswordFile -Description 'Login password file'
            if ($SelectedLoginMfaCode -and $SelectedLoginMfaCode -notmatch '^\d{6}$') {
                throw '-LoginMfaCode must be a six-digit code.'
            }
            $resolvedLoginTotpSecretFile = $null
            if ($SelectedLoginTotpSecretFile) {
                $resolvedLoginTotpSecretFile = Resolve-RegularNonSymlinkFile -Path $SelectedLoginTotpSecretFile -Description 'Login TOTP secret file'
            }
            $env:DEMO_TUNNEL_LOGIN_USERNAME = $SelectedLoginUsername
            $env:DEMO_TUNNEL_LOGIN_PASSWORD_FILE = $resolvedLoginPasswordFile
            $env:DEMO_TUNNEL_LOGIN_MFA_CODE = if ($SelectedLoginMfaCode) { $SelectedLoginMfaCode } else { $null }
            $env:DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE = if ($resolvedLoginTotpSecretFile) { $resolvedLoginTotpSecretFile } else { $null }
        }
        else {
            $env:DEMO_TUNNEL_LOGIN_USERNAME = $null
            $env:DEMO_TUNNEL_LOGIN_PASSWORD_FILE = $null
            $env:DEMO_TUNNEL_LOGIN_MFA_CODE = $null
            $env:DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE = $null
        }
        $env:DEMO_EXPECTED_IDENTITY_ID = if ($SelectedExpectedIdentityId) { $SelectedExpectedIdentityId } else { $null }
        $env:DEMO_EXPECTED_IDENTITY_SOURCE = if ($SelectedExpectedIdentitySource) { $SelectedExpectedIdentitySource } else { $null }
        & node (Join-Path $PSScriptRoot 'test-secure-app-demo.mjs')
        if ($LASTEXITCODE -ne 0) { throw 'Secure tunnel verification failed.' }
    }
    finally {
        $env:DEMO_CLIENT_PFX = $previousClientPfx
        $env:DEMO_TUNNEL_CA = $previousTunnelCa
        $env:DEMO_CLIENT_PASSWORD_FILE = $previousPasswordFile
        $env:DEMO_TUNNEL_HOST = $previousTunnelHost
        $env:DEMO_EXPECTED_DECISION = $previousExpectedDecision
        $env:DEMO_EXPECTED_GATEWAY_POLICY_EPOCH = $previousExpectedGatewayPolicyEpoch
        $env:DEMO_TUNNEL_LOGIN_USERNAME = $previousLoginUsername
        $env:DEMO_TUNNEL_LOGIN_PASSWORD_FILE = $previousLoginPasswordFile
        $env:DEMO_TUNNEL_LOGIN_MFA_CODE = $previousLoginMfaCode
        $env:DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE = $previousLoginTotpSecretFile
        $env:DEMO_EXPECTED_IDENTITY_ID = $previousExpectedIdentityId
        $env:DEMO_EXPECTED_IDENTITY_SOURCE = $previousExpectedIdentitySource
    }
}

function Invoke-DirectNoCertificateDenial {
    $tunnelCa = Join-Path $runtime 'tunnel-ca.pem'
    if (-not (Test-Path -LiteralPath $tunnelCa -PathType Leaf)) {
        throw "Required tunnel CA file is missing: $tunnelCa"
    }
    $previousTunnelCa = $env:DEMO_TUNNEL_CA
    $previousTunnelHost = $env:DEMO_TUNNEL_HOST
    try {
        $env:DEMO_TUNNEL_CA = (Resolve-Path -LiteralPath $tunnelCa).Path
        $env:DEMO_TUNNEL_HOST = $LanAddress
        & node (Join-Path $PSScriptRoot 'test-secure-app-direct-deny.mjs')
        if ($LASTEXITCODE -ne 0) { throw 'Direct no-certificate denial verification failed.' }
    }
    finally {
        $env:DEMO_TUNNEL_CA = $previousTunnelCa
        $env:DEMO_TUNNEL_HOST = $previousTunnelHost
    }
}

if ($Action -eq 'verify-tunnel') {
    Invoke-SecureTunnelVerification `
        -SelectedDeviceId $DeviceId `
        -SelectedDeviceExternalId $DeviceExternalId `
        -SelectedExpectedDecision $ExpectedDecision `
        -SelectedExpectedGatewayPolicyEpoch $ExpectedGatewayPolicyEpoch
    exit 0
}

if ($Action -eq 'verify-tunnel-login') {
    if (-not $LoginUsername) { throw '-LoginUsername is required for verify-tunnel-login.' }
    if (-not $LoginPasswordFile) { throw '-LoginPasswordFile is required for verify-tunnel-login.' }
    $loginMfaInputCount = 0
    if ($LoginMfaCode) { $loginMfaInputCount++ }
    if ($LoginTotpSecretFile) { $loginMfaInputCount++ }
    if ($loginMfaInputCount -ne 1) { throw 'Exactly one of -LoginMfaCode or -LoginTotpSecretFile is required for verify-tunnel-login.' }
    if (-not $IdentityId) { throw '-IdentityId is required for verify-tunnel-login so the gateway identity header can be checked.' }
    Invoke-SecureTunnelVerification `
        -SelectedDeviceId $DeviceId `
        -SelectedDeviceExternalId $DeviceExternalId `
        -SelectedExpectedDecision $ExpectedDecision `
        -SelectedExpectedGatewayPolicyEpoch $ExpectedGatewayPolicyEpoch `
        -SelectedLoginUsername $LoginUsername `
        -SelectedLoginPasswordFile $LoginPasswordFile `
        -SelectedLoginMfaCode $LoginMfaCode `
        -SelectedLoginTotpSecretFile $LoginTotpSecretFile `
        -SelectedExpectedIdentityId $IdentityId `
        -SelectedExpectedIdentitySource 'demo-login'
    exit 0
}

if ($Action -eq 'verify-direct-denied') {
    Invoke-DirectNoCertificateDenial
    exit 0
}

if ($Action -eq 'verify-all-bundles') {
    Write-Host 'Verifying direct no-certificate access fails closed before testing client bundles...'
    Invoke-DirectNoCertificateDenial

    $records = @(Get-DemoDeviceInventory)
    $results = @()
    foreach ($record in $records) {
        Write-Host "Checking policy decision for $($record.external_id)..."
        $checkOutput = @(Invoke-DemoDeviceAccess -AccessAction 'check' -SelectedDeviceId $record.id)
        $checkOutput
        $check = Convert-DemoJsonOutput -Output $checkOutput -Operation "check-access $($record.external_id)"
        $expected = [string]($check.decision.decision)
        if ($expected -ne 'allow' -and $expected -ne 'deny') {
            throw "Policy check for $($record.external_id) did not return allow or deny."
        }
        $epoch = Get-DemoGatewayPolicyEpoch -Record $check -Operation "check-access $($record.external_id)"

        Write-Host "Verifying $($record.external_id) over encrypted tunnel as expected $expected at gateway policy epoch $epoch..."
        Invoke-SecureTunnelVerification `
            -SelectedDeviceExternalId $record.external_id `
            -SelectedExpectedDecision $expected `
            -SelectedExpectedGatewayPolicyEpoch $epoch

        $results += [pscustomobject]@{
            device_id = $record.id
            device_external_id = $record.external_id
            expected_decision = $expected
            gateway_policy_epoch = $epoch
        }
    }

    [pscustomobject]@{
        action = 'verify-all-bundles'
        direct_denial = 'verified'
        checked_bundles = $results.Count
        results = $results
        result = 'success'
    } | ConvertTo-Json -Compress -Depth 5
    exit 0
}

if ($Action -eq 'prove-access-toggle') {
    $resolvedDeviceId = Resolve-DemoDeviceId -SelectedDeviceId $DeviceId -SelectedDeviceExternalId $DeviceExternalId -Operation 'prove-access-toggle'
    Write-Host 'Verifying direct no-certificate access fails closed...'
    Invoke-DirectNoCertificateDenial

    Write-Host 'Granting exact demo device access...'
    $grantOutput = @(Invoke-DemoDeviceAccess -AccessAction 'grant' -SelectedDeviceId $resolvedDeviceId)
    $grantOutput
    $grant = Convert-DemoJsonOutput -Output $grantOutput -Operation 'grant-device'
    $grantEpoch = Get-DemoGatewayPolicyEpoch -Record $grant -Operation 'grant-device'

    Write-Host "Verifying allowed encrypted tunnel at gateway policy epoch $grantEpoch..."
    Invoke-SecureTunnelVerification `
        -SelectedDeviceId $DeviceId `
        -SelectedDeviceExternalId $DeviceExternalId `
        -SelectedExpectedDecision 'allow' `
        -SelectedExpectedGatewayPolicyEpoch $grantEpoch

    Write-Host 'Revoking exact demo device access...'
    $revokeOutput = @(Invoke-DemoDeviceAccess -AccessAction 'revoke' -SelectedDeviceId $resolvedDeviceId)
    $revokeOutput
    $revoke = Convert-DemoJsonOutput -Output $revokeOutput -Operation 'revoke-device'
    $revokeEpoch = Get-DemoGatewayPolicyEpoch -Record $revoke -Operation 'revoke-device'

    Write-Host "Verifying denied encrypted tunnel at gateway policy epoch $revokeEpoch..."
    Invoke-SecureTunnelVerification `
        -SelectedDeviceId $DeviceId `
        -SelectedDeviceExternalId $DeviceExternalId `
        -SelectedExpectedDecision 'deny' `
        -SelectedExpectedGatewayPolicyEpoch $revokeEpoch

    [pscustomobject]@{
        action = 'prove-access-toggle'
        device_id = $resolvedDeviceId
        device_external_id = $DeviceExternalId
        direct_denial = 'verified'
        grant_gateway_policy_epoch = $grantEpoch
        revoke_gateway_policy_epoch = $revokeEpoch
        final_state = 'revoked'
        result = 'success'
    } | ConvertTo-Json -Compress
    exit 0
}

if ($Action -eq 'prove-user-scope-toggle') {
    if (-not $IdentityId) { throw '-IdentityId is required for prove-user-scope-toggle.' }
    if (-not $IdentityUsername) { throw '-IdentityUsername is required for prove-user-scope-toggle.' }
    if (-not $OtherIdentityUsername) { throw '-OtherIdentityUsername is required for prove-user-scope-toggle.' }
    if ($IdentityUsername -eq $OtherIdentityUsername) { throw '-IdentityUsername and -OtherIdentityUsername must be different users.' }

    $resolvedDeviceId = Resolve-DemoDeviceId -SelectedDeviceId $DeviceId -SelectedDeviceExternalId $DeviceExternalId -Operation 'prove-user-scope-toggle'

    Write-Host 'Granting exact demo device access for user-scope proof...'
    $grantOutput = @(Invoke-DemoDeviceAccess -AccessAction 'grant' -SelectedDeviceId $resolvedDeviceId)
    $grantOutput
    $grant = Convert-DemoJsonOutput -Output $grantOutput -Operation 'grant-device'

    Write-Host 'Allowing any authenticated user on the approved device...'
    $allowAnyOutput = @(Invoke-DemoDeviceAccess -AccessAction 'set-user-scope' -UserScope 'any_authenticated_on_device')
    $allowAnyOutput
    $allowAny = Convert-DemoJsonOutput -Output $allowAnyOutput -Operation 'allow-any-user-on-device'
    $allowAnyEpoch = Get-DemoGatewayPolicyEpoch -Record $allowAny -Operation 'allow-any-user-on-device'

    Write-Host "Checking that $OtherIdentityUsername is allowed on the approved device at gateway policy epoch $allowAnyEpoch..."
    $otherAllowedOutput = @(Invoke-DemoDeviceAccess -AccessAction 'check' -SelectedDeviceId $resolvedDeviceId -SelectedIdentityUsername $OtherIdentityUsername)
    $otherAllowedOutput
    $otherAllowed = Assert-DemoAccessDecision -Output $otherAllowedOutput -Operation 'other-user-allowed-check' -ExpectedDecision 'allow'

    Write-Host "Restricting the approved device to $IdentityUsername..."
    $restrictOutput = @(Invoke-DemoDeviceAccess -AccessAction 'set-user-scope' -UserScope 'selected_identity' -SelectedIdentityId $IdentityId)
    $restrictOutput
    $restrict = Convert-DemoJsonOutput -Output $restrictOutput -Operation 'restrict-to-identity'
    $restrictEpoch = Get-DemoGatewayPolicyEpoch -Record $restrict -Operation 'restrict-to-identity'

    Write-Host "Checking that $IdentityUsername is still allowed at gateway policy epoch $restrictEpoch..."
    $selectedAllowedOutput = @(Invoke-DemoDeviceAccess -AccessAction 'check' -SelectedDeviceId $resolvedDeviceId -SelectedIdentityUsername $IdentityUsername)
    $selectedAllowedOutput
    $selectedAllowed = Assert-DemoAccessDecision -Output $selectedAllowedOutput -Operation 'selected-user-allowed-check' -ExpectedDecision 'allow'

    Write-Host "Checking that $OtherIdentityUsername is denied on the same approved device..."
    $otherDeniedOutput = @(Invoke-DemoDeviceAccess -AccessAction 'check' -SelectedDeviceId $resolvedDeviceId -SelectedIdentityUsername $OtherIdentityUsername)
    $otherDeniedOutput
    $otherDenied = Assert-DemoAccessDecision -Output $otherDeniedOutput -Operation 'other-user-denied-check' -ExpectedDecision 'deny'

    [pscustomobject]@{
        action = 'prove-user-scope-toggle'
        device_id = $resolvedDeviceId
        device_external_id = $DeviceExternalId
        selected_identity_id = $IdentityId
        selected_identity_username = $IdentityUsername
        other_identity_username = $OtherIdentityUsername
        grant_gateway_policy_epoch = Get-DemoGatewayPolicyEpoch -Record $grant -Operation 'grant-device'
        allow_any_gateway_policy_epoch = $allowAnyEpoch
        restrict_gateway_policy_epoch = $restrictEpoch
        other_user_allowed_reason = $otherAllowed.decision.reason
        selected_user_allowed_reason = $selectedAllowed.decision.reason
        other_user_denied_reason = $otherDenied.decision.reason
        final_user_scope = 'selected_identity'
        result = 'success'
    } | ConvertTo-Json -Compress
    exit 0
}

$firewallHelper = Join-Path $PSScriptRoot 'configure-demo-firewall.ps1'
$trustedPowerShell = [IO.Path]::GetFullPath(
    [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
)
$trustedPowerShellDirectory = Split-Path -Parent -Path $trustedPowerShell
if (-not (Test-Path -LiteralPath $firewallHelper -PathType Leaf) -or
    -not (Test-Path -LiteralPath $trustedPowerShell -PathType Leaf)) {
    throw 'The commissioned firewall helper or trusted Windows PowerShell executable is unavailable.'
}
Write-Host 'Validating the active LAN profile and applying exact demo firewall rules...'
$firewallExitCode = $null
Push-Location -LiteralPath $trustedPowerShellDirectory
try {
    & $trustedPowerShell `
        -NoProfile `
        -ExecutionPolicy Bypass `
        -File $firewallHelper `
        -LanAddress $LanAddress `
        -LanCidr $demoLanCidr
    $firewallExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}
if ($firewallExitCode -ne 0) {
    throw 'Exact demo firewall commissioning failed.'
}

if ($Action -eq 'start') {
    Assert-DemoGatewayTokenFile -Path $gatewayTokenPath
    Invoke-Docker ($demoArgs + @('up', '-d', 'demo-app', 'demo-gateway'))
    exit 0
}

New-Item -ItemType Directory -Force -Path $runtime | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $runtime 'clients') | Out-Null

Write-Host 'Building the audited policy bootstrap and restarting the API pair...'
Invoke-Docker ($baseArgs + @('build', 'api-a', 'api-b'))
Invoke-Docker ($baseArgs + @('--profile', 'operations', 'run', '--rm', 'migrate'))
Invoke-Docker ($baseArgs + @('up', '-d', '--no-deps', 'api-a', 'api-b'))

$bootstrapCommand = if ($Action -eq 'prepare-gateway') {
    'dist/cli/demo-device-inventory.js'
}
else {
    'dist/cli/demo-access.js'
}
$bootstrapOutput = & docker @($baseArgs + @('run', '--rm', '--no-deps', '-e', 'DEMO_BOOTSTRAP_ENABLED=true', '-e', 'NODE_ENV=development', 'api-a', 'node', $bootstrapCommand))
if ($LASTEXITCODE -ne 0) {
    if ($Action -eq 'prepare-gateway') {
        throw 'Demo device inventory failed while preparing gateway materials.'
    }
    throw 'Demo application policy bootstrap failed.'
}
$bootstrapLine = $bootstrapOutput | Where-Object { $_ -match '^\{' } | Select-Object -Last 1
if (-not $bootstrapLine) { throw 'Demo gateway preparation returned no JSON record.' }
$bootstrap = $bootstrapLine | ConvertFrom-Json

$envLines = [System.Collections.Generic.List[string]](Get-Content $envFile)
$removedConfiguredIdentity = $false
for ($index = $envLines.Count - 1; $index -ge 0; $index--) {
    if ($envLines[$index] -like 'DEMO_TUNNEL_IDENTITY_ID=*') {
        $envLines.RemoveAt($index)
        $removedConfiguredIdentity = $true
    }
}
if ($removedConfiguredIdentity) {
    [System.IO.File]::WriteAllLines($envFile, $envLines, (New-Object System.Text.UTF8Encoding($false)))
}

if (Test-Path -LiteralPath $gatewayTokenPath -PathType Container) {
    $unexpectedEntries = @(Get-ChildItem -LiteralPath $gatewayTokenPath -Force -ErrorAction Stop)
    if ($unexpectedEntries.Count -ne 0) {
        throw "The demo gateway credential path is a non-empty directory and was not changed: $gatewayTokenPath"
    }
    # Docker creates an empty directory when a missing file-backed secret is
    # started too early. This exact empty placeholder is safe to repair.
    Remove-Item -LiteralPath $gatewayTokenPath -Force -ErrorAction Stop
}
if (-not (Test-Path -LiteralPath $gatewayTokenPath -PathType Leaf)) {
    Write-Host 'Issuing a least-privilege policy-decision token for the demo gateway...'
    $mount = ([System.IO.Path]::GetFullPath($runtime) -replace '\\', '/')
    $tokenName = "demo-tunnel-gateway-$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
    Invoke-Docker ($baseArgs + @('run', '--rm', '--no-deps', '--volume', "${mount}:/run/demo-output", 'api-a', 'node', 'dist/cli/bootstrap.js', 'gateway-token', '--name', $tokenName, '--expires-in-days', '30', '--output-file', '/run/demo-output/demo-gateway-token.json'))
}
Assert-DemoGatewayTokenFile -Path $gatewayTokenPath

$passwordPath = Join-Path $runtime 'client-bundle-password.txt'
if (-not (Test-Path $passwordPath)) {
    $bytes = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $bundlePassword = (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    [System.IO.File]::WriteAllText($passwordPath, $bundlePassword, (New-Object System.Text.UTF8Encoding($false)))
}

$inventoryLines = foreach ($device in $bootstrap.registered_devices) {
    "$($device.id)`t$($device.external_id)`t$($device.hostname)`t$($device.certificate_serial)"
}
[System.IO.File]::WriteAllLines((Join-Path $runtime 'devices.tsv'), $inventoryLines, (New-Object System.Text.UTF8Encoding($false)))

Write-Host 'Creating the tunnel CA, server certificates, and one client bundle per device...'
Invoke-Docker @('pull', 'alpine:3.22')
$runtimeMount = ([System.IO.Path]::GetFullPath($runtime) -replace '\\', '/')
$pkiMount = ([System.IO.Path]::GetFullPath((Join-Path $root 'demo\pki')) -replace '\\', '/')
Invoke-Docker @('run', '--rm', '--env', "DEMO_IP=$LanAddress", '--volume', "${runtimeMount}:/out", '--volume', "${pkiMount}:/templates:ro", 'alpine:3.22', 'sh', '/templates/generate-certificates.sh')

if ($Action -eq 'prepare-gateway') {
    Write-Host ''
    Write-Host 'Gateway token, TLS material, and per-device Stage 1 browser bundles are ready.' -ForegroundColor Green
    Write-Host "Client bundles: $runtime\clients" -ForegroundColor Green
    Write-Host 'No application or legacy allow policy was created. Use the administrator application-grant wizard next.' -ForegroundColor Green
    exit 0
}

Write-Host 'Building and starting the isolated HTTPS application and mutual-TLS gateway...'
Invoke-Docker ($demoArgs + @('build', 'demo-app', 'demo-gateway'))
Invoke-Docker ($demoArgs + @('up', '-d', 'demo-app', 'demo-gateway'))

$ready = $false
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    $health = docker inspect secure-transmission-demo-demo-gateway-1 --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' 2>$null
    if ($health -eq 'healthy') { $ready = $true; break }
    Start-Sleep -Seconds 1
}
if (-not $ready) { throw 'The demo gateway did not become healthy. Run this script with -Action logs.' }

Write-Host ''
Write-Host "Signup/signin portal: ${publicBaseUrl}/access/" -ForegroundColor Green
Write-Host "Enrolled-device mTLS broker: https://${LanAddress}:9444/" -ForegroundColor Green
Write-Host "Encrypted application URL: https://${LanAddress}:9443/" -ForegroundColor Green
Write-Host "Client bundles: $runtime\clients" -ForegroundColor Green
Write-Host 'Transfer exactly one complete matching client directory to each PC, then run install-secure-app-client.ps1 there.'
Write-Host 'The disposable demo installer reads its bundled password automatically; production enrollment does not use PFX files.' -ForegroundColor Yellow
