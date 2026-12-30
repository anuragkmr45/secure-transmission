#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateCount(1, 100)]
    [string[]]$CommissioningPath,
    [string]$ProductVersion = '0.1.14',
    [string]$LanAddress = '',
    [string]$PinnedServerName = 'secure-transmission.local',
    [int]$ControlPlanePort = 8443,
    [string]$BrokerServerName = '',
    [int]$BrokerPort = 9444,
    [int]$AdmissionPort = 9445,
    [string]$DemoGatewayId = 'demo-gateway-1',
    [string[]]$GatewayEndpoint = @(),
    [string[]]$BootstrapDnsAddress = @(),
    [switch]$AuthoritativeDns,
    [string]$WebTrustAnchorPath = '',
    [string]$TunnelTrustAnchorPath = '',
    [string]$DeviceIssuingTrustAnchorPath = '',
    [string]$ApplicationFqdn = 'restricted-app.campus.internal',
    [string]$ApplicationVip = '10.80.0.10',
    [int]$ApplicationPort = 9443,
    [string]$ProtectedNetwork = '10.80.0.0/24',
    [string]$ProtectedDnsAddress = '10.80.0.53',
    [string]$BatchOutputRoot = '',
    [switch]$LocalDevTrustedSigning,
    [switch]$AllowHostPolicyBlockedIceFallback,
    [switch]$AllowHostPolicyBlockedBuildSelfChecks,
    [string]$AdminApiBaseUri = '',
    [string]$AdminOrigin = '',
    [string]$AdminSessionCookiePath = '',
    [string]$AdminCsrfTokenPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$builderPath = Join-Path $PSScriptRoot 'build-windows-client-release.ps1'
$downloadRoot = Join-Path $repoRoot 'client\windows\artifacts\release'
$batchTimestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$batchNonce = [guid]::NewGuid().ToString('N').Substring(0, 8)

function Get-FileSha256 {
    param([Parameter(Mandatory)][string]$Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).
        Hash.ToLowerInvariant()
}

function Write-JsonFile {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$Path
    )

    [IO.File]::WriteAllText(
        $Path,
        (($Value | ConvertTo-Json -Depth 32) + [Environment]::NewLine),
        [Text.UTF8Encoding]::new($false))
}

function Resolve-WorkspaceFile {
    param([Parameter(Mandatory)][string]$Path)

    $candidate = $Path
    if (-not [IO.Path]::IsPathRooted($candidate)) {
        $candidate = Join-Path $repoRoot $candidate
    }
    $resolved = Resolve-Path -LiteralPath $candidate -ErrorAction Stop
    $fullPath = [IO.Path]::GetFullPath($resolved.Path)
    $workspacePrefix = $repoRoot.TrimEnd('\') + '\'
    if (-not $fullPath.StartsWith(
            $workspacePrefix,
            [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Commissioning path escapes the workspace or is not a file: $fullPath"
    }
    $item = Get-Item -LiteralPath $fullPath -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Commissioning records cannot be reparse points.'
    }
    return $fullPath
}

function Resolve-SecretFile {
    param([Parameter(Mandatory)][string]$Path)

    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    $fullPath = [IO.Path]::GetFullPath($resolved.Path)
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw 'An administrator credential input is not a regular file.'
    }
    $item = Get-Item -LiteralPath $fullPath -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        $item.Length -lt 32 -or
        $item.Length -gt 512) {
        throw 'An administrator credential input has an unsafe file shape.'
    }
    return $fullPath
}

function Read-CommissioningRecord {
    param([Parameter(Mandatory)][string]$Path)

    $fullPath = Resolve-WorkspaceFile -Path $Path
    $record = Get-Content -LiteralPath $fullPath -Raw | ConvertFrom-Json
    $expectedProperties = @(
        'bootstrap_authorization',
        'device_binding',
        'device_dns_name',
        'device_id',
        'expires_at',
        'kind',
        'release_id',
        'uninstall_key_verifier'
    )
    $actualProperties = @($record.PSObject.Properties.Name | Sort-Object)
    $deviceId = [guid]::Empty
    $deviceIdText = [string]$record.device_id
    $releaseId = [guid]::Empty
    $releaseIdText = [string]$record.release_id
    $deviceDnsName = ([string]$record.device_dns_name).ToLowerInvariant()
    $expiresAt = [DateTimeOffset]::MinValue
    $authorization = [string]$record.bootstrap_authorization
    if (@(Compare-Object `
            -ReferenceObject $expectedProperties `
            -DifferenceObject $actualProperties).Count -ne 0 -or
        [string]$record.kind -ne
            'secure-transmission.local-windows-device-bootstrap.v2' -or
        -not [guid]::TryParse($releaseIdText, [ref]$releaseId) -or
        $releaseId -eq [guid]::Empty -or
        $releaseIdText -cne $releaseId.ToString('D') -or
        $releaseIdText -notmatch
            '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$' -or
        -not [guid]::TryParse($deviceIdText, [ref]$deviceId) -or
        $deviceId -eq [guid]::Empty -or
        $deviceIdText -cne $deviceId.ToString('D') -or
        $deviceIdText -notmatch
            '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$' -or
        [uri]::CheckHostName($deviceDnsName) -ne [UriHostNameType]::Dns -or
        -not [DateTimeOffset]::TryParse(
            [string]$record.expires_at,
            [ref]$expiresAt) -or
        $expiresAt -le [DateTimeOffset]::UtcNow.AddMinutes(10) -or
        $expiresAt -gt [DateTimeOffset]::UtcNow.AddDays(1) -or
        $authorization -notmatch (
            '^stb1\.' + [regex]::Escape($deviceIdText) +
            '\.[0-9]{10}\.[0-9]{10}\.[A-Za-z0-9_-]{22}\.' +
            '[A-Za-z0-9_-]{43}$')) {
        throw "Commissioning record is invalid or expired: $fullPath"
    }

    $binding = $record.device_binding
    $verifier = $record.uninstall_key_verifier
    $expectedBindingProperties = @(
        'device_id',
        'digest_sha256',
        'hostname',
        'ipv4_address',
        'mac_address'
    )
    $expectedVerifierProperties = @(
        'device_id',
        'format',
        'iterations',
        'salt_base64url',
        'verifier_base64url',
        'version'
    )
    $bindingIpv4 = $null
    if ($null -eq $binding -or
        $null -eq $verifier -or
        @(Compare-Object `
            -ReferenceObject $expectedBindingProperties `
            -DifferenceObject @(
                $binding.PSObject.Properties.Name | Sort-Object)).Count -ne 0 -or
        @(Compare-Object `
            -ReferenceObject $expectedVerifierProperties `
            -DifferenceObject @(
                $verifier.PSObject.Properties.Name | Sort-Object)).Count -ne 0 -or
        [string]$binding.device_id -cne $deviceIdText -or
        [string]$verifier.device_id -cne $deviceIdText -or
        [string]$binding.hostname -cne $deviceDnsName -or
        [string]$binding.hostname -cne
            ([string]$binding.hostname).ToLowerInvariant() -or
        ([string]$binding.hostname).EndsWith('.') -or
        [uri]::CheckHostName([string]$binding.hostname) -ne
            [UriHostNameType]::Dns -or
        -not [Net.IPAddress]::TryParse(
            [string]$binding.ipv4_address,
            [ref]$bindingIpv4) -or
        $bindingIpv4.AddressFamily -ne
            [Net.Sockets.AddressFamily]::InterNetwork -or
        $bindingIpv4.ToString() -cne [string]$binding.ipv4_address -or
        [string]$binding.mac_address -cnotmatch
            '^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$' -or
        [string]$binding.digest_sha256 -cnotmatch '^[a-f0-9]{64}$' -or
        [string]$verifier.format -cne 'pbkdf2-sha256.v1' -or
        [int]$verifier.iterations -ne 310000 -or
        [int]$verifier.version -le 0 -or
        [string]$verifier.salt_base64url -cnotmatch '^[A-Za-z0-9_-]{22}$' -or
        [string]$verifier.verifier_base64url -cnotmatch
            '^[A-Za-z0-9_-]{43}$') {
        throw "Commissioning verifier or device binding is invalid: $fullPath"
    }

    return [pscustomobject]@{
        Path = $fullPath
        ReleaseId = $releaseId.ToString('D')
        DeviceId = $deviceId.ToString('D')
        DeviceIdN = $deviceId.ToString('N')
        DeviceDnsName = $deviceDnsName
        ExpiresAt = $expiresAt.ToUniversalTime()
        DeviceBindingDigest = [string]$binding.digest_sha256
        BindingHostname = [string]$binding.hostname
        BindingIpv4Address = [string]$binding.ipv4_address
        BindingMacAddress = [string]$binding.mac_address
        UninstallVerifierVersion = [int]$verifier.version
        UninstallVerifierFormat = [string]$verifier.format
        UninstallVerifierIterations = [int]$verifier.iterations
        UninstallVerifierSalt = [string]$verifier.salt_base64url
        UninstallVerifier = [string]$verifier.verifier_base64url
    }
}

function Get-RelativeDownloadPath {
    param([Parameter(Mandatory)][string]$Path)

    $rootPrefix = [IO.Path]::GetFullPath($downloadRoot).TrimEnd('\') + '\'
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not $fullPath.StartsWith(
            $rootPrefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'A generated package is outside the configured download root.'
    }
    $relativePath = $fullPath.Substring($rootPrefix.Length).Replace('\', '/')
    if ($relativePath -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$' -or
        $relativePath -match '(?:^|/)\.\.?($|/)') {
        throw 'A generated package has an unsafe registration path.'
    }
    return $relativePath
}

function Get-AdminRegistrationContext {
    if ([string]::IsNullOrWhiteSpace($AdminApiBaseUri)) {
        if (-not [string]::IsNullOrWhiteSpace($AdminSessionCookiePath) -or
            -not [string]::IsNullOrWhiteSpace($AdminCsrfTokenPath) -or
            -not [string]::IsNullOrWhiteSpace($AdminOrigin)) {
            throw 'AdminApiBaseUri is required when registration inputs are supplied.'
        }
        return $null
    }
    if ([string]::IsNullOrWhiteSpace($AdminSessionCookiePath) -or
        [string]::IsNullOrWhiteSpace($AdminCsrfTokenPath)) {
        throw (
            'AdminSessionCookiePath and AdminCsrfTokenPath are required for ' +
            'optional package registration.')
    }

    $baseUri = $null
    if (-not [uri]::TryCreate(
            $AdminApiBaseUri,
            [UriKind]::Absolute,
            [ref]$baseUri) -or
        $baseUri.Scheme -cne 'https' -or
        -not [string]::IsNullOrEmpty($baseUri.Query) -or
        -not [string]::IsNullOrEmpty($baseUri.Fragment) -or
        $baseUri.AbsolutePath.TrimEnd('/') -cne '/api/v1') {
        throw 'AdminApiBaseUri must be an HTTPS /api/v1 base URI.'
    }
    $origin = $baseUri.GetLeftPart([UriPartial]::Authority)
    if (-not [string]::IsNullOrWhiteSpace($AdminOrigin)) {
        $originUri = $null
        if (-not [uri]::TryCreate(
                $AdminOrigin,
                [UriKind]::Absolute,
                [ref]$originUri) -or
            $originUri.Scheme -cne 'https' -or
            $originUri.AbsolutePath -cne '/' -or
            -not [string]::IsNullOrEmpty($originUri.Query) -or
            -not [string]::IsNullOrEmpty($originUri.Fragment)) {
            throw 'AdminOrigin must be one HTTPS origin without a path.'
        }
        $origin = $originUri.GetLeftPart([UriPartial]::Authority)
    }
    $normalizedBaseUri = [uri]::new(
        $baseUri.GetLeftPart([UriPartial]::Authority) + '/api/v1/')

    $cookiePath = Resolve-SecretFile -Path $AdminSessionCookiePath
    $csrfPath = Resolve-SecretFile -Path $AdminCsrfTokenPath
    $sessionToken = [IO.File]::ReadAllText($cookiePath).Trim()
    $csrfToken = [IO.File]::ReadAllText($csrfPath).Trim()
    if ($sessionToken -notmatch '^st_session_[A-Za-z0-9_-]{43}$' -or
        $csrfToken -notmatch '^[A-Za-z0-9_-]{43}$') {
        throw 'Administrator credential files contain invalid values.'
    }

    $webSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $cookie = [Net.Cookie]::new('st_session', $sessionToken, '/api/v1', $baseUri.Host)
    $cookie.Secure = $true
    $cookie.HttpOnly = $true
    $webSession.Cookies.Add($cookie)
    return [pscustomobject]@{
        BaseUri = $normalizedBaseUri
        Origin = $origin
        CsrfToken = $csrfToken
        WebSession = $webSession
    }
}

function Register-DevicePackage {
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)][string]$ReleaseId,
        [Parameter(Mandatory)][string]$BindingSha256,
        [Parameter(Mandatory)][int]$UninstallKeyVersion,
        [Parameter(Mandatory)][string]$RelativePath,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][long]$ExpectedBytes
    )

    $endpoint = [uri]::new(
        $Context.BaseUri,
        "demo-onboarding/devices/$DeviceId/package")
    $body = @{
        relative_path = $RelativePath
        release_id = $ReleaseId
        binding_sha256 = $BindingSha256
        uninstall_key_version = $UninstallKeyVersion
        sha256 = $ExpectedSha256
        size_bytes = $ExpectedBytes
    } | ConvertTo-Json -Compress
    try {
        $response = Invoke-RestMethod `
            -Method Put `
            -Uri $endpoint `
            -WebSession $Context.WebSession `
            -Headers @{
                Origin = $Context.Origin
                'X-CSRF-Token' = $Context.CsrfToken
            } `
            -ContentType 'application/json' `
            -Body $body `
            -UseBasicParsing
    }
    catch {
        $statusCode = 'unavailable'
        if ($null -ne $_.Exception.Response) {
            try {
                $statusCode = [int]$_.Exception.Response.StatusCode
            }
            catch {
                $statusCode = 'unavailable'
            }
        }
        throw "Package registration failed for device $DeviceId (HTTP $statusCode)."
    }
    if ([string]$response.device_id -cne $DeviceId -or
        [string]$response.release_id -cne $ReleaseId -or
        [string]$response.relative_path -cne $RelativePath -or
        [string]$response.sha256 -cne $ExpectedSha256 -or
        [long]$response.size_bytes -ne $ExpectedBytes) {
        throw "Package registration response verification failed for device $DeviceId."
    }
    return $response
}

function Write-BatchRegistrationManifest {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Manifest
    )

    Write-JsonFile -Value $Manifest -Path $Path
    $manifestSha256 = Get-FileSha256 -Path $Path
    $hashPath = "$Path.sha256.txt"
    [IO.File]::WriteAllText(
        $hashPath,
        "$manifestSha256  $([IO.Path]::GetFileName($Path))`r`n",
        [Text.ASCIIEncoding]::new())
    return $manifestSha256
}

if (-not $LocalDevTrustedSigning) {
    throw 'LocalDevTrustedSigning is required for this demo batch command.'
}
if ($ProductVersion -notmatch '^\d+\.\d+\.\d+$') {
    throw 'ProductVersion must be a three-part numeric MSI version.'
}

$tokens = $null
$parseErrors = $null
[void][Management.Automation.Language.Parser]::ParseFile(
    $builderPath,
    [ref]$tokens,
    [ref]$parseErrors)
if (@($parseErrors).Count -ne 0) {
    throw 'The single-device release builder failed PowerShell parser validation.'
}

$records = @($CommissioningPath | ForEach-Object {
    Read-CommissioningRecord -Path $_
})
$deviceIds = [Collections.Generic.HashSet[string]]::new(
    [StringComparer]::OrdinalIgnoreCase)
$deviceDnsNames = [Collections.Generic.HashSet[string]]::new(
    [StringComparer]::OrdinalIgnoreCase)
foreach ($record in $records) {
    if (-not $deviceIds.Add($record.DeviceId) -or
        -not $deviceDnsNames.Add($record.DeviceDnsName)) {
        throw 'Batch commissioning records contain duplicate device identities.'
    }
}

$batchRoot = if ([string]::IsNullOrWhiteSpace($BatchOutputRoot)) {
    Join-Path `
        (Join-Path $downloadRoot 'batches') `
        "windows-client-batch-$ProductVersion-$batchTimestamp-$batchNonce"
}
else {
    $candidate = $BatchOutputRoot
    if (-not [IO.Path]::IsPathRooted($candidate)) {
        $candidate = Join-Path $repoRoot $candidate
    }
    [IO.Path]::GetFullPath($candidate)
}
$downloadPrefix = [IO.Path]::GetFullPath($downloadRoot).TrimEnd('\') + '\'
$batchRoot = [IO.Path]::GetFullPath($batchRoot)
if (-not $batchRoot.StartsWith(
        $downloadPrefix,
        [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $batchRoot)) {
    throw (
        'BatchOutputRoot must be a new directory inside the Windows client ' +
        'download root; existing outputs are never overwritten or deleted.')
}
$batchRelativeRoot = $batchRoot.Substring($downloadPrefix.Length).Replace('\', '/')
if ($batchRelativeRoot -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]*$' -or
    $batchRelativeRoot -match '(?:^|/)\.\.?($|/)') {
    throw 'BatchOutputRoot has an unsafe package registration path.'
}
New-Item -ItemType Directory -Path $batchRoot | Out-Null

$compiledPayloadRoot = Join-Path $batchRoot '.compiled-payload'
$registrationContext = Get-AdminRegistrationContext
$deviceResults = @()
$expectedCompiledPayloadSetSha256 = $null
for ($index = 0; $index -lt $records.Count; $index++) {
    $record = $records[$index]
    $discriminator = "device-$($record.DeviceIdN)"
    $builderArguments = @{
        CommissioningPath = $record.Path
        ProductVersion = $ProductVersion
        LanAddress = $LanAddress
        PinnedServerName = $PinnedServerName
        ControlPlanePort = $ControlPlanePort
        BrokerServerName = $BrokerServerName
        BrokerPort = $BrokerPort
        AdmissionPort = $AdmissionPort
        DemoGatewayId = $DemoGatewayId
        GatewayEndpoint = $GatewayEndpoint
        BootstrapDnsAddress = $BootstrapDnsAddress
        ApplicationFqdn = $ApplicationFqdn
        ApplicationVip = $ApplicationVip
        ApplicationPort = $ApplicationPort
        ProtectedNetwork = $ProtectedNetwork
        ProtectedDnsAddress = $ProtectedDnsAddress
        ArtifactOutputRoot = $batchRoot
        ReleaseDiscriminator = $discriminator
        LocalDevTrustedSigning = $true
        PreserveExistingReleaseArtifacts = $true
    }
    if ($AuthoritativeDns) {
        $builderArguments.AuthoritativeDns = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($WebTrustAnchorPath)) {
        $builderArguments.WebTrustAnchorPath = $WebTrustAnchorPath
    }
    if (-not [string]::IsNullOrWhiteSpace($TunnelTrustAnchorPath)) {
        $builderArguments.TunnelTrustAnchorPath = $TunnelTrustAnchorPath
    }
    if (-not [string]::IsNullOrWhiteSpace($DeviceIssuingTrustAnchorPath)) {
        $builderArguments.DeviceIssuingTrustAnchorPath =
            $DeviceIssuingTrustAnchorPath
    }
    if ($AllowHostPolicyBlockedIceFallback) {
        $builderArguments.AllowHostPolicyBlockedIceFallback = $true
    }
    if ($AllowHostPolicyBlockedBuildSelfChecks) {
        $builderArguments.AllowHostPolicyBlockedBuildSelfChecks = $true
    }
    if ($index -eq 0) {
        $builderArguments.CompiledPayloadOutputPath = $compiledPayloadRoot
    }
    else {
        $builderArguments.PreparedPayloadPath = $compiledPayloadRoot
    }

    & $builderPath @builderArguments

    $currentCompiledManifest = Get-Content `
        -LiteralPath (Join-Path `
            $compiledPayloadRoot `
            'compiled-payload-manifest.json') `
        -Raw |
        ConvertFrom-Json
    $currentCompiledPayloadSetSha256 =
        [string]$currentCompiledManifest.payload_set_sha256
    if ($currentCompiledPayloadSetSha256 -notmatch '^[a-f0-9]{64}$') {
        throw 'The shared compiled payload digest is invalid.'
    }
    if ($null -eq $expectedCompiledPayloadSetSha256) {
        $expectedCompiledPayloadSetSha256 = $currentCompiledPayloadSetSha256
    }
    elseif ($currentCompiledPayloadSetSha256 -cne
        $expectedCompiledPayloadSetSha256) {
        throw 'The shared compiled payload changed during batch assembly.'
    }

    $releaseCandidates = @(
        Get-ChildItem -LiteralPath $batchRoot -Directory |
            Where-Object {
                $_.Name -like "windows-client-$ProductVersion-local-*-$discriminator" -and
                (Test-Path -LiteralPath (
                    Join-Path $_.FullName 'release-manifest.json') -PathType Leaf)
            })
    if ($releaseCandidates.Count -ne 1) {
        throw "Could not identify one release for device $($record.DeviceId)."
    }
    $release = $releaseCandidates[0]
    $releaseManifestPath = Join-Path $release.FullName 'release-manifest.json'
    $releaseManifest = Get-Content -LiteralPath $releaseManifestPath -Raw |
        ConvertFrom-Json
    $releaseManifestExpiresAt = [DateTimeOffset]::Parse(
        [string]$releaseManifest.bootstrap_expires_at).ToUniversalTime()
    if ([string]$releaseManifest.release_id -cne $record.ReleaseId -or
        [int]$releaseManifest.uninstall_key_version -ne
            $record.UninstallVerifierVersion -or
        [string]$releaseManifest.commissioned_device_id -cne $record.DeviceId -or
        [string]$releaseManifest.commissioned_device_dns_name -cne
            $record.DeviceDnsName -or
        [string]$releaseManifest.device_binding_digest_sha256 -cne
            $record.DeviceBindingDigest -or
        $releaseManifestExpiresAt -ne $record.ExpiresAt -or
        [string]$releaseManifest.compiled_payload_set_sha256 -cne
            $expectedCompiledPayloadSetSha256) {
        throw "Release identity verification failed for device $($record.DeviceId)."
    }
    $bindingManifest = Get-Content -LiteralPath (
        Join-Path $release.FullName 'metadata\device-install-binding.json') `
        -Raw | ConvertFrom-Json
    $uninstallManifest = Get-Content -LiteralPath (
        Join-Path $release.FullName 'metadata\uninstall-authorization.json') `
        -Raw | ConvertFrom-Json
    $verificationManifest = Get-Content -LiteralPath (
        Join-Path $release.FullName 'metadata\release-verification.json') `
        -Raw | ConvertFrom-Json
    $verificationManifestExpiresAt = [DateTimeOffset]::Parse(
        [string]$verificationManifest.bootstrap_expires_at).ToUniversalTime()
    if ([string]$bindingManifest.deviceId -cne $record.DeviceId -or
        [string]$bindingManifest.hostname -cne $record.BindingHostname -or
        [string]$bindingManifest.ipv4Address -cne
            $record.BindingIpv4Address -or
        [string]$bindingManifest.macAddress -cne $record.BindingMacAddress -or
        [string]$bindingManifest.digestSha256 -cne
            $record.DeviceBindingDigest -or
        [string]$uninstallManifest.deviceId -cne $record.DeviceId -or
        [string]$uninstallManifest.format -cne
            $record.UninstallVerifierFormat -or
        [int]$uninstallManifest.iterations -ne
            $record.UninstallVerifierIterations -or
        [string]$uninstallManifest.saltBase64Url -cne
            $record.UninstallVerifierSalt -or
        [string]$uninstallManifest.verifierBase64Url -cne
            $record.UninstallVerifier -or
        [int]$uninstallManifest.version -ne
            $record.UninstallVerifierVersion -or
        [string]$verificationManifest.release_id -cne $record.ReleaseId -or
        [string]$verificationManifest.device_id -cne $record.DeviceId -or
        [string]$verificationManifest.package_upgrade_code -cne
            $record.DeviceId.ToUpperInvariant() -or
        [string]$verificationManifest.device_binding_digest_sha256 -cne
            $record.DeviceBindingDigest -or
        [int]$verificationManifest.uninstall_key_version -ne
            $record.UninstallVerifierVersion -or
        $verificationManifestExpiresAt -ne $record.ExpiresAt) {
        throw "Release metadata verification failed for device $($record.DeviceId)."
    }

    $archivePath = "$($release.FullName)-package.zip"
    $archiveHashPath = "$archivePath.sha256.txt"
    if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $archiveHashPath -PathType Leaf)) {
        throw "Release archive is missing for device $($record.DeviceId)."
    }
    $archiveSha256 = Get-FileSha256 -Path $archivePath
    $declaredSha256 = ([IO.File]::ReadAllText($archiveHashPath) -split '\s+')[0]
    if ($archiveSha256 -cne $declaredSha256) {
        throw "Release checksum verification failed for device $($record.DeviceId)."
    }
    $archive = Get-Item -LiteralPath $archivePath
    $relativePath = Get-RelativeDownloadPath -Path $archivePath
    $deviceResults += [ordered]@{
        release_id = $record.ReleaseId
        device_id = $record.DeviceId
        device_dns_name = $record.DeviceDnsName
        device_binding_digest_sha256 = $record.DeviceBindingDigest
        uninstall_verifier_version = $record.UninstallVerifierVersion
        bootstrap_expires_at = $record.ExpiresAt.ToString('o')
        release_label = [string]$releaseManifest.release_label
        relative_path = $relativePath
        sha256 = $archiveSha256
        size_bytes = [long]$archive.Length
        checksum_relative_path = Get-RelativeDownloadPath -Path $archiveHashPath
        registration = [ordered]@{
            status = if ($null -eq $registrationContext) {
                'not_requested'
            }
            else {
                'pending'
            }
        }
    }
}

$batchManifestPath = Join-Path $batchRoot 'package-registration-manifest.json'
$batchManifest = [ordered]@{
    kind = 'secure-transmission.windows-client.package-registration-batch.v1'
    generated_at_utc = [DateTime]::UtcNow.ToString('o')
    product_version = $ProductVersion
    security_label = 'PQC-grade architecture'
    hybrid_connection_status = 'fresh-verified-evidence-required'
    payload_compile_count = 1
    compiled_payload_set_sha256 = $expectedCompiledPayloadSetSha256
    registration_requested = $null -ne $registrationContext
    registration_endpoint = if ($null -eq $registrationContext) {
        $null
    }
    else {
        '/api/v1/demo-onboarding/devices/{device_id}/package'
    }
    device_count = $deviceResults.Count
    devices = $deviceResults
}

$registrationFailure = $null
if ($null -ne $registrationContext) {
    foreach ($deviceResult in $deviceResults) {
        try {
            $registered = Register-DevicePackage `
                -Context $registrationContext `
                -DeviceId $deviceResult.device_id `
                -ReleaseId $deviceResult.release_id `
                -BindingSha256 $deviceResult.device_binding_digest_sha256 `
                -UninstallKeyVersion $deviceResult.uninstall_verifier_version `
                -RelativePath $deviceResult.relative_path `
                -ExpectedSha256 $deviceResult.sha256 `
                -ExpectedBytes $deviceResult.size_bytes
            $deviceResult.registration = [ordered]@{
                status = 'registered'
                registered_at = [string]$registered.registered_at
            }
        }
        catch {
            $deviceResult.registration = [ordered]@{
                status = 'failed'
            }
            $registrationFailure = $_.Exception.Message
            break
        }
    }
}

$batchManifest.generated_at_utc = [DateTime]::UtcNow.ToString('o')
$batchManifestSha256 = Write-BatchRegistrationManifest `
    -Path $batchManifestPath `
    -Manifest $batchManifest
if ($null -ne $registrationFailure) {
    throw $registrationFailure
}

Write-Host ''
Write-Host 'Verified Windows client device batch created.'
Write-Host "Batch directory: $batchRoot"
Write-Host "Devices: $($deviceResults.Count)"
Write-Host 'Client payload compile count: 1'
Write-Host "Registration manifest: $batchManifestPath"
Write-Host "Registration manifest SHA-256: $batchManifestSha256"
Write-Host 'Security label: PQC-grade architecture'
