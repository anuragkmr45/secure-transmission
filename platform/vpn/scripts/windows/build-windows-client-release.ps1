[CmdletBinding()]
param(
    [string]$CommissioningPath = '',
    [string]$ProductVersion = '0.1.14',
    [string]$LanAddress = '',
    [string]$PinnedServerName = 'secure-transmission.local',
    [string]$BrokerServerName = '',
    [int]$BrokerPort = 9444,
    [int]$AdmissionPort = 9445,
    [string]$DemoGatewayId = 'demo-gateway-1',
    [string]$WebTrustAnchorPath = '',
    [string]$TunnelTrustAnchorPath = '',
    [string]$DeviceIssuingTrustAnchorPath = '',
    [string]$ApplicationFqdn = 'restricted-app.campus.internal',
    [string]$ApplicationVip = '10.80.0.10',
    [int]$ApplicationPort = 9443,
    [string]$ProtectedNetwork = '10.80.0.0/24',
    [string]$ProtectedDnsAddress = '10.80.0.53',
    [string]$ArtifactOutputRoot = '',
    [string]$ReleaseDiscriminator = '',
    [string]$PreparedPayloadPath = '',
    [string]$CompiledPayloadOutputPath = '',
    [switch]$PreserveExistingReleaseArtifacts,
    [switch]$LocalDevTrustedSigning,
    [switch]$AllowHostPolicyBlockedIceFallback,
    [switch]$AllowHostPolicyBlockedBuildSelfChecks,
    [switch]$ProductionSigning,
    [switch]$GenericPreEnrollment,

    [switch]$DemoStage1BrowserGateway,
    [switch]$DemoLocalCaHardwareKeyAssurance,
    [string]$ExpectedRaVerifierKeyId = '',
    [int]$ControlPlanePort = 8443,
    [string[]]$GatewayEndpoint = @(),
    [string[]]$BootstrapDnsAddress = @(),
    [switch]$AuthoritativeDns
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$envFile = Join-Path $repoRoot '.env.demo'
$clientRoot = Join-Path $repoRoot 'client\windows'
$javaClientRoot = Join-Path $repoRoot 'client\windows-java'
$installerRoot = Join-Path $clientRoot 'installer'
$templateRoot = Join-Path $PSScriptRoot 'release'
$defaultArtifactRoot = Join-Path $clientRoot 'artifacts\release'
$artifactRoot = if ([string]::IsNullOrWhiteSpace($ArtifactOutputRoot)) {
    $defaultArtifactRoot
}
else {
    $candidate = $ArtifactOutputRoot
    if (-not [IO.Path]::IsPathRooted($candidate)) {
        $candidate = Join-Path $repoRoot $candidate
    }
    [IO.Path]::GetFullPath($candidate)
}
$defaultArtifactPrefix =
    [IO.Path]::GetFullPath($defaultArtifactRoot).TrimEnd('\') + '\'
if (-not [string]::Equals(
        [IO.Path]::GetFullPath($artifactRoot).TrimEnd('\'),
        [IO.Path]::GetFullPath($defaultArtifactRoot).TrimEnd('\'),
        [StringComparison]::OrdinalIgnoreCase) -and
    -not [IO.Path]::GetFullPath($artifactRoot).StartsWith(
        $defaultArtifactPrefix,
        [StringComparison]::OrdinalIgnoreCase)) {
    throw (
        'ArtifactOutputRoot must remain within the Windows client release ' +
        "artifact root: $defaultArtifactRoot")
}
$timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$releaseSuffix = if ([string]::IsNullOrWhiteSpace($ReleaseDiscriminator)) {
    ''
}
else {
    "-$ReleaseDiscriminator"
}
$releaseMode = if ($GenericPreEnrollment) { 'generic' } else { 'local' }
$releaseLabel = "$ProductVersion-$releaseMode-$timestamp$releaseSuffix"
$releaseRoot =
    Join-Path $artifactRoot "windows-client-$releaseLabel"
$publishRoot = Join-Path $releaseRoot 'publish\win-x64'
$metadataRoot = Join-Path $releaseRoot 'metadata'
$installerOut = Join-Path $releaseRoot 'installer'
$verificationRoot =
    Join-Path $artifactRoot ('.verify-' + [guid]::NewGuid().ToString('N'))
$archiveVerificationRoot =
    Join-Path $artifactRoot ('.verify-archive-' + [guid]::NewGuid().ToString('N'))
$installerBuildRoot = Join-Path `
    ([IO.Path]::GetTempPath()) `
    ('secure-transmission-windows-installer-' + [guid]::NewGuid().ToString('N'))
$profileName = 'Secure Transmission Classical IKEv2'
$securityProfile = 'ikev2-classical-p384-aes256gcm-sha384-v1'
$securityLabel = 'PQC-grade architecture'
$placeholderCertificateSha256 = 'A' * 64
$maximumClientPackageBytes = 256MB
$requiredDotnetSdkVersion = '10.0.302'

function Resolve-RepoPath {
    param([Parameter(Mandatory)][string]$Path)

    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    $fullPath = [IO.Path]::GetFullPath($resolved.Path)
    $prefix = $repoRoot.TrimEnd('\') + '\'
    if (-not $fullPath.StartsWith(
            $prefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Resolved path escapes the repository: $fullPath"
    }
    return $fullPath
}

function Assert-WorkspacePath {
    param([Parameter(Mandatory)][string]$Path)

    $fullPath = [IO.Path]::GetFullPath($Path)
    $prefix = $repoRoot.TrimEnd('\') + '\'
    if (-not $fullPath.StartsWith(
            $prefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path escapes the repository workspace: $fullPath"
    }
    return $fullPath
}

function New-Directory {
    param([Parameter(Mandatory)][string]$Path)

    New-Item -ItemType Directory -Path $Path -Force | Out-Null
}

function ConvertFrom-CanonicalBase64Url {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][int]$ExpectedBytes
    )

    if ($Value -cnotmatch '^[A-Za-z0-9_-]+$' -or $Value.Contains('=')) {
        throw 'A device uninstall verifier contains invalid base64url.'
    }
    $padded = $Value.Replace('-', '+').Replace('_', '/')
    switch ($padded.Length % 4) {
        0 { }
        2 { $padded += '==' }
        3 { $padded += '=' }
        default { throw 'A device uninstall verifier contains invalid base64url.' }
    }
    try {
        [byte[]]$decoded = [Convert]::FromBase64String($padded)
    }
    catch {
        throw 'A device uninstall verifier contains invalid base64url.'
    }
    $roundTrip = [Convert]::ToBase64String($decoded).
        TrimEnd('=').
        Replace('+', '-').
        Replace('/', '_')
    if ($decoded.Length -ne $ExpectedBytes -or $roundTrip -cne $Value) {
        [Array]::Clear($decoded, 0, $decoded.Length)
        throw 'A device uninstall verifier contains invalid base64url.'
    }
    return $decoded
}

function Get-CanonicalDeviceBindingDigest {
    param(
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)][string]$Hostname,
        [Parameter(Mandatory)][string]$Ipv4Address,
        [Parameter(Mandatory)][string]$MacAddress
    )

    $canonical =
        '{"device_id":"' + $DeviceId + '","hostname":"' + $Hostname +
        '","ipv4_address":"' + $Ipv4Address + '","mac_address":"' +
        $MacAddress + '"}'
    [byte[]]$encoded = [Text.Encoding]::UTF8.GetBytes($canonical)
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return -join ($sha256.ComputeHash($encoded) | ForEach-Object {
            $_.ToString('x2')
        })
    }
    finally {
        [Array]::Clear($encoded, 0, $encoded.Length)
        $sha256.Dispose()
    }
}

function Remove-VerifiedDirectory {
    param([Parameter(Mandatory)][string]$Path)

    $fullPath = Assert-WorkspacePath -Path $Path
    if (Test-Path -LiteralPath $fullPath) {
        Remove-Item -LiteralPath $fullPath -Recurse -Force
    }
}

function Remove-VerifiedTemporaryDirectory {
    param([Parameter(Mandatory)][string]$Path)

    $fullPath = [IO.Path]::GetFullPath($Path)
    $tempPrefix =
        [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $fullPath.StartsWith(
            $tempPrefix,
            [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($fullPath) -notmatch
            '^secure-transmission-windows-installer-[a-f0-9]{32}$') {
        throw "Refusing to remove an unsafe temporary path: $fullPath"
    }
    if (Test-Path -LiteralPath $fullPath) {
        for ($attempt = 1; $attempt -le 15; $attempt++) {
            try {
                Remove-Item -LiteralPath $fullPath -Recurse -Force
                return
            }
            catch {
                if ($attempt -eq 15) {
                    Write-Warning (
                        'A transient file lock prevented cleanup of the ' +
                        "isolated MSI build stage: $fullPath")
                    return
                }
                Start-Sleep -Seconds 2
            }
        }
    }
}

function Get-FileSha256 {
    param([Parameter(Mandatory)][string]$Path)

    $hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256
    return $hash.Hash.ToLowerInvariant()
}

function Write-JsonFile {
    param(
        [Parameter(Mandatory)]$Value,
        [Parameter(Mandatory)][string]$Path
    )

    $encoding = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText(
        $Path,
        (($Value | ConvertTo-Json -Depth 32) + [Environment]::NewLine),
        $encoding)
}

function Get-DemoEnvironmentValue {
    param([Parameter(Mandatory)][string]$Name)

    if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) {
        return $null
    }

    $prefix = "$Name="
    foreach ($line in Get-Content -LiteralPath $envFile) {
        if ($line.StartsWith($prefix, [StringComparison]::Ordinal)) {
            return $line.Substring($prefix.Length)
        }
    }
    return $null
}

function Test-PrivateIpv4Address {
    param([Parameter(Mandatory)][Net.IPAddress]$Address)

    $bytes = $Address.GetAddressBytes()
    return (
        $bytes[0] -eq 10 -or
        ($bytes[0] -eq 172 -and
            $bytes[1] -ge 16 -and
            $bytes[1] -le 31) -or
        ($bytes[0] -eq 192 -and $bytes[1] -eq 168))
}

function Resolve-TunnelGatewayEndpoints {
    param(
        [AllowEmptyCollection()][string[]]$Values,
        [Parameter(Mandatory)][string]$FallbackGatewayId,
        [Parameter(Mandatory)][string]$FallbackAddress
    )

    # Windows PowerShell 5.1 enumerates a one-item array emitted by an `if`
    # expression when assigning it, leaving a scalar string under StrictMode.
    # Wrap the complete expression so Count remains defined for one endpoint.
    $requested = @(
        if ($null -eq $Values -or @($Values).Count -eq 0) {
            "$FallbackGatewayId=$FallbackAddress"
        }
        else {
            $Values
        }
    )
    if ($requested.Count -lt 1 -or $requested.Count -gt 16) {
        throw 'Between one and sixteen tunnel gateway endpoints are required.'
    }

    $gatewayIds = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::Ordinal)
    $addresses = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::Ordinal)
    $resolved = @()
    foreach ($entry in $requested) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            throw 'GatewayEndpoint entries must use gateway-id=canonical-private-ip.'
        }
        $parts = @($entry.Split('=', 2))
        if ($parts.Count -ne 2) {
            throw 'GatewayEndpoint entries must use gateway-id=canonical-private-ip.'
        }
        $gatewayId = $parts[0].Trim()
        $addressText = $parts[1].Trim()
        $address = $null
        if ($gatewayId -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$' -or
            -not [Net.IPAddress]::TryParse($addressText, [ref]$address) -or
            $address.AddressFamily -ne
                [Net.Sockets.AddressFamily]::InterNetwork -or
            $address.ToString() -cne $addressText -or
            -not (Test-PrivateIpv4Address -Address $address) -or
            -not $gatewayIds.Add($gatewayId) -or
            -not $addresses.Add($addressText)) {
            throw (
                'GatewayEndpoint entries require unique gateway IDs and ' +
                'unique canonical private IPv4 addresses.')
        }
        $resolved += [ordered]@{
            gatewayId = $gatewayId
            address = $addressText
            port = 500
            protocol = 'ikev2'
        }
    }
    return @($resolved)
}

function Resolve-BootstrapDnsAddresses {
    param(
        [AllowEmptyCollection()][string[]]$Values,
        [Parameter(Mandatory)][bool]$RequireCommissionedDns,
        [Parameter(Mandatory)][string]$CompatibilityAddress,
        [Parameter(Mandatory)][bool]$GenericPackage
    )

    $requested = @($Values | Where-Object {
            -not [string]::IsNullOrWhiteSpace($_)
        })
    if ($RequireCommissionedDns -and $requested.Count -eq 0) {
        throw 'AuthoritativeDns requires at least one BootstrapDnsAddress.'
    }
    if ($requested.Count -eq 0) {
        if ($GenericPackage) {
            return @($CompatibilityAddress)
        }
        return @('1.1.1.1', '8.8.8.8')
    }
    if ($requested.Count -gt 4) {
        throw 'At most four bootstrap DNS addresses are allowed.'
    }
    $seen = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::Ordinal)
    $resolved = @()
    foreach ($addressTextValue in $requested) {
        $addressText = $addressTextValue.Trim()
        $address = $null
        if (-not [Net.IPAddress]::TryParse($addressText, [ref]$address) -or
            $address.AddressFamily -ne
                [Net.Sockets.AddressFamily]::InterNetwork -or
            $address.ToString() -cne $addressText -or
            ($RequireCommissionedDns -and
                -not (Test-PrivateIpv4Address -Address $address)) -or
            -not $seen.Add($addressText)) {
            throw (
                'BootstrapDnsAddress entries must be unique canonical IPv4 ' +
                'addresses; authoritative on-premises DNS must be private.')
        }
        $resolved += $addressText
    }
    return @($resolved)
}

function Get-CurrentHostLanAddress {
    $candidates = [Collections.Generic.List[string]]::new()
    foreach ($interface in
        [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($interface.OperationalStatus -ne
                [Net.NetworkInformation.OperationalStatus]::Up -or
            $interface.NetworkInterfaceType -in @(
                [Net.NetworkInformation.NetworkInterfaceType]::Loopback,
                [Net.NetworkInformation.NetworkInterfaceType]::Tunnel)) {
            continue
        }

        $properties = $interface.GetIPProperties()
        $hasIpv4Gateway = @(
            $properties.GatewayAddresses |
                Where-Object {
                    $null -ne $_.Address -and
                    $_.Address.AddressFamily -eq
                        [Net.Sockets.AddressFamily]::InterNetwork -and
                    $_.Address.ToString() -ne '0.0.0.0'
                }).Count -gt 0
        if (-not $hasIpv4Gateway) {
            continue
        }

        foreach ($unicast in $properties.UnicastAddresses) {
            if ($unicast.Address.AddressFamily -ne
                    [Net.Sockets.AddressFamily]::InterNetwork -or
                -not (Test-PrivateIpv4Address -Address $unicast.Address)) {
                continue
            }
            $address = $unicast.Address.ToString()
            if ($address -notlike '127.*' -and
                $address -notlike '169.254.*') {
                $candidates.Add($address)
            }
        }
    }

    $unique = @($candidates | Select-Object -Unique)
    if ($unique.Count -eq 1) {
        return [string]$unique[0]
    }
    if ($unique.Count -gt 1) {
        throw (
            'Could not choose one current LAN IPv4 address; found: ' +
            ($unique -join ', ') +
            '. Pass -LanAddress explicitly.')
    }
    throw (
        'Could not discover a current LAN IPv4 address. Run demo setup first ' +
        'so .env.demo exists, or pass -LanAddress explicitly.')
}

function Resolve-ReleaseLanAddress {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$RequestedAddress)

    $httpsBindAddress = Get-DemoEnvironmentValue -Name 'HTTPS_BIND_ADDRESS'
    $tunnelBindAddress =
        Get-DemoEnvironmentValue -Name 'DEMO_TUNNEL_BIND_ADDRESS'
    if (-not [string]::IsNullOrWhiteSpace($httpsBindAddress) -and
        -not [string]::IsNullOrWhiteSpace($tunnelBindAddress) -and
        $httpsBindAddress -ne $tunnelBindAddress) {
        throw (
            '.env.demo has mismatched HTTPS_BIND_ADDRESS and ' +
            'DEMO_TUNNEL_BIND_ADDRESS values.')
    }

    $commissionedAddress = if (
        -not [string]::IsNullOrWhiteSpace($httpsBindAddress)) {
        $httpsBindAddress
    }
    elseif (-not [string]::IsNullOrWhiteSpace($tunnelBindAddress)) {
        $tunnelBindAddress
    }
    else {
        ''
    }

    if (-not [string]::IsNullOrWhiteSpace($RequestedAddress)) {
        $candidate = $RequestedAddress.Trim()
        if (-not [string]::IsNullOrWhiteSpace($commissionedAddress) -and
            $candidate -ne $commissionedAddress) {
            throw (
                "The demo is commissioned for $commissionedAddress, not " +
                "$candidate. Recommission the demo before building a client " +
                'release for a different LAN address.')
        }
        return $candidate
    }

    if (-not [string]::IsNullOrWhiteSpace($commissionedAddress)) {
        Write-Host (
            "Using commissioned LAN address $commissionedAddress from .env.demo.")
        return $commissionedAddress
    }

    $discoveredAddress = Get-CurrentHostLanAddress
    Write-Host (
        "Using discovered current host LAN address $discoveredAddress.")
    return $discoveredAddress
}

function Get-MsiProperty {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember(
        'OpenDatabase',
        'InvokeMethod',
        $null,
        $installer,
        @($Path, 0))
    $view = $database.GetType().InvokeMember(
        'OpenView',
        'InvokeMethod',
        $null,
        $database,
        @("SELECT Value FROM Property WHERE Property='$Name'"))
    $view.GetType().InvokeMember(
        'Execute',
        'InvokeMethod',
        $null,
        $view,
        $null) | Out-Null
    $record = $view.GetType().InvokeMember(
        'Fetch',
        'InvokeMethod',
        $null,
        $view,
        $null)
    if (-not $record) {
        return $null
    }
    return $record.GetType().InvokeMember(
        'StringData',
        'GetProperty',
        $null,
        $record,
        @(1))
}

function ConvertTo-ProcessArgument {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    if ($Value.Length -eq 0) {
        return '""'
    }
    if ($Value -notmatch '[\s"]') {
        return $Value
    }
    $builder = [Text.StringBuilder]::new()
    [void]$builder.Append('"')
    $backslashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\') {
            $backslashes++
            continue
        }
        if ($character -eq '"') {
            if ($backslashes -gt 0) {
                [void]$builder.Append(('\' * ($backslashes * 2)))
                $backslashes = 0
            }
            [void]$builder.Append('\"')
            continue
        }
        if ($backslashes -gt 0) {
            [void]$builder.Append(('\' * $backslashes))
            $backslashes = 0
        }
        [void]$builder.Append($character)
    }
    if ($backslashes -gt 0) {
        [void]$builder.Append(('\' * ($backslashes * 2)))
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Get-CertificateSha256 {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return -join ($sha.ComputeHash($Certificate.RawData) |
            ForEach-Object { $_.ToString('x2') })
    }
    finally {
        $sha.Dispose()
    }
}

function Read-PublicCertificateDer {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Purpose
    )

    [byte[]]$bytes = [IO.File]::ReadAllBytes($Path)
    $text = [Text.Encoding]::ASCII.GetString($bytes)
    if ($text.Contains('-----BEGIN CERTIFICATE-----')) {
        $match = [regex]::Match(
            $text,
            '-----BEGIN CERTIFICATE-----\s*' +
            '([A-Za-z0-9+/=\r\n]+)\s*' +
            '-----END CERTIFICATE-----')
        if (-not $match.Success) {
            throw "$Purpose PEM certificate is malformed."
        }
        $base64 = $match.Groups[1].Value -replace '\s', ''
        $bytes = [Convert]::FromBase64String($base64)
    }

    $certificate =
        [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
    if ($certificate.HasPrivateKey) {
        throw "$Purpose trust anchor unexpectedly contains a private key."
    }
    $basicConstraints = $certificate.Extensions |
        Where-Object {
            $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]
        } |
        Select-Object -First 1
    if ($null -eq $basicConstraints -or
        -not $basicConstraints.CertificateAuthority -or
        $certificate.NotAfter.ToUniversalTime() -le
            [DateTime]::UtcNow.AddDays(7)) {
        throw "$Purpose trust anchor is not a currently valid CA certificate."
    }
    return $bytes
}

function Get-LocalDevCodeSigningCertificate {
    $subject = 'CN=Secure Transmission Local Development Code Signing'
    $certificate = Get-ChildItem `
        Cert:\CurrentUser\My `
        -CodeSigningCert `
        -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Subject -eq $subject -and
            $_.NotAfter -gt (Get-Date).AddDays(14) -and
            $_.HasPrivateKey
        } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
    if ($certificate) {
        return $certificate
    }
    return New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -CertStoreLocation Cert:\CurrentUser\My `
        -KeyAlgorithm RSA `
        -KeyLength 3072 `
        -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature `
        -NotAfter (Get-Date).AddDays(90)
}

function Set-LocalDevAuthenticodeSignature {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $file = Get-Item -LiteralPath $Path -Force
    if ($file.IsReadOnly) {
        $file.IsReadOnly = $false
        $file = Get-Item -LiteralPath $Path -Force
        if ($file.IsReadOnly) {
            throw "Could not clear the read-only attribute before signing $Path."
        }
    }

    $signature = $null
    for ($attempt = 1; $attempt -le 8; $attempt++) {
        try {
            $signature = Set-AuthenticodeSignature `
                -FilePath $Path `
                -Certificate $Certificate `
                -HashAlgorithm SHA256
            break
        }
        catch {
            $isFileLock =
                $_.Exception -is [IO.IOException] -or
                $_.Exception.InnerException -is [IO.IOException]
            if (-not $isFileLock -or $attempt -eq 8) {
                throw
            }
            Start-Sleep -Seconds 2
        }
    }
    if ($null -eq $signature) {
        throw "Authenticode signing did not return evidence for $Path."
    }
    if ($signature.Status -ne 'Valid') {
        throw "Authenticode signing failed for ${Path}: $($signature.Status)."
    }
}

function Publish-SingleFileProject {
    param(
        [Parameter(Mandatory)][string]$Project,
        [Parameter(Mandatory)][string]$Output
    )

    & $dotnetExe publish $Project `
        --configuration Release `
        --runtime win-x64 `
        --self-contained true `
        --artifacts-path (Join-Path $installerBuildRoot 'dotnet-artifacts') `
        -p:PublishSingleFile=true `
        -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:DebugType=embedded `
        -p:DebugSymbols=false `
        --output $Output
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet publish failed for $Project."
    }
}

function Resolve-Jdk25Home {
    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($env:JAVA_HOME)) {
        $candidates += $env:JAVA_HOME
    }

    $javacCommand = Get-Command javac -ErrorAction SilentlyContinue
    if ($javacCommand) {
        $candidates += [IO.Directory]::GetParent(
            [IO.Directory]::GetParent($javacCommand.Source).FullName).FullName
    }

    foreach ($parent in @(
            (Join-Path $env:ProgramFiles 'Eclipse Adoptium'),
            (Join-Path $env:ProgramFiles 'Java'))) {
        $candidates += @(
            Get-ChildItem `
                -LiteralPath $parent `
                -Directory `
                -Filter 'jdk-25*' `
                -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                Select-Object -ExpandProperty FullName)
    }

    foreach ($candidate in @($candidates | Select-Object -Unique)) {
        $javac = Join-Path $candidate 'bin\javac.exe'
        $jpackage = Join-Path $candidate 'bin\jpackage.exe'
        if (-not (Test-Path -LiteralPath $javac -PathType Leaf) -or
            -not (Test-Path -LiteralPath $jpackage -PathType Leaf)) {
            continue
        }
        $versionText = (& $javac -version 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $versionText -match '^javac 25(\.|$)') {
            return [IO.Path]::GetFullPath($candidate)
        }
    }

    throw (
        'Temurin or another production JDK 25 installation with javac and ' +
        'jpackage is required to build the JavaFX Windows client.')
}

function Publish-JavaClientUi {
    param(
        [Parameter(Mandatory)][string]$JavaHome,
        [Parameter(Mandatory)][string]$BuildRoot,
        [Parameter(Mandatory)][string]$Output,
        [Parameter(Mandatory)][string]$AppVersion
    )

    $gradleWrapper = Join-Path $javaClientRoot 'gradlew.bat'
    if (-not (Test-Path -LiteralPath $gradleWrapper -PathType Leaf)) {
        throw "The pinned Java client Gradle wrapper is missing: $gradleWrapper"
    }
    $projectCache = Join-Path $BuildRoot '.gradle-project-cache'
    New-Directory -Path $projectCache

    $previousJavaHome = $env:JAVA_HOME
    try {
        $env:JAVA_HOME = $JavaHome
        & $gradleWrapper `
            --project-dir $javaClientRoot `
            --project-cache-dir $projectCache `
            --dependency-verification strict `
            clean `
            test `
            ':desktop-ui:jpackageImage' `
            --no-daemon `
            --no-problems-report `
            "-PsecureTransmissionBuildRoot=$BuildRoot" `
            "-PsecureTransmissionAppVersion=$AppVersion"
        if ($LASTEXITCODE -ne 0) {
            throw 'The JavaFX client build, tests, or jpackage image failed.'
        }
    }
    finally {
        $env:JAVA_HOME = $previousJavaHome
    }

    $imageRoot = Join-Path `
        $BuildRoot `
        'desktop-ui\jpackage\SecureTransmission.VpnClient.Ui'
    $launcher = Join-Path $imageRoot 'SecureTransmission.VpnClient.Ui.exe'
    $runtimeJava = Join-Path $imageRoot 'runtime\bin\java.exe'
    $launcherConfig = Join-Path `
        $imageRoot `
        'app\SecureTransmission.VpnClient.Ui.cfg'
    foreach ($requiredPath in @($launcher, $runtimeJava, $launcherConfig)) {
        if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
            throw "The JavaFX app image is incomplete: $requiredPath"
        }
    }

    $moduleList = @(& $runtimeJava --list-modules 2>&1)
    if ($LASTEXITCODE -ne 0 -or
        @($moduleList | Where-Object { $_ -match '(?i)jna|thirdparty' }).Count -ne 0) {
        throw 'The JavaFX runtime contains a forbidden JNA or merged native module.'
    }

    $configText = Get-Content -LiteralPath $launcherConfig -Raw
    if ($configText -notmatch
            [regex]::Escape(
                '--enable-native-access=' +
                'com.securetransmission.client.windows,javafx.graphics') -or
        $configText -match 'ALL-UNNAMED') {
        throw 'The JavaFX launcher native-access policy is missing or over-broad.'
    }

    $nativeFiles = @(
        Get-ChildItem -LiteralPath $imageRoot -Recurse -File |
            Where-Object { $_.Extension -in @('.exe', '.dll') })
    if ($nativeFiles.Count -lt 2) {
        throw 'The JavaFX app image did not contain its native runtime payload.'
    }
    foreach ($nativeFile in $nativeFiles) {
        if ($nativeFile.FullName -eq $launcher) {
            continue
        }
        if ((Get-AuthenticodeSignature -LiteralPath $nativeFile.FullName).Status -ne
                'Valid') {
            throw (
                'The JavaFX image contains unsigned or untrusted native code: ' +
                $nativeFile.FullName)
        }
    }

    Copy-Item `
        -Path (Join-Path $imageRoot '*') `
        -Destination $Output `
        -Recurse `
        -Force
}

function Invoke-ServiceConfigContentValidation {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet(
            '--validate-config-content',
            '--validate-pre-enrollment-config')]
        [string]$ValidationCommand = '--validate-config-content',
        [string]$RequiredOutputPattern = '',
        [string]$SuccessfulResult = 'pass'
    )

    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $serviceExe
    $startInfo.Arguments = (
        (ConvertTo-ProcessArgument -Value $ValidationCommand) +
        ' ' +
        (ConvertTo-ProcessArgument -Value $Path))
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw 'Could not start service configuration validation.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Service configuration validation timed out.'
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if (-not [string]::IsNullOrWhiteSpace($stdout)) {
            Write-Host $stdout.Trim()
        }
        if ($process.ExitCode -ne 0 -or
            (-not [string]::IsNullOrWhiteSpace($RequiredOutputPattern) -and
             $stdout -notmatch $RequiredOutputPattern)) {
            $safeError = ($stderr -replace '[\r\n]+', ' ').Trim()
            throw (
                'Generated client service configuration failed semantic ' +
                "validation with exit code $($process.ExitCode): $safeError")
        }
        return $SuccessfulResult
    }
    catch {
        $blocked =
            $_.Exception.Message -like '*Application Control policy has blocked this file*' -or
            (
                $null -ne $_.Exception.InnerException -and
                $_.Exception.InnerException.Message -like
                    '*Application Control policy has blocked this file*'
            )
        if ($blocked -and $AllowHostPolicyBlockedBuildSelfChecks) {
            Write-Warning (
                'Generated client service configuration validation was ' +
                'blocked by host Application Control; target install helper ' +
                'will still run commissioned parser validation.')
            return 'host_policy_blocked'
        }
        throw
    }
    finally {
        $process.Dispose()
    }
}

function Invoke-IpsecAdapterSelfCheck {
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $ipsecExe
    $startInfo.Arguments = ConvertTo-ProcessArgument -Value '--self-check'
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw 'Could not start the Windows native IKEv2 adapter self-check.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'The Windows native IKEv2 adapter self-check timed out.'
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            $safeError = ($stderr -replace '[\r\n]+', ' ').Trim()
            throw (
                'The Windows native IKEv2 adapter self-check failed with ' +
                "exit code $($process.ExitCode): $safeError")
        }
        return ($stdout | ConvertFrom-Json)
    }
    catch {
        $blocked =
            $_.Exception.Message -like '*Application Control policy has blocked this file*' -or
            (
                $null -ne $_.Exception.InnerException -and
                $_.Exception.InnerException.Message -like
                    '*Application Control policy has blocked this file*'
            )
        if ($blocked -and $AllowHostPolicyBlockedBuildSelfChecks) {
            Write-Warning (
                'Windows native IKEv2 adapter execution was blocked by host ' +
                'Application Control; recording the build-host limitation ' +
                'without claiming a successful runtime self-check.')
            return [pscustomobject][ordered]@{
                kind =
                    'secure-transmission.windows-ipsec-client.self-check.v1'
                transport = 'ikev2-ipsec'
                implementation =
                    'windows-native-ikev2-machine-certificate'
                security_profile = 'pqc-grade-architecture'
                pqc_capability_evidence =
                    'fresh-independent-proof-required'
                status = 'host_policy_blocked'
                reason = 'application-control-policy'
                evidence_json_stdout = $false
                proof_boundary =
                    'Build-host execution was blocked by Application Control; signed MSI extraction and hash verification remain mandatory.'
            }
        }
        throw
    }
    finally {
        $process.Dispose()
    }
}

function Assert-PowerShellSyntax {
    param([Parameter(Mandatory)][string]$Path)

    $tokens = $null
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile(
        $Path,
        [ref]$tokens,
        [ref]$errors)
    if (@($errors).Count -ne 0) {
        $messages = @($errors | ForEach-Object Message) -join '; '
        throw "PowerShell parser rejected ${Path}: $messages"
    }
}

function Assert-AsciiFile {
    param([Parameter(Mandatory)][string]$Path)

    [byte[]]$bytes = [IO.File]::ReadAllBytes($Path)
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -ne 0) {
        throw "Release helper must remain ASCII-only: $Path"
    }
}

function Assert-AuthenticodeSigner {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSignerSha256
    )

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($null -eq $signature.SignerCertificate -or
        $signature.Status -ne 'Valid') {
        throw "Authenticode signature is absent or invalid: $Path"
    }
    $actual = Get-CertificateSha256 -Certificate $signature.SignerCertificate
    if ($actual -ne $ExpectedSignerSha256) {
        throw "Authenticode signer mismatch: $Path"
    }
    return [ordered]@{
        path = [IO.Path]::GetFileName($Path)
        status = [string]$signature.Status
        signer_sha256 = $actual.ToUpperInvariant()
        file_sha256 = Get-FileSha256 -Path $Path
    }
}

function Get-RelativeReleasePath {
    param([Parameter(Mandatory)][string]$Path)

    $root = [IO.Path]::GetFullPath($releaseRoot).TrimEnd('\') + '\'
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not $fullPath.StartsWith(
            $root,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Release artifact escapes the release directory: $fullPath"
    }
    return $fullPath.Substring($root.Length)
}

function Get-RelativeChildPath {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Path
    )

    $rootPrefix = [IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not $fullPath.StartsWith(
            $rootPrefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path escapes its expected root: $fullPath"
    }
    return $fullPath.Substring($rootPrefix.Length)
}

function Get-CompiledPayloadEntries {
    param([Parameter(Mandatory)][string]$PayloadRoot)

    # OneDrive applies Cloud Files hydration reparse tags to ordinary local
    # files after they are written. Those entries have neither a LinkType nor
    # a Target and are hashable in place. Continue to reject every symlink,
    # junction, or other target-bearing reparse entry so a reusable payload
    # cannot redirect traversal outside its verified root.
    $unsafeEntries = @(
        Get-ChildItem -LiteralPath $PayloadRoot -Recurse -Force |
            Where-Object {
                ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -and
                (-not [string]::IsNullOrWhiteSpace([string]$_.LinkType) -or
                 @($_.Target).Count -ne 0)
            })
    if ($unsafeEntries.Count -ne 0) {
        throw 'The reusable compiled payload cannot contain reparse points.'
    }

    return @(
        Get-ChildItem -LiteralPath $PayloadRoot -Recurse -File -Force |
            ForEach-Object {
                [ordered]@{
                    path = (Get-RelativeChildPath `
                        -Root $PayloadRoot `
                        -Path $_.FullName).Replace('\', '/')
                    sha256 = Get-FileSha256 -Path $_.FullName
                    bytes = [long]$_.Length
                }
            } |
            Sort-Object path)
}

function Get-CompiledPayloadSetSha256 {
    param([Parameter(Mandatory)][object[]]$Entries)

    $canonical = (@($Entries | ForEach-Object {
        "$($_.path)`0$($_.sha256)`0$($_.bytes)"
    }) -join "`n") + "`n"
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $algorithm.ComputeHash(
            [Text.UTF8Encoding]::new($false).GetBytes($canonical))
        return ([BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $algorithm.Dispose()
    }
}

function Export-CompiledPayloadBundle {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Output,
        [Parameter(Mandatory)][string]$ExpectedProductVersion,
        [Parameter(Mandatory)][string]$PublisherSha256
    )

    $outputFullPath = Assert-WorkspacePath -Path $Output
    if (Test-Path -LiteralPath $outputFullPath) {
        throw "Compiled payload output already exists: $outputFullPath"
    }
    $payloadRoot = Join-Path $outputFullPath 'payload'
    New-Directory -Path $payloadRoot
    foreach ($entry in Get-ChildItem -LiteralPath $Source -Force) {
        Copy-Item `
            -LiteralPath $entry.FullName `
            -Destination $payloadRoot `
            -Recurse `
            -Force
    }

    $entries = @(Get-CompiledPayloadEntries -PayloadRoot $payloadRoot)
    if ($entries.Count -eq 0) {
        throw 'The reusable compiled payload is empty.'
    }
    $manifest = [ordered]@{
        kind = 'secure-transmission.windows-client.compiled-payload.v1'
        generated_at_utc = [DateTime]::UtcNow.ToString('o')
        product_version = $ExpectedProductVersion
        platform = 'win-x64'
        local_dev_publisher_sha256 = $PublisherSha256
        payload_set_sha256 = Get-CompiledPayloadSetSha256 -Entries $entries
        artifacts = $entries
    }
    Write-JsonFile `
        -Value $manifest `
        -Path (Join-Path $outputFullPath 'compiled-payload-manifest.json')
    return $manifest
}

function Import-CompiledPayloadBundle {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Output,
        [Parameter(Mandatory)][string]$ExpectedProductVersion
    )

    $sourceFullPath = Resolve-RepoPath -Path $Source
    if (-not (Test-Path -LiteralPath $sourceFullPath -PathType Container)) {
        throw 'PreparedPayloadPath must identify one compiled payload directory.'
    }
    $manifestPath = Join-Path $sourceFullPath 'compiled-payload-manifest.json'
    $payloadRoot = Join-Path $sourceFullPath 'payload'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $payloadRoot -PathType Container)) {
        throw 'The prepared compiled payload is incomplete.'
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $expectedProperties = @(
        'artifacts',
        'generated_at_utc',
        'kind',
        'local_dev_publisher_sha256',
        'payload_set_sha256',
        'platform',
        'product_version'
    )
    $actualProperties = @($manifest.PSObject.Properties.Name | Sort-Object)
    if (@(Compare-Object `
            -ReferenceObject $expectedProperties `
            -DifferenceObject $actualProperties).Count -ne 0 -or
        [string]$manifest.kind -ne
            'secure-transmission.windows-client.compiled-payload.v1' -or
        [string]$manifest.platform -ne 'win-x64' -or
        [string]$manifest.product_version -ne $ExpectedProductVersion -or
        [string]$manifest.local_dev_publisher_sha256 -notmatch '^[A-F0-9]{64}$' -or
        [string]$manifest.payload_set_sha256 -notmatch '^[a-f0-9]{64}$') {
        throw 'The prepared compiled payload manifest is invalid.'
    }

    $expectedEntries = @($manifest.artifacts)
    if ($expectedEntries.Count -eq 0 -or $expectedEntries.Count -gt 25000) {
        throw 'The prepared compiled payload artifact count is invalid.'
    }
    $seenPaths = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    $verifiedEntries = @()
    $payloadPrefix = [IO.Path]::GetFullPath($payloadRoot).TrimEnd('\') + '\'
    foreach ($entry in $expectedEntries) {
        $relativePath = [string]$entry.path
        $segments = @($relativePath -split '/')
        if ([string]::IsNullOrWhiteSpace($relativePath) -or
            [IO.Path]::IsPathRooted($relativePath) -or
            $relativePath.Contains('\') -or
            $relativePath.Contains(':') -or
            @($segments | Where-Object {
                    [string]::IsNullOrWhiteSpace($_) -or $_ -in @('.', '..')
                }).Count -ne 0 -or
            -not $seenPaths.Add($relativePath) -or
            [string]$entry.sha256 -notmatch '^[a-f0-9]{64}$' -or
            [long]$entry.bytes -lt 0) {
            throw 'The prepared compiled payload contains unsafe artifact metadata.'
        }
        $artifactPath = [IO.Path]::GetFullPath(
            (Join-Path $payloadRoot ($relativePath.Replace('/', '\'))))
        if (-not $artifactPath.StartsWith(
                $payloadPrefix,
                [StringComparison]::OrdinalIgnoreCase) -or
            -not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
            throw "Prepared compiled payload artifact is missing: $relativePath"
        }
        $artifact = Get-Item -LiteralPath $artifactPath -Force
        if (($artifact.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
            [long]$artifact.Length -ne [long]$entry.bytes -or
            (Get-FileSha256 -Path $artifactPath) -cne [string]$entry.sha256) {
            throw "Prepared compiled payload artifact verification failed: $relativePath"
        }
        $verifiedEntries += [ordered]@{
            path = $relativePath
            sha256 = [string]$entry.sha256
            bytes = [long]$entry.bytes
        }
    }
    $actualEntries = @(Get-CompiledPayloadEntries -PayloadRoot $payloadRoot)
    if ($actualEntries.Count -ne $verifiedEntries.Count -or
        (Get-CompiledPayloadSetSha256 -Entries $verifiedEntries) -cne
            [string]$manifest.payload_set_sha256 -or
        (Get-CompiledPayloadSetSha256 -Entries $actualEntries) -cne
            [string]$manifest.payload_set_sha256) {
        throw 'The prepared compiled payload set digest is invalid.'
    }

    foreach ($entry in Get-ChildItem -LiteralPath $payloadRoot -Force) {
        Copy-Item `
            -LiteralPath $entry.FullName `
            -Destination $Output `
            -Recurse `
            -Force
    }
    return $manifest
}

function Remove-PreviousLocalReleaseArtifacts {
    param(
        [Parameter(Mandatory)][string]$CurrentReleaseRoot,
        [Parameter(Mandatory)][string]$CurrentArchivePath,
        [Parameter(Mandatory)][string]$CurrentArchiveHashPath
    )

    $artifactRootFull = [IO.Path]::GetFullPath($artifactRoot).TrimEnd('\') + '\'
    $currentArtifacts = @(
        [IO.Path]::GetFullPath($CurrentReleaseRoot).TrimEnd('\'),
        [IO.Path]::GetFullPath($CurrentArchivePath),
        [IO.Path]::GetFullPath($CurrentArchiveHashPath)
    )

    foreach ($entry in Get-ChildItem -LiteralPath $artifactRoot -Force) {
        $entryFull = [IO.Path]::GetFullPath($entry.FullName)
        if (-not $entryFull.StartsWith(
                $artifactRootFull,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to remove release artifact outside artifact root: $entryFull"
        }

        $normalizedEntry = if ($entry.PSIsContainer) {
            $entryFull.TrimEnd('\')
        }
        else {
            $entryFull
        }
        if (@($currentArtifacts | Where-Object {
                [string]::Equals(
                    $_,
                    $normalizedEntry,
                    [StringComparison]::OrdinalIgnoreCase)
            }).Count -ne 0) {
            continue
        }

        if ($entry.PSIsContainer) {
            if ($entry.Name -notmatch
                    '^windows-client-\d+\.\d+\.\d+-local-\d{8}T\d{6}Z$') {
                continue
            }
            try {
                Remove-Item `
                    -LiteralPath $entry.FullName `
                    -Recurse `
                    -Force `
                    -ErrorAction Stop
            }
            catch {
                $removeArguments =
                    '/d /c rmdir /s /q ' +
                    (ConvertTo-ProcessArgument -Value $entry.FullName)
                $removeProcess = Start-Process `
                    -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') `
                    -ArgumentList $removeArguments `
                    -WindowStyle Hidden `
                    -Wait `
                    -PassThru
                if ($removeProcess.ExitCode -ne 0 -or
                    (Test-Path -LiteralPath $entry.FullName)) {
                    throw (
                        'Failed to remove previous local release artifact: ' +
                        $entry.FullName)
                }
            }
        }
        elseif ($entry.Name -match
                '^windows-client-\d+\.\d+\.\d+-local-\d{8}T\d{6}Z-package\.zip(?:\.sha256\.txt)?$') {
            Remove-Item -LiteralPath $entry.FullName -Force -ErrorAction Stop
        }
    }
}

if ($ProductionSigning) {
    throw (
        'This builder emits an explicitly non-production local validation ' +
        'release. Use the commissioned production signing pipeline for promotion.')
}
if ($GenericPreEnrollment -and
    -not [string]::IsNullOrWhiteSpace($CommissioningPath)) {
    throw 'GenericPreEnrollment must not receive a device commissioning record.'
}
if ($DemoLocalCaHardwareKeyAssurance -and -not $GenericPreEnrollment) {
    throw (
        'DemoLocalCaHardwareKeyAssurance is valid only for a generic ' +
        'pre-enrollment package.')
}
if ($DemoLocalCaHardwareKeyAssurance -and -not $LocalDevTrustedSigning) {
    throw (
        'DemoLocalCaHardwareKeyAssurance requires explicit ' +
        'LocalDevTrustedSigning.')
}
if (-not $GenericPreEnrollment -and
    [string]::IsNullOrWhiteSpace($CommissioningPath)) {
    throw 'CommissioningPath is required for a device-specific release.'
}
if (-not $LocalDevTrustedSigning) {
    throw (
        'LocalDevTrustedSigning is required for an installable local validation ' +
        'package. Unsigned service payloads are not emitted.')
}
if ($ProductVersion -notmatch '^\d+\.\d+\.\d+$') {
    throw 'ProductVersion must be a three-part numeric MSI version.'
}
if (-not [string]::IsNullOrWhiteSpace($ReleaseDiscriminator) -and
    $ReleaseDiscriminator -notmatch '^[a-z0-9][a-z0-9-]{0,95}$') {
    throw (
        'ReleaseDiscriminator must contain 1-96 lowercase letters, digits, ' +
        'or hyphens and must start with a letter or digit.')
}
if (-not [string]::IsNullOrWhiteSpace($PreparedPayloadPath) -and
    -not [string]::IsNullOrWhiteSpace($CompiledPayloadOutputPath)) {
    throw (
        'PreparedPayloadPath and CompiledPayloadOutputPath are mutually ' +
        'exclusive; a reused payload cannot be exported as a fresh compile.')
}
if ([string]::IsNullOrWhiteSpace($BrokerServerName)) {
    $BrokerServerName = $PinnedServerName
}
$commissioningAssuranceMode = if (
    $GenericPreEnrollment -and $DemoLocalCaHardwareKeyAssurance) {
    'demoLocalCaHardwareKey'
}
else {
    'raVerified'
}
if (-not $GenericPreEnrollment -and
    -not [string]::IsNullOrWhiteSpace($ExpectedRaVerifierKeyId)) {
    throw 'ExpectedRaVerifierKeyId is valid only for generic pre-enrollment.'
}
if ($GenericPreEnrollment -and
    $commissioningAssuranceMode -eq 'demoLocalCaHardwareKey') {
    if (-not [string]::IsNullOrWhiteSpace($ExpectedRaVerifierKeyId)) {
        throw (
            'ExpectedRaVerifierKeyId must be omitted for the explicit ' +
            'demo-local-CA hardware-key assurance profile.')
    }
}
elseif ($GenericPreEnrollment) {
    if ([string]::IsNullOrWhiteSpace($ExpectedRaVerifierKeyId)) {
        $ExpectedRaVerifierKeyId =
            Get-DemoEnvironmentValue -Name 'DEVICE_CERTIFICATE_ATTESTATION_KEY_ID'
    }
    if ([string]::IsNullOrWhiteSpace($ExpectedRaVerifierKeyId) -or
        $ExpectedRaVerifierKeyId -cnotmatch
            '^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$') {
        throw (
            'ExpectedRaVerifierKeyId must pin the commissioned RA verifier ' +
            'key ID for raVerified generic pre-enrollment.')
    }
}

$LanAddress = Resolve-ReleaseLanAddress -RequestedAddress $LanAddress
$parsedLanAddress = $null
$parsedDnsAddress = $null
$parsedApplicationVip = $null
if (-not [Net.IPAddress]::TryParse(
        $LanAddress,
        [ref]$parsedLanAddress) -or
    $parsedLanAddress.AddressFamily -ne
        [Net.Sockets.AddressFamily]::InterNetwork -or
    $parsedLanAddress.ToString() -ne $LanAddress) {
    throw "LanAddress must be one IPv4 address; received '$LanAddress'."
}
if (-not [Net.IPAddress]::TryParse(
        $ProtectedDnsAddress,
        [ref]$parsedDnsAddress) -or
    $parsedDnsAddress.AddressFamily -ne
        [Net.Sockets.AddressFamily]::InterNetwork -or
    $parsedDnsAddress.ToString() -ne $ProtectedDnsAddress) {
    throw 'ProtectedDnsAddress must be one IPv4 address.'
}
if (-not [Net.IPAddress]::TryParse(
        $ApplicationVip,
        [ref]$parsedApplicationVip) -or
    $parsedApplicationVip.AddressFamily -ne
        [Net.Sockets.AddressFamily]::InterNetwork -or
    $parsedApplicationVip.ToString() -ne $ApplicationVip) {
    throw 'ApplicationVip must be one canonical IPv4 address.'
}
if ([uri]::CheckHostName($PinnedServerName) -ne
        [UriHostNameType]::Dns -or
    $PinnedServerName -cne $PinnedServerName.ToLowerInvariant() -or
    [uri]::CheckHostName($BrokerServerName) -ne
        [UriHostNameType]::Dns -or
    $BrokerServerName -cne $BrokerServerName.ToLowerInvariant() -or
    $ControlPlanePort -lt 1 -or
    $ControlPlanePort -gt 65535 -or
    $BrokerPort -lt 1 -or
    $BrokerPort -gt 65535 -or
    $AdmissionPort -ne 9445 -or
    $DemoGatewayId -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$' -or
    [uri]::CheckHostName($ApplicationFqdn) -ne
        [UriHostNameType]::Dns -or
    $ApplicationFqdn -cne $ApplicationFqdn.ToLowerInvariant() -or
    $ApplicationPort -lt 1 -or
    $ApplicationPort -gt 65535) {
    throw 'Pinned server and application endpoint inputs are invalid.'
}
$resolvedGatewayEndpoints = @(
    Resolve-TunnelGatewayEndpoints `
        -Values $GatewayEndpoint `
        -FallbackGatewayId $DemoGatewayId `
        -FallbackAddress $LanAddress)
$primaryGateway = $resolvedGatewayEndpoints[0]
$resolvedBootstrapDnsAddresses = @(
    Resolve-BootstrapDnsAddresses `
        -Values $BootstrapDnsAddress `
        -RequireCommissionedDns ([bool]$AuthoritativeDns) `
        -CompatibilityAddress $LanAddress `
        -GenericPackage ([bool]$GenericPreEnrollment))
$dnsResolutionMode = if ($AuthoritativeDns) {
    'authoritative'
}
else {
    'managedHostsCompatibility'
}
if ($ProtectedNetwork -notmatch
        '^(?:10|172|192)\.[0-9]{1,3}\.[0-9]{1,3}\.0/(?:1[6-9]|2[0-9]|3[0-2])$') {
    throw 'ProtectedNetwork must be a canonical private IPv4 prefix.'
}
$protectedNetworkParts = @($ProtectedNetwork -split '/', 2)
$parsedProtectedNetwork = $null
if (-not [Net.IPAddress]::TryParse(
        $protectedNetworkParts[0],
        [ref]$parsedProtectedNetwork) -or
    $parsedProtectedNetwork.AddressFamily -ne
        [Net.Sockets.AddressFamily]::InterNetwork -or
    $parsedProtectedNetwork.ToString() -ne $protectedNetworkParts[0]) {
    throw 'ProtectedNetwork must contain a canonical IPv4 network address.'
}
$protectedPrefixLength = [int]$protectedNetworkParts[1]
$protectedMask = [uint64]4294967295 -
    [uint64]([Math]::Pow(2, 32 - $protectedPrefixLength) - 1)
$protectedBytes = $parsedProtectedNetwork.GetAddressBytes()
$protectedNumber =
    ([uint64]$protectedBytes[0] * 16777216) +
    ([uint64]$protectedBytes[1] * 65536) +
    ([uint64]$protectedBytes[2] * 256) +
    [uint64]$protectedBytes[3]
$dnsBytes = $parsedDnsAddress.GetAddressBytes()
$dnsNumber =
    ([uint64]$dnsBytes[0] * 16777216) +
    ([uint64]$dnsBytes[1] * 65536) +
    ([uint64]$dnsBytes[2] * 256) +
    [uint64]$dnsBytes[3]
$applicationBytes = $parsedApplicationVip.GetAddressBytes()
$applicationNumber =
    ([uint64]$applicationBytes[0] * 16777216) +
    ([uint64]$applicationBytes[1] * 65536) +
    ([uint64]$applicationBytes[2] * 256) +
    [uint64]$applicationBytes[3]
$protectedBroadcast =
    $protectedNumber + [uint64]([Math]::Pow(2, 32 - $protectedPrefixLength) - 1)
$isPrivateNetwork =
    $protectedBytes[0] -eq 10 -or
    ($protectedBytes[0] -eq 172 -and
        $protectedBytes[1] -ge 16 -and
        $protectedBytes[1] -le 31) -or
    ($protectedBytes[0] -eq 192 -and $protectedBytes[1] -eq 168)
if (-not $isPrivateNetwork -or
    ($protectedNumber -band $protectedMask) -ne $protectedNumber -or
    $dnsNumber -le $protectedNumber -or
    $dnsNumber -ge $protectedBroadcast -or
    $applicationNumber -le $protectedNumber -or
    $applicationNumber -ge $protectedBroadcast) {
    throw (
        'ProtectedNetwork must be canonical RFC 1918 space and contain the ' +
        'protected DNS and application VIP host addresses.')
}

$commissioningFullPath = if ($GenericPreEnrollment) {
    $null
}
else {
    Resolve-RepoPath -Path $CommissioningPath
}
if (-not $WebTrustAnchorPath) {
    $WebTrustAnchorPath =
        Join-Path $repoRoot 'deploy\runtime\tls\demo-ca.pem'
}
if (-not $TunnelTrustAnchorPath) {
    $TunnelTrustAnchorPath =
        Join-Path $repoRoot 'deploy\runtime\tunnel\tunnel-ca.cer'
}
if (-not $DeviceIssuingTrustAnchorPath) {
    # Backward-compatible local demos may use one CA for both roles. Real
    # deployments must pass distinct IKE-server and device-issuing roots.
    $DeviceIssuingTrustAnchorPath = $TunnelTrustAnchorPath
}
$webTrustAnchorFullPath = Resolve-RepoPath -Path $WebTrustAnchorPath
$tunnelTrustAnchorFullPath = Resolve-RepoPath -Path $TunnelTrustAnchorPath
$deviceIssuingTrustAnchorFullPath =
    Resolve-RepoPath -Path $DeviceIssuingTrustAnchorPath

$commissioning = if ($GenericPreEnrollment) {
    $null
}
else {
    Get-Content -LiteralPath $commissioningFullPath -Raw |
        ConvertFrom-Json
}
$expectedCommissioningProperties = @(
    'bootstrap_authorization',
    'device_binding',
    'device_dns_name',
    'device_id',
    'expires_at',
    'kind',
    'release_id',
    'uninstall_key_verifier'
)
$actualCommissioningProperties = if ($GenericPreEnrollment) {
    @()
}
else {
    @($commissioning.PSObject.Properties.Name | Sort-Object)
}
if (-not $GenericPreEnrollment -and
    (@(Compare-Object `
            -ReferenceObject $expectedCommissioningProperties `
            -DifferenceObject $actualCommissioningProperties).Count -ne 0 -or
        $commissioning.kind -ne
            'secure-transmission.local-windows-device-bootstrap.v2')) {
    throw 'The local Windows commissioning record has an unexpected schema.'
}

$deviceIdText = if ($GenericPreEnrollment) {
    [guid]::Empty.ToString('D')
}
else {
    [string]$commissioning.device_id
}
$deviceId = [guid]::Empty
$releaseIdText = if ($GenericPreEnrollment) {
    [guid]::Empty.ToString('D')
}
else {
    [string]$commissioning.release_id
}
$releaseId = [guid]::Empty
$deviceDnsName = if ($GenericPreEnrollment) {
    ''
}
else {
    ([string]$commissioning.device_dns_name).ToLowerInvariant()
}
$bootstrapAuthorization = if ($GenericPreEnrollment) {
    ''
}
else {
    [string]$commissioning.bootstrap_authorization
}
$bootstrapExpiresAt = if ($GenericPreEnrollment) {
    [DateTimeOffset]::MinValue
}
else {
    [DateTimeOffset]$commissioning.expires_at
}
if (-not $GenericPreEnrollment -and
    (-not [guid]::TryParse($releaseIdText, [ref]$releaseId) -or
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
    $bootstrapAuthorization -notmatch (
        '^stb1\.' + [regex]::Escape($deviceIdText) +
        '\.[0-9]{10}\.[0-9]{10}\.[A-Za-z0-9_-]{22}\.' +
        '[A-Za-z0-9_-]{43}$') -or
    $bootstrapExpiresAt -le [DateTimeOffset]::UtcNow.AddMinutes(10) -or
    $bootstrapExpiresAt -gt [DateTimeOffset]::UtcNow.AddDays(1))) {
    throw 'The local Windows commissioning record is invalid or expired.'
}

# A personalized MSI uses the commissioned device UUID as its UpgradeCode.
# That keeps upgrades on the same physical-device release family and prevents
# another device's or the legacy generic MSI from removing this installation.
$packageUpgradeCode = if ($GenericPreEnrollment) {
    '09CA71EC-134D-40B7-B794-5BCEBA1E8BD0'
}
else {
    $deviceId.ToString('D').ToUpperInvariant()
}

$deviceBinding = if ($GenericPreEnrollment) {
    $null
}
else {
    $commissioning.device_binding
}
$uninstallKeyVerifier = if ($GenericPreEnrollment) {
    $null
}
else {
    $commissioning.uninstall_key_verifier
}
if (-not $GenericPreEnrollment) {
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
    if ($null -eq $deviceBinding -or
        $null -eq $uninstallKeyVerifier -or
        @(Compare-Object `
            -ReferenceObject $expectedBindingProperties `
            -DifferenceObject @(
                $deviceBinding.PSObject.Properties.Name | Sort-Object)).Count -ne 0 -or
        @(Compare-Object `
            -ReferenceObject $expectedVerifierProperties `
            -DifferenceObject @(
                $uninstallKeyVerifier.PSObject.Properties.Name | Sort-Object)).Count -ne 0) {
        throw 'The device binding or uninstall verifier has an unexpected schema.'
    }

    $bindingHostname = [string]$deviceBinding.hostname
    $bindingIpv4Address = [string]$deviceBinding.ipv4_address
    $bindingMacAddress = [string]$deviceBinding.mac_address
    $bindingDigest = [string]$deviceBinding.digest_sha256
    $parsedBindingIpv4 = $null
    if ([string]$deviceBinding.device_id -cne $deviceIdText -or
        [string]$uninstallKeyVerifier.device_id -cne $deviceIdText -or
        $bindingHostname -cne $bindingHostname.ToLowerInvariant() -or
        $bindingHostname.EndsWith('.') -or
        [uri]::CheckHostName($bindingHostname) -ne [UriHostNameType]::Dns -or
        -not [Net.IPAddress]::TryParse(
            $bindingIpv4Address,
            [ref]$parsedBindingIpv4) -or
        $parsedBindingIpv4.AddressFamily -ne
            [Net.Sockets.AddressFamily]::InterNetwork -or
        $parsedBindingIpv4.ToString() -cne $bindingIpv4Address -or
        $bindingMacAddress -cnotmatch
            '^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$' -or
        $bindingDigest -cnotmatch '^[a-f0-9]{64}$' -or
        [string]$uninstallKeyVerifier.format -cne 'pbkdf2-sha256.v1' -or
        [int]$uninstallKeyVerifier.iterations -ne 310000 -or
        [int]$uninstallKeyVerifier.version -le 0) {
        throw 'The commissioned device binding or uninstall verifier is invalid.'
    }
    [byte[]]$macBytes = @($bindingMacAddress.Split(':') | ForEach-Object {
        [Convert]::ToByte($_, 16)
    })
    if (($macBytes | Where-Object { $_ -ne 0 }).Count -eq 0 -or
        ($macBytes[0] -band 1) -ne 0) {
        throw 'The commissioned MAC address must be a nonzero unicast address.'
    }
    [Array]::Clear($macBytes, 0, $macBytes.Length)
    $computedBindingDigest = Get-CanonicalDeviceBindingDigest `
        -DeviceId $deviceIdText `
        -Hostname $bindingHostname `
        -Ipv4Address $bindingIpv4Address `
        -MacAddress $bindingMacAddress
    if ($computedBindingDigest -cne $bindingDigest) {
        throw 'The commissioned device binding digest does not match its fields.'
    }
    [byte[]]$uninstallSalt = ConvertFrom-CanonicalBase64Url `
        -Value ([string]$uninstallKeyVerifier.salt_base64url) `
        -ExpectedBytes 16
    [byte[]]$uninstallVerifierBytes = ConvertFrom-CanonicalBase64Url `
        -Value ([string]$uninstallKeyVerifier.verifier_base64url) `
        -ExpectedBytes 32
    [Array]::Clear($uninstallSalt, 0, $uninstallSalt.Length)
    [Array]::Clear(
        $uninstallVerifierBytes,
        0,
        $uninstallVerifierBytes.Length)
}

[byte[]]$webCaDer =
    Read-PublicCertificateDer `
        -Path $webTrustAnchorFullPath `
        -Purpose 'HTTPS'
[byte[]]$tunnelCaDer =
    Read-PublicCertificateDer `
        -Path $tunnelTrustAnchorFullPath `
        -Purpose 'IKEv2 tunnel'
[byte[]]$deviceIssuingCaDer =
    Read-PublicCertificateDer `
        -Path $deviceIssuingTrustAnchorFullPath `
        -Purpose 'device certificate issuing'
$webCaBase64 = [Convert]::ToBase64String($webCaDer)
$tunnelCaBase64 = [Convert]::ToBase64String($tunnelCaDer)
$deviceIssuingCaBase64 = [Convert]::ToBase64String($deviceIssuingCaDer)
$tunnelCaSha256 = (
    Get-CertificateSha256 -Certificate (
        [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $tunnelCaDer))).ToUpperInvariant()
$deviceIssuingCaSha256 = (
    Get-CertificateSha256 -Certificate (
        [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $deviceIssuingCaDer))).ToUpperInvariant()

$dotnetCandidates = @(
    (Join-Path $repoRoot '.dotnet\dotnet.exe'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet\dotnet.exe')
)
$dotnetCommand = Get-Command dotnet -ErrorAction SilentlyContinue
if ($dotnetCommand) {
    $dotnetCandidates = @($dotnetCommand.Source) + $dotnetCandidates
}
$dotnetExe = $dotnetCandidates |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
    Select-Object -First 1
if (-not $dotnetExe) {
    throw 'The .NET SDK executable was not found.'
}
$observedDotnetSdkVersion = (& $dotnetExe --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or
    $observedDotnetSdkVersion -cne $requiredDotnetSdkVersion) {
    throw (
        'The Windows release requires the exact reviewed .NET SDK ' +
        "$requiredDotnetSdkVersion; observed '$observedDotnetSdkVersion'.")
}

New-Directory -Path $artifactRoot
if (Test-Path -LiteralPath $releaseRoot) {
    throw "Release output already exists: $releaseRoot"
}
New-Directory -Path $publishRoot
New-Directory -Path $metadataRoot
New-Directory -Path $installerOut
New-Directory -Path $installerBuildRoot

$projects = @(
    (Join-Path $clientRoot (
        'src\SecureTransmission.Client.Service\' +
        'SecureTransmission.Client.Service.csproj')),
    (Join-Path $clientRoot (
        'src\SecureTransmission.IpsecClient\' +
        'SecureTransmission.IpsecClient.csproj'))
)
$preparedPayloadManifest = $null
if ([string]::IsNullOrWhiteSpace($PreparedPayloadPath)) {
    foreach ($project in $projects) {
        Publish-SingleFileProject -Project $project -Output $publishRoot
    }

    $jdk25Home = Resolve-Jdk25Home
    $javaBuildRoot = Join-Path $installerBuildRoot 'java-client'
    Publish-JavaClientUi `
        -JavaHome $jdk25Home `
        -BuildRoot $javaBuildRoot `
        -Output $publishRoot `
        -AppVersion $ProductVersion
}
else {
    $preparedPayloadManifest = Import-CompiledPayloadBundle `
        -Source $PreparedPayloadPath `
        -Output $publishRoot `
        -ExpectedProductVersion $ProductVersion
}

$serviceExe =
    Join-Path $publishRoot 'SecureTransmission.VpnClient.Service.exe'
$uiExe =
    Join-Path $publishRoot 'SecureTransmission.VpnClient.Ui.exe'
$ipsecExe =
    Join-Path $publishRoot 'SecureTransmission.IpsecClient.exe'
foreach ($path in @($serviceExe, $uiExe, $ipsecExe)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Published release executable is missing: $path"
    }
}

$localSigningCertificate = Get-LocalDevCodeSigningCertificate
$localSigningCertificatePath =
    Join-Path $metadataRoot 'local-dev-code-signing.cer'
Export-Certificate `
    -Cert $localSigningCertificate `
    -FilePath $localSigningCertificatePath `
    -Force | Out-Null
foreach ($store in @(
        'Cert:\CurrentUser\Root',
        'Cert:\CurrentUser\TrustedPublisher')) {
    Import-Certificate `
        -FilePath $localSigningCertificatePath `
        -CertStoreLocation $store | Out-Null
}
if ($null -eq $preparedPayloadManifest) {
    foreach ($executable in @($serviceExe, $uiExe, $ipsecExe)) {
        Set-LocalDevAuthenticodeSignature `
            -Path $executable `
            -Certificate $localSigningCertificate
    }
}
$publisherSha256 =
    (Get-CertificateSha256 -Certificate $localSigningCertificate).
        ToUpperInvariant()
if ($null -ne $preparedPayloadManifest -and
    [string]$preparedPayloadManifest.local_dev_publisher_sha256 -cne
        $publisherSha256) {
    throw 'The prepared compiled payload publisher does not match this builder.'
}
foreach ($executable in @($serviceExe, $uiExe, $ipsecExe)) {
    [void](Assert-AuthenticodeSigner `
        -Path $executable `
        -ExpectedSignerSha256 $publisherSha256)
}
$genericActivationScriptPath =
    Join-Path $metadataRoot 'Activate-GenericWindowsClient.ps1'
$uninstallHelperScriptPath =
    Join-Path $metadataRoot 'Uninstall-SecureTransmissionVpnClient.ps1'
if ($GenericPreEnrollment) {
    $genericActivationSource =
        Join-Path $templateRoot 'Activate-GenericWindowsClient.ps1'
    Copy-Item `
        -LiteralPath $genericActivationSource `
        -Destination $genericActivationScriptPath
    Assert-PowerShellSyntax -Path $genericActivationScriptPath
    Assert-AsciiFile -Path $genericActivationScriptPath
    Set-LocalDevAuthenticodeSignature `
        -Path $genericActivationScriptPath `
        -Certificate $localSigningCertificate
    [void](Assert-AuthenticodeSigner `
        -Path $genericActivationScriptPath `
        -ExpectedSignerSha256 $publisherSha256)
}
if (-not $GenericPreEnrollment) {
    $uninstallHelperSource =
        Join-Path $templateRoot 'Uninstall-SecureTransmissionVpnClient.ps1'
    Copy-Item `
        -LiteralPath $uninstallHelperSource `
        -Destination $uninstallHelperScriptPath
    Assert-PowerShellSyntax -Path $uninstallHelperScriptPath
    Assert-AsciiFile -Path $uninstallHelperScriptPath
    Set-LocalDevAuthenticodeSignature `
        -Path $uninstallHelperScriptPath `
        -Certificate $localSigningCertificate
    [void](Assert-AuthenticodeSigner `
        -Path $uninstallHelperScriptPath `
        -ExpectedSignerSha256 $publisherSha256)
}
$invalidNativePayload = @(
    Get-ChildItem -LiteralPath $publishRoot -Recurse -File |
        Where-Object { $_.Extension -in @('.exe', '.dll') } |
        ForEach-Object {
            $signature = Get-AuthenticodeSignature -LiteralPath $_.FullName
            if ($signature.Status -ne 'Valid') {
                $_.FullName
            }
        })
if ($invalidNativePayload.Count -ne 0) {
    throw (
        'The release contains unsigned or untrusted native binaries: ' +
        ($invalidNativePayload -join ', '))
}
$compiledPayloadManifest = $preparedPayloadManifest
if (-not [string]::IsNullOrWhiteSpace($CompiledPayloadOutputPath)) {
    $compiledOutputFullPath = Assert-WorkspacePath `
        -Path $CompiledPayloadOutputPath
    $releasePrefix = [IO.Path]::GetFullPath($releaseRoot).TrimEnd('\') + '\'
    if ($compiledOutputFullPath.StartsWith(
            $releasePrefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'CompiledPayloadOutputPath cannot be inside a device release.'
    }
    $compiledPayloadManifest = Export-CompiledPayloadBundle `
        -Source $publishRoot `
        -Output $compiledOutputFullPath `
        -ExpectedProductVersion $ProductVersion `
        -PublisherSha256 $publisherSha256
}
$compiledPayloadSetSha256 = if ($null -ne $compiledPayloadManifest) {
    [string]$compiledPayloadManifest.payload_set_sha256
}
else {
    Get-CompiledPayloadSetSha256 `
        -Entries @(Get-CompiledPayloadEntries -PayloadRoot $publishRoot)
}

$installedServicePath =
    'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe'
$installedUiPath =
    'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Ui.exe'
$installedIpsecPath =
    'C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe'
$executableInventory = @(
    [ordered]@{
        role = 'clientService'
        executablePath = $installedServicePath
        sha256 = Get-FileSha256 -Path $serviceExe
        publisherSha256Thumbprints = @($publisherSha256)
    },
    [ordered]@{
        role = 'tunnelTransport'
        executablePath = $installedIpsecPath
        sha256 = Get-FileSha256 -Path $ipsecExe
        publisherSha256Thumbprints = @($publisherSha256)
    },
    [ordered]@{
        role = 'oidcInteractiveBrowser'
        executablePath = $installedUiPath
        sha256 = Get-FileSha256 -Path $uiExe
        publisherSha256Thumbprints = @($publisherSha256)
    }
)

$publicApiBaseUri = "https://${PinnedServerName}:${ControlPlanePort}/api/v1/"
$brokerApiBaseUri = "https://${BrokerServerName}:${BrokerPort}/api/v1/"
$deviceIdN = $deviceId.ToString('N')
$tunnelAdmissionControlEndpoints = @(
    $resolvedGatewayEndpoints | ForEach-Object {
        [ordered]@{
            role = 'tunnelAdmission'
            address = $_.address
            port = $AdmissionPort
        }
    })
$gatewayEndpointSummary = (($resolvedGatewayEndpoints | ForEach-Object {
            "$($_.gatewayId)=$($_.address)"
        }) -join ', ')
$commissionedBootstrapDnsEndpoints = @(
    $resolvedBootstrapDnsAddresses | ForEach-Object {
        [ordered]@{ address = $_ }
    })
$clientConfig = [ordered]@{
    schemaVersion = 1
    deviceId = $deviceId
    interactiveSessions = @(
        [ordered]@{
            expectedUserSid =
                'S-1-5-21-111111111-222222222-333333333-1001'
            expectedSessionId = 1
        }
    )
    networkPolicy = [ordered]@{
        policyGeneration = 1
        tunnelGatewayEndpoints = @($resolvedGatewayEndpoints)
        controlEndpoints = @(
            [ordered]@{
                role = 'policyControlPlane'
                address = $LanAddress
                port = $ControlPlanePort
            },
            [ordered]@{
                role = 'oidcBackChannel'
                address = $LanAddress
                port = $ControlPlanePort
            },
            [ordered]@{
                role = 'oidcInteractiveBrowser'
                address = $LanAddress
                port = $ControlPlanePort
            },
            [ordered]@{
                role = 'tunnelBroker'
                address = $LanAddress
                port = $BrokerPort
            },
            [ordered]@{
                role = 'deviceEnrollment'
                address = $LanAddress
                port = $ControlPlanePort
            },
            [ordered]@{
                role = 'certificateRenewal'
                address = $LanAddress
                port = $BrokerPort
            },
            [ordered]@{
                role = 'certificateTrust'
                address = $LanAddress
                port = $ControlPlanePort
            }
        ) + @($tunnelAdmissionControlEndpoints)
        bootstrapDnsEndpoints = @($commissionedBootstrapDnsEndpoints)
        applicationPaths = @(
            [ordered]@{
                role = 'clientService'
                executablePath = $installedServicePath
            },
            [ordered]@{
                role = 'tunnelTransport'
                executablePath = $installedIpsecPath
            },
            [ordered]@{
                role = 'oidcInteractiveBrowser'
                executablePath = $installedUiPath
            }
        )
        protectedNetworks = @($ProtectedNetwork)
        tunnelInterfaceIndex = 0
        protectedResolverEstablished = $true
        protectedDnsServers = @($ProtectedDnsAddress)
    }
    executableInventory = $executableInventory
    approvedSecurityProfileId = $securityProfile
    oidcTls = [ordered]@{
        expectedServerName = $PinnedServerName
        trustAnchorsBase64Der = @($webCaBase64)
        revocationMode = 'noCheck'
    }
    oidc = [ordered]@{
        issuer =
            "https://${PinnedServerName}:${ControlPlanePort}/api/v1/oidc"
        clientId = 'secure-transmission-windows'
        accessTokenAudience = 'secure-transmission-tunnel-broker'
        redirectUri = 'http://127.0.0.1:48731/callback'
        scopes = @('openid', 'profile')
        allowedAcrValues = @('urn:secure-transmission:acr:mfa')
        requiredMfaMethods = @('totp')
        securityEpochClaim = 'auth_epoch'
        authorizationLifetimeSeconds = 300
        clockSkewSeconds = 30
        maximumTokenLifetimeSeconds = 600
        maximumMfaAgeSeconds = 600
        httpTimeoutSeconds = 15
        sessionSignOutEndpoint =
            "https://${PinnedServerName}:${ControlPlanePort}/api/v1/client/session/signout"
        accessPortalUri =
            "https://${PinnedServerName}:${ControlPlanePort}/access/?prompt=login"
    }
    brokerTls = [ordered]@{
        expectedServerName = $BrokerServerName
        trustAnchorsBase64Der = @($webCaBase64)
        revocationMode = 'noCheck'
    }
    broker = [ordered]@{
        apiBaseUri = $brokerApiBaseUri
        requestTimeoutSeconds = 15
        maximumResponseBytes = 32768
    }
    certificateLifecycle = [ordered]@{
        apiBaseUri = $publicApiBaseUri
        requestTimeoutSeconds = 15
        maximumResponseBytes = 65536
        tls = [ordered]@{
            expectedServerName = $PinnedServerName
            trustAnchorsBase64Der = @($webCaBase64)
            revocationMode = 'noCheck'
        }
        issuingTrustAnchorsBase64Der = @($deviceIssuingCaBase64)
        issuedCertificateRevocationMode = 'noCheck'
    }
    machineCertificate = [ordered]@{
        storeName = 'my'
        storeLocation = 'localMachine'
        certificateThumbprintSha256 = $placeholderCertificateSha256
        cngKeyName =
            "SecureTransmission.Device.$deviceIdN.AAAAAAAAAAAAAAAA"
        ikeIdentity = "st-${deviceIdN}-aaaaaaaaaaaaaaaaaaaaaaaaaa"
        enrollmentAttestationVerified = $false
    }
    protectedDns = [ordered]@{
        interfaceAlias = $profileName
    }
    ikev2Ipsec = [ordered]@{
        executablePath = $installedIpsecPath
        startupTimeoutSeconds = 60
        profileName = $profileName
        admissionPort = $AdmissionPort
        admissionServerTrustAnchorSha256 = $tunnelCaSha256
    }
    localIpc = [ordered]@{
        maximumConsecutiveRejectedPeers = 20
        sessionDiscoveryMode = 'windowsWtsActiveSessions'
    }
}

if ($DemoStage1BrowserGateway) {
    if (-not $GenericPreEnrollment) {
        throw '-DemoStage1BrowserGateway is supported only with -GenericPreEnrollment.'
    }
    $clientConfig.networkPolicy.controlEndpoints += [ordered]@{
        role = 'oidcInteractiveBrowser'
        address = $LanAddress
        port = $ApplicationPort
    }
}

$clientConfigPath = Join-Path $metadataRoot 'client-service.json'
$preEnrollmentConfigPath = Join-Path $metadataRoot 'pre-enrollment.json'
if ($GenericPreEnrollment) {
    [void]$clientConfig.Remove('deviceId')
    [void]$clientConfig.Remove('interactiveSessions')
    [void]$clientConfig.Remove('machineCertificate')
    $preEnrollmentConfig = [ordered]@{
        schemaVersion = 1
        kind = 'secure-transmission.windows-client.generic-pre-enrollment.v1'
        apiBaseUri = $publicApiBaseUri
        expectedServerName = $PinnedServerName
        tlsTrustAnchorsBase64Der = @($webCaBase64)
        issuingTrustAnchorsBase64Der = @($deviceIssuingCaBase64)
        commissioningAssuranceMode = $commissioningAssuranceMode
        preEnrollmentNetworkPolicy = [ordered]@{
            policyGeneration = 1
            controlEndpoints = @(
                [ordered]@{
                    role = 'policyControlPlane'
                    address = $LanAddress
                    port = $ControlPlanePort
                },
                [ordered]@{
                    role = 'oidcInteractiveBrowser'
                    address = $LanAddress
                    port = $ControlPlanePort
                },
                [ordered]@{
                    role = 'deviceEnrollment'
                    address = $LanAddress
                    port = $ControlPlanePort
                },
                [ordered]@{
                    role = 'certificateTrust'
                    address = $LanAddress
                    port = $ControlPlanePort
                }
            )
            bootstrapDnsEndpoints = @($resolvedBootstrapDnsAddresses)
            applicationPaths = @(
                [ordered]@{
                    role = 'clientService'
                    executablePath = $installedServicePath
                },
                [ordered]@{
                    role = 'oidcInteractiveBrowser'
                    executablePath = $installedUiPath
                }
            )
        }
        commissionedConfigurationTemplate = $clientConfig
    }
    if ($DemoStage1BrowserGateway) {
        $preEnrollmentConfig.preEnrollmentNetworkPolicy.controlEndpoints +=
            [ordered]@{
                role = 'oidcInteractiveBrowser'
                address = $LanAddress
                port = $ApplicationPort
            }
    }
    if ($commissioningAssuranceMode -eq 'raVerified') {
        $preEnrollmentConfig.expectedRaVerifierKeyId =
            $ExpectedRaVerifierKeyId
    }
    Write-JsonFile `
        -Value $preEnrollmentConfig `
        -Path $preEnrollmentConfigPath
    $packageConfigurationPath = $preEnrollmentConfigPath
    $configurationSemanticValidation =
        Invoke-ServiceConfigContentValidation `
            -Path $preEnrollmentConfigPath `
            -ValidationCommand '--validate-pre-enrollment-config' `
            -RequiredOutputPattern `
                'PASS: generic pre-enrollment configuration is valid' `
            -SuccessfulResult 'pass-pre-enrollment'
}
else {
    Write-JsonFile -Value $clientConfig -Path $clientConfigPath
    $packageConfigurationPath = $clientConfigPath
    $configurationSemanticValidation =
        Invoke-ServiceConfigContentValidation -Path $clientConfigPath
}

$deviceBindingManifestPath = if ($GenericPreEnrollment) {
    Join-Path $installerRoot 'device-install-binding.template.json'
}
else {
    $path = Join-Path $metadataRoot 'device-install-binding.json'
    Write-JsonFile -Path $path -Value ([ordered]@{
        schemaVersion = 1
        kind =
            'secure-transmission.windows-client.device-install-binding.v1'
        deviceId = $deviceId
        hostname = $bindingHostname
        ipv4Address = $bindingIpv4Address
        macAddress = $bindingMacAddress
        digestSha256 = $bindingDigest
    })
    $path
}
$uninstallAuthorizationManifestPath = if ($GenericPreEnrollment) {
    Join-Path $installerRoot 'uninstall-authorization.template.json'
}
else {
    $path = Join-Path $metadataRoot 'uninstall-authorization.json'
    Write-JsonFile -Path $path -Value ([ordered]@{
        schemaVersion = 1
        kind =
            'secure-transmission.windows-client.uninstall-authorization.v1'
        deviceId = $deviceId
        format = [string]$uninstallKeyVerifier.format
        iterations = [int]$uninstallKeyVerifier.iterations
        saltBase64Url = [string]$uninstallKeyVerifier.salt_base64url
        verifierBase64Url = [string]$uninstallKeyVerifier.verifier_base64url
        version = [int]$uninstallKeyVerifier.version
    })
    $path
}

$installerEvidence = [ordered]@{
    schemaVersion = 1
    productName = 'Secure Transmission VPN Client'
    productVersion = "$ProductVersion+local.$timestamp"
    packageSha256 = '0' * 64
    packagePublisherSha256Thumbprint = $publisherSha256
    executableInventory = $executableInventory
    service = [ordered]@{
        serviceName = 'Secure Transmission VPN Client'
        account = 'LocalSystem'
        startType = 'Automatic'
        imagePath = $installedServicePath
        runsInSessionZero = $true
        failureActionsConfigured = $true
    }
    configurationFile = [ordered]@{
        path = if ($GenericPreEnrollment) {
            'C:\ProgramData\Secure Transmission\pre-enrollment.json'
        }
        else {
            'C:\ProgramData\Secure Transmission\client-service.json'
        }
        inheritanceDisabled = $true
        ownerRestrictedToSystemOrAdministrators = $true
        mutatingAccessRestrictedToSystemAndAdministrators = $true
        rejectsReparsePointsAndAlternateStreams = $true
    }
    wfp = [ordered]@{
        persistentProviderAndSublayerCreatedBeforeIpcReadiness = $true
        providerAndSublayerAclProtected = $true
        filterAclProtected = $true
        reconcilesBeforeIpcReady = $true
        leavesDefaultBlockDuringRepairAndFailedUpdate = $true
        removesManagedObjectsOnlyOnSignedElevatedUninstall = $true
    }
    update = [ordered]@{
        packageSignatureRequired = $true
        manifestSignatureRequired = $true
        requiresAdminApproval = $true
        replacesExecutableInventoryAtomically = $true
        rollbackSupported = $true
        rollbackKeepsFailClosedUntilPreviousPolicyVerified = $true
    }
    uninstall = [ordered]@{
        requiresElevatedSignedUninstaller = $true
        requiresPerDeviceSixDigitAdministratorKey = $true
        storesOnlySaltedUninstallKeyVerifier = $true
        validatesKeyBeforeStoppingService = $true
        rateLimitsFailedKeyAttempts = $true
        revokesTunnelAndClosesIpcBeforeRemovingFilters = $true
        resetsIpv4AndIpv6DnsToDhcp = $true
        removesManagedIkev2ProfileAndProcesses = $true
        verifiesNoManagedWfpObjectsRemain = $true
        removesCertificatesKeysAndConfigOnlyAfterTunnelStopped = $true
        leavesAuditEvidence = $true
        failsClosedOnPartialFailure = $true
    }
}
$installerEvidencePath =
    Join-Path $metadataRoot 'installer-evidence.json'
Write-JsonFile -Value $installerEvidence -Path $installerEvidencePath

$wixBuildLogPath = Join-Path $metadataRoot 'wix-build.log'
$baseInstallerArguments = @(
    'build',
    (Join-Path $installerRoot 'SecureTransmission.Client.Installer.wixproj'),
    '--configuration', 'Release',
    '--no-incremental',
    '-t:Rebuild',
    "-p:ProductVersion=$ProductVersion",
    "-p:PackageUpgradeCode=$packageUpgradeCode",
    "-p:PublishRoot=$publishRoot",
    "-p:ClientServiceConfiguration=$packageConfigurationPath",
    "-p:PreEnrollmentConfiguration=$packageConfigurationPath",
    "-p:GenericPreEnrollment=$($GenericPreEnrollment.ToString().ToLowerInvariant())",
    "-p:GenericActivationScript=$genericActivationScriptPath",
    "-p:InstallerEvidenceManifest=$installerEvidencePath",
    "-p:DeviceBindingManifest=$deviceBindingManifestPath",
    "-p:UninstallAuthorizationManifest=$uninstallAuthorizationManifestPath",
    "-p:UninstallHelperScript=$uninstallHelperScriptPath",
    '-p:EnableUnsignedInstallerBuild=true',
    "-p:SuppressServiceStartOnInstall=$(((-not $GenericPreEnrollment)).ToString().ToLowerInvariant())",
    "-p:OutputPath=$installerBuildRoot\"
)

function Invoke-WixPackageBuild {
    param([switch]$SuppressValidation)

    $arguments = @($baseInstallerArguments)
    if ($SuppressValidation) {
        $arguments += '-p:SuppressValidation=true'
    }
    $output = @(& $dotnetExe @arguments 2>&1)
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output = $output
        SuppressedValidation = [bool]$SuppressValidation
    }
}

$wixBuild = Invoke-WixPackageBuild
$wixBuildLog = @(
    "== strict-ice-validation exit $($wixBuild.ExitCode) =="
    $wixBuild.Output
    ''
)
$wixBuildOutput = $wixBuild.Output
$wixBuildExitCode = $wixBuild.ExitCode
$wixValidationEvidence = [ordered]@{
    ice_validation = 'pass'
    strict_attempt_exit_code = $wixBuild.ExitCode
    host_policy_fallback_used = $false
    log = 'metadata/wix-build.log'
}
if ($wixBuildExitCode -ne 0 -and
    (($wixBuildOutput -join [Environment]::NewLine) -match 'WIX1105') -and
    $AllowHostPolicyBlockedIceFallback) {
    $fallbackBuild = Invoke-WixPackageBuild -SuppressValidation
    $wixBuildLog += @(
        "== host-policy-blocked-ice-fallback exit $($fallbackBuild.ExitCode) =="
        $fallbackBuild.Output
        ''
    )
    $wixBuildOutput = $fallbackBuild.Output
    $wixBuildExitCode = $fallbackBuild.ExitCode
    $wixValidationEvidence = [ordered]@{
        ice_validation = 'host_policy_blocked'
        strict_attempt_exit_code = $wixBuild.ExitCode
        strict_attempt_error = 'WIX1105'
        host_policy_fallback_used = $true
        fallback_exit_code = $fallbackBuild.ExitCode
        fallback_suppressed_validation = $true
        log = 'metadata/wix-build.log'
    }
}
[IO.File]::WriteAllText(
    $wixBuildLogPath,
    (($wixBuildLog -join [Environment]::NewLine) + [Environment]::NewLine),
    [Text.UTF8Encoding]::new($false))
if ($wixBuildExitCode -ne 0) {
    $summary = (
        $wixBuildOutput |
        Where-Object { $_ -match 'error|warning|WIX[0-9]+' } |
        Select-Object -First 8
    ) -join ' '
    if ([string]::IsNullOrWhiteSpace($summary)) {
        $summary = 'see metadata\wix-build.log'
    }
    throw "WiX MSI build failed: $summary"
}

$builtMsiPath =
    Join-Path $installerBuildRoot 'SecureTransmission.Client.Installer.msi'
if (-not (Test-Path -LiteralPath $builtMsiPath -PathType Leaf)) {
    $builtMsiPath = Get-ChildItem `
        -LiteralPath $installerBuildRoot `
        -Recurse `
        -Filter '*.msi' |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $builtMsiPath) {
    throw 'MSI output was not found.'
}
if ((Get-MsiProperty -Path $builtMsiPath -Name 'ProductVersion') -ne
        $ProductVersion) {
    throw 'The MSI ProductVersion does not match the requested release.'
}
$msiUpgradeCodeText = Get-MsiProperty `
    -Path $builtMsiPath `
    -Name 'UpgradeCode'
$msiUpgradeCode = [guid]::Empty
if (-not [guid]::TryParse($msiUpgradeCodeText, [ref]$msiUpgradeCode) -or
    $msiUpgradeCode -ne [guid]$packageUpgradeCode) {
    throw 'The MSI UpgradeCode is not bound to the requested release family.'
}
$signedMsiStagingPath =
    Join-Path $installerBuildRoot 'SecureTransmission.Client.Installer.signed.msi'
Copy-Item `
    -LiteralPath $builtMsiPath `
    -Destination $signedMsiStagingPath
Set-LocalDevAuthenticodeSignature `
    -Path $signedMsiStagingPath `
    -Certificate $localSigningCertificate

$msiPath =
    Join-Path $installerOut 'SecureTransmission.Client.Installer.msi'
Copy-Item `
    -LiteralPath $signedMsiStagingPath `
    -Destination $msiPath
if ((Get-FileSha256 -Path $msiPath) -ne
    (Get-FileSha256 -Path $signedMsiStagingPath)) {
    throw 'The signed MSI changed while copying from the isolated build stage.'
}
Remove-VerifiedTemporaryDirectory -Path $installerBuildRoot

$webCaOutput = Join-Path $metadataRoot 'web-tls-ca.cer'
$tunnelCaOutput = Join-Path $metadataRoot 'tunnel-ca.cer'
$deviceIssuingCaOutput = Join-Path $metadataRoot 'device-issuing-ca.cer'
[IO.File]::WriteAllBytes($webCaOutput, $webCaDer)
[IO.File]::WriteAllBytes($tunnelCaOutput, $tunnelCaDer)
[IO.File]::WriteAllBytes($deviceIssuingCaOutput, $deviceIssuingCaDer)

if (-not $GenericPreEnrollment) {
    $enrollmentMetadata = [ordered]@{
        schemaVersion = 1
        deviceId = $deviceId
        deviceDnsName = $deviceDnsName
        apiBaseUri = $publicApiBaseUri
        expectedServerName = $PinnedServerName
        tlsTrustAnchorsBase64Der = @($webCaBase64)
        issuingTrustAnchorsBase64Der = @($deviceIssuingCaBase64)
    }
    $enrollmentMetadataPath =
        Join-Path $metadataRoot 'local-enrollment.json'
    Write-JsonFile `
        -Value $enrollmentMetadata `
        -Path $enrollmentMetadataPath
    $bootstrapAuthorizationPath =
        Join-Path $metadataRoot 'local-bootstrap-authorization.txt'
    [IO.File]::WriteAllText(
        $bootstrapAuthorizationPath,
        $bootstrapAuthorization,
        [Text.ASCIIEncoding]::new())
}

$releaseHelperNames = if ($GenericPreEnrollment) {
    @()
}
else {
    @(
        'Install-LocalWindowsClient.ps1',
        'Install-LocalWindowsClient.cmd',
        'Start-LocalWindowsClient.ps1',
        'Start-LocalWindowsClient.cmd',
        'Diagnose-LocalWindowsClient.ps1',
        'Diagnose-LocalWindowsClient.cmd'
    )
}
foreach ($name in $releaseHelperNames) {
    $source = Join-Path $templateRoot $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Release helper template is missing: $source"
    }
    Copy-Item `
        -LiteralPath $source `
        -Destination (Join-Path $releaseRoot $name)
}
$signedReleaseHelperPaths = @(
    $releaseHelperNames |
        Where-Object { [IO.Path]::GetExtension($_) -ieq '.ps1' } |
        ForEach-Object { Join-Path $releaseRoot $_ })
foreach ($helperPath in $signedReleaseHelperPaths) {
    Assert-PowerShellSyntax -Path $helperPath
    Assert-AsciiFile -Path $helperPath
    Set-LocalDevAuthenticodeSignature `
        -Path $helperPath `
        -Certificate $localSigningCertificate
    [void](Assert-AuthenticodeSigner `
        -Path $helperPath `
        -ExpectedSignerSha256 $publisherSha256)
}

$installNotesPath = Join-Path $releaseRoot 'INSTALL.txt'
$genericAssuranceNotes = if ($commissioningAssuranceMode -eq
    'demoLocalCaHardwareKey') {
@"
6. The pinned demo CA response is chain- and device-validated before the runtime
   configuration is written atomically with truthful demo-local-CA assurance.

The production/default assurance profile additionally requires an externally
verified, device/CSR/public-key-bound RA receipt before commissioning.
"@
}
else {
@"
6. Commissioning completes only after the client verifies the pinned issuer
   chain and an externally verified, device/CSR/public-key-bound RA receipt.
"@
}
$installNotes = if ($GenericPreEnrollment) {
@"
Secure Transmission Windows Client $releaseLabel

PQC-GRADE ARCHITECTURE

This is one generic signed Windows installer. It contains no device identity,
activation code, bootstrap authorization, private key, PFX, or commissioned
machine-certificate selector.

Install:
1. Run installer\SecureTransmission.Client.Installer.msi.
2. Open Start > Secure Transmission > Activate Secure Transmission VPN Client.
3. Enter the one-time device activation supplied by the administrator.
4. The LocalSystem service first applies control-plane-only WFP protection.
   Name resolution uses the signed activation launcher's pinned hosts entry;
   no public bootstrap DNS resolver is commissioned.
5. The laptop creates its non-exportable LocalMachine hardware key in Microsoft
   Platform Crypto Provider and submits its CSR to the pinned demo control plane.
$genericAssuranceNotes

Hybrid-PQC capability status is evidence-gated. A live hybrid connection badge
requires fresh verified ML-KEM-768 negotiation and downgrade-rejection evidence.
"@
}
else {
@"
Secure Transmission Windows Client $releaseLabel

PQC-GRADE ARCHITECTURE

Hybrid-PQC capability status is evidence-gated. The client displays a hybrid
connection badge only when fresh verified evidence confirms X25519 with
ML-KEM-768, AES-256-GCM traffic, rekey, and downgrade rejection.

The package is commissioned for:
- Gateways: $gatewayEndpointSummary, IKEv2 UDP 500 and NAT-T UDP 4500
- Control plane: https://${PinnedServerName}:${ControlPlanePort}/
- Device mTLS broker: https://${BrokerServerName}:${BrokerPort}/
- DNS bootstrap mode: $dnsResolutionMode via $($resolvedBootstrapDnsAddresses -join ', ')
- Protected DNS: $ProtectedDnsAddress over IPsec
- Protected application: https://${ApplicationFqdn}:${ApplicationPort}/ ($ApplicationVip)
- Device DNS identity: $deviceDnsName
- Bootstrap authorization expires: $($bootstrapExpiresAt.ToUniversalTime().ToString('o'))

Install:
1. Keep the managed laptop on its commissioned VLAN and verify the control,
   broker, gateway, and protected-DNS routes listed above.
2. An administrator must verify the approved outer ZIP and every manifest entry,
   then extract it into an ACL-locked directory that the intended VPN user can
   read and execute but cannot modify.
3. As that standard VPN user, launch the signed
   Install-LocalWindowsClient.ps1 from the locked directory and approve the
   helper's own UAC prompt. Do not pre-elevate the CMD wrapper.
4. Wait for the final "installed, commissioned, and running" message.
5. Open Start > Secure Transmission > Secure Transmission VPN Client.

Remove:
1. Open Start > Secure Transmission > Uninstall Secure Transmission VPN Client.
2. Enter the six-digit uninstall key supplied by the administrator for this
   device. The key is never accepted on a command line or written to MSI logs.
3. Removal stops the service and tunnel, resets IPv4/IPv6 DNS to DHCP, removes
   the managed IKEv2 profile and process, then transactionally removes every
   managed WFP filter, sublayer, and provider before deleting client files. It
   also removes only the machine trust anchors recorded as owned by the last
   Secure Transmission installation.

Do not run the MSI directly. The helper performs required public CA trust import,
the signed release's authoritative-DNS verification (or explicitly selected
local compatibility bootstrap), TPM-backed CSR enrollment, per-user IPC
commissioning, service startup, named-pipe verification, signed inventory
validation, and WFP inspection.

The helper never transports a private key or PFX. The laptop creates a
non-exportable LocalMachine key in Microsoft Platform Crypto Provider. The
bootstrap authorization is device-bound, short-lived, passed to the enrollment
process over stdin, and deleted from the extracted package after success.

If installation fails, run Diagnose-LocalWindowsClient.cmd. It writes
diagnose-local-client.json without private keys, PFX data, passwords, or bearer
tokens.

This local package uses a temporary development Authenticode publisher
certificate. Devices enforcing Smart App Control reject this locally self-signed
publisher. The helper detects that policy and exits before importing certificates
or installing software. Do not disable Smart App Control. Use a production package
signed with RSA by a certificate rooted in the Microsoft Trusted Root Program,
such as Microsoft Trusted Signing. Production promotion additionally requires
the commissioned CA/HSM, offline trust roots, rotation, and fail-closed downgrade
policy described by the PQC-grade architecture.
"@
}
[IO.File]::WriteAllText(
    $installNotesPath,
    $installNotes,
    [Text.ASCIIEncoding]::new())

foreach ($script in Get-ChildItem `
        -LiteralPath $releaseRoot `
        -Filter '*.ps1') {
    Assert-PowerShellSyntax -Path $script.FullName
    Assert-AsciiFile -Path $script.FullName
}
foreach ($helper in Get-ChildItem `
        -LiteralPath $releaseRoot `
        -File |
        Where-Object { $_.Extension -in @('.cmd', '.txt') }) {
    Assert-AsciiFile -Path $helper.FullName
}

$adapterEvidence = Invoke-IpsecAdapterSelfCheck
$adapterStatusAccepted =
    $adapterEvidence.status -eq 'ready' -or
    ($AllowHostPolicyBlockedBuildSelfChecks -and
     $adapterEvidence.status -eq 'host_policy_blocked')
if ($adapterEvidence.kind -ne
        'secure-transmission.windows-ipsec-client.self-check.v1' -or
    -not $adapterStatusAccepted -or
    $adapterEvidence.transport -ne 'ikev2-ipsec' -or
    $adapterEvidence.security_profile -ne 'pqc-grade-architecture' -or
    $adapterEvidence.pqc_capability_evidence -ne
        'fresh-independent-proof-required' -or
    $adapterEvidence.PSObject.Properties.Name -contains 'pqc') {
    throw 'The Windows native IKEv2 adapter evidence is invalid.'
}

New-Directory -Path $verificationRoot
$administrativeInstallArguments = @(
    '/a', $msiPath,
    '/qn',
    "TARGETDIR=$verificationRoot"
)
$administrativeArgumentLine =
    (($administrativeInstallArguments | ForEach-Object {
        ConvertTo-ProcessArgument -Value ([string]$_)
    }) -join ' ')
$administrativeInstall = Start-Process `
    -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') `
    -ArgumentList $administrativeArgumentLine `
    -Wait `
    -PassThru
if ($administrativeInstall.ExitCode -ne 0) {
    throw (
        'MSI administrative extraction failed with exit code ' +
        "$($administrativeInstall.ExitCode).")
}

$expectedExtractedPayload = [ordered]@{
    'SecureTransmission.VpnClient.Service.exe' =
        Get-FileSha256 -Path $serviceExe
    'SecureTransmission.VpnClient.Ui.exe' =
        Get-FileSha256 -Path $uiExe
    'SecureTransmission.IpsecClient.exe' =
        Get-FileSha256 -Path $ipsecExe
    'installer-evidence.json' =
        Get-FileSha256 -Path $installerEvidencePath
}
if (-not $GenericPreEnrollment) {
    $expectedExtractedPayload['device-install-binding.json'] =
        Get-FileSha256 -Path $deviceBindingManifestPath
    $expectedExtractedPayload['uninstall-authorization.json'] =
        Get-FileSha256 -Path $uninstallAuthorizationManifestPath
    $expectedExtractedPayload['Uninstall-SecureTransmissionVpnClient.ps1'] =
        Get-FileSha256 -Path $uninstallHelperScriptPath
}
$configurationPayloadName = if ($GenericPreEnrollment) {
    'pre-enrollment.json'
}
else {
    'client-service.json'
}
$expectedExtractedPayload[$configurationPayloadName] =
    Get-FileSha256 -Path $packageConfigurationPath
if ($GenericPreEnrollment) {
    $expectedExtractedPayload['Activate-GenericWindowsClient.ps1'] =
        Get-FileSha256 -Path $genericActivationScriptPath
}
$extractedPayloadEvidence = @()
foreach ($entry in $expectedExtractedPayload.GetEnumerator()) {
    $matches = @(
        Get-ChildItem `
            -LiteralPath $verificationRoot `
            -Recurse `
            -File `
            -Filter $entry.Key)
    if ($matches.Count -ne 1) {
        throw "MSI extraction did not contain exactly one $($entry.Key)."
    }
    $actualHash = Get-FileSha256 -Path $matches[0].FullName
    if ($actualHash -ne $entry.Value) {
        throw "MSI payload digest mismatch for $($entry.Key)."
    }
    $extractedPayloadEvidence += [ordered]@{
        name = $entry.Key
        sha256 = $actualHash
    }
}

$extractedUiMatches = @(
    Get-ChildItem `
        -LiteralPath $verificationRoot `
        -Recurse `
        -File `
        -Filter 'SecureTransmission.VpnClient.Ui.exe')
if ($extractedUiMatches.Count -ne 1) {
    throw 'The MSI extraction did not identify one installed JavaFX launcher.'
}
$extractedInstallRoot = $extractedUiMatches[0].DirectoryName
$publishedJavaFiles = @(
    Get-ChildItem `
        -LiteralPath @(
            (Join-Path $publishRoot 'app'),
            (Join-Path $publishRoot 'runtime')) `
        -Recurse `
        -File |
        Sort-Object FullName)
if ($publishedJavaFiles.Count -eq 0) {
    throw 'The publish directory contains no JavaFX app-image payload.'
}
foreach ($publishedJavaFile in $publishedJavaFiles) {
    $relativePath = Get-RelativeChildPath `
        -Root $publishRoot `
        -Path $publishedJavaFile.FullName
    $extractedPath = Join-Path $extractedInstallRoot $relativePath
    if (-not (Test-Path -LiteralPath $extractedPath -PathType Leaf)) {
        throw "The MSI extraction is missing JavaFX payload: $relativePath"
    }
    $actualHash = Get-FileSha256 -Path $extractedPath
    if ($actualHash -ne (Get-FileSha256 -Path $publishedJavaFile.FullName)) {
        throw "MSI JavaFX payload digest mismatch for $relativePath."
    }
    $extractedPayloadEvidence += [ordered]@{
        name = $relativePath.Replace('\', '/')
        sha256 = $actualHash
    }
}
$extractedJavaFileCount = @(
    Get-ChildItem `
        -LiteralPath @(
            (Join-Path $extractedInstallRoot 'app'),
            (Join-Path $extractedInstallRoot 'runtime')) `
        -Recurse `
        -File).Count
if ($extractedJavaFileCount -ne $publishedJavaFiles.Count) {
    throw (
        'The MSI JavaFX payload count differs from the verified app image: ' +
        "$extractedJavaFileCount extracted, $($publishedJavaFiles.Count) expected.")
}
$forbiddenExtractedPayload = @(
    Get-ChildItem -LiteralPath $verificationRoot -Recurse -File |
        Where-Object {
            $_.Name -match
                '(?i)(openvpn|\.ovpn$|dnsresolver|\.pfx$|\.p12$|private.*key)'
        })
if ($forbiddenExtractedPayload.Count -ne 0) {
    throw 'The MSI contains a forbidden legacy or secret-bearing payload.'
}
if ($GenericPreEnrollment) {
    $genericTextPayload = @(
        Get-ChildItem -LiteralPath $verificationRoot -Recurse -File |
            Where-Object { $_.Extension -in @('.json', '.txt', '.config') } |
            ForEach-Object {
                Get-Content -LiteralPath $_.FullName -Raw -ErrorAction Stop
            }) -join "`n"
    if ($genericTextPayload -match
            '(?i)(stb1\.|st_activate_|bootstrap[_-]?authorization|activation[_-]?code)' -or
        $genericTextPayload -match
            '[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}') {
        throw 'The generic MSI contains device-bound activation or identity material.'
    }
}

$authenticodeEvidence = @(
    Assert-AuthenticodeSigner `
        -Path $serviceExe `
        -ExpectedSignerSha256 $publisherSha256
    Assert-AuthenticodeSigner `
        -Path $uiExe `
        -ExpectedSignerSha256 $publisherSha256
    Assert-AuthenticodeSigner `
        -Path $ipsecExe `
        -ExpectedSignerSha256 $publisherSha256
    Assert-AuthenticodeSigner `
        -Path $msiPath `
        -ExpectedSignerSha256 $publisherSha256
)
if ($GenericPreEnrollment) {
    $authenticodeEvidence += Assert-AuthenticodeSigner `
        -Path $genericActivationScriptPath `
        -ExpectedSignerSha256 $publisherSha256
}
else {
    $authenticodeEvidence += Assert-AuthenticodeSigner `
        -Path $uninstallHelperScriptPath `
        -ExpectedSignerSha256 $publisherSha256
}
foreach ($helperPath in $signedReleaseHelperPaths) {
    $authenticodeEvidence += Assert-AuthenticodeSigner `
        -Path $helperPath `
        -ExpectedSignerSha256 $publisherSha256
}

$verificationEvidence = [ordered]@{
    kind = 'secure-transmission.windows-client.release-verification.v1'
    verified_at_utc = [DateTime]::UtcNow.ToString('o')
    product_version = $ProductVersion
    package_upgrade_code = $packageUpgradeCode
    compiled_payload_set_sha256 = $compiledPayloadSetSha256
    security_label = $securityLabel
    security_profile = $securityProfile
    pqc_capability_evidence = 'fresh-independent-proof-required'
    configuration_semantic_validation = $configurationSemanticValidation
    powershell_parser_validation = 'pass'
    ascii_helper_validation = 'pass'
    wix = $wixValidationEvidence
    ikev2_adapter_self_check = $adapterEvidence
    msi_administrative_extraction = 'pass'
    msi_payloads = $extractedPayloadEvidence
    forbidden_openvpn_dns_placeholder_or_secret_payloads = 0
    authenticode = $authenticodeEvidence
    web_tls_ca_sha256 = (
        Get-CertificateSha256 -Certificate (
            [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                $webCaDer))).ToUpperInvariant()
    tunnel_ca_sha256 = $tunnelCaSha256
    device_issuing_ca_sha256 = $deviceIssuingCaSha256
    generic_pre_enrollment = [bool]$GenericPreEnrollment
    commissioning_assurance_mode = $commissioningAssuranceMode
    dns_resolution_mode = $dnsResolutionMode
    bootstrap_dns_addresses = @($resolvedBootstrapDnsAddresses)
    gateway_id = $primaryGateway.gatewayId
    gateway_endpoints = @($resolvedGatewayEndpoints)
    tunnel_admission = [ordered]@{
        expected_gateway_id = $primaryGateway.gatewayId
        address = $primaryGateway.address
        port = $AdmissionPort
        transport = 'tls13-mtls'
    }
    application_vip = $ApplicationVip
}
if ($GenericPreEnrollment -and
    $commissioningAssuranceMode -eq 'raVerified') {
    $verificationEvidence.expected_ra_verifier_key_id =
        $ExpectedRaVerifierKeyId
}
if (-not $GenericPreEnrollment) {
    $verificationEvidence.release_id = $releaseId
    $verificationEvidence.device_id = $deviceId
    $verificationEvidence.device_dns_name = $deviceDnsName
    $verificationEvidence.device_binding_digest_sha256 = $bindingDigest
    $verificationEvidence.uninstall_key_version =
        [int]$uninstallKeyVerifier.version
    $verificationEvidence.uninstall_authorization =
        'device-bound-pbkdf2-sha256-verifier-only'
    $verificationEvidence.bootstrap_expires_at =
        $bootstrapExpiresAt.ToUniversalTime().ToString('o')
}
$verificationEvidencePath =
    Join-Path $metadataRoot 'release-verification.json'
Write-JsonFile `
    -Value $verificationEvidence `
    -Path $verificationEvidencePath

Remove-VerifiedDirectory -Path $verificationRoot
Remove-VerifiedDirectory -Path (Join-Path $releaseRoot 'publish')

if (-not $GenericPreEnrollment -and
    $bootstrapExpiresAt -le [DateTimeOffset]::UtcNow.AddMinutes(10)) {
    throw (
        'The device bootstrap authorization has less than ten minutes ' +
        'remaining after the build. Create a fresh commissioning record and ' +
        'reuse the already verified compiled payload.')
}

$manifestPath = Join-Path $releaseRoot 'release-manifest.json'
$artifactEntries = @(
    Get-ChildItem -LiteralPath $releaseRoot -Recurse -File |
        Where-Object { $_.FullName -ne $manifestPath } |
        Sort-Object FullName |
        ForEach-Object {
            [ordered]@{
                path = Get-RelativeReleasePath -Path $_.FullName
                sha256 = Get-FileSha256 -Path $_.FullName
                bytes = $_.Length
            }
        })
$releaseManifest = [ordered]@{
    kind = 'secure-transmission.windows-client.release.v2'
    generated_at_utc = [DateTime]::UtcNow.ToString('o')
    product_version = $ProductVersion
    release_label = $releaseLabel
    compiled_payload_set_sha256 = $compiledPayloadSetSha256
    security_label = $securityLabel
    security_profile = $securityProfile
    transport = 'strongswan-ikev2'
    pqc_capability_evidence = 'fresh-independent-proof-required'
    production_ready = $false
    dns_resolution_mode = $dnsResolutionMode
    bootstrap_dns_addresses = @($resolvedBootstrapDnsAddresses)
    gateway = [ordered]@{
        id = $primaryGateway.gatewayId
        address = $primaryGateway.address
        ike_udp_port = 500
        nat_t_udp_port = 4500
    }
    gateways = @($resolvedGatewayEndpoints)
    control_plane = [ordered]@{
        server_name = $PinnedServerName
        port = $ControlPlanePort
    }
    device_mtls_broker = [ordered]@{
        server_name = $BrokerServerName
        port = $BrokerPort
    }
    tunnel_admission = [ordered]@{
        expected_gateway_id = $primaryGateway.gatewayId
        address = $primaryGateway.address
        port = $AdmissionPort
        transport = 'tls13-mtls'
    }
    protected_network = $ProtectedNetwork
    protected_dns = $ProtectedDnsAddress
    application = [ordered]@{
        fqdn = $ApplicationFqdn
        vip = $ApplicationVip
        port = $ApplicationPort
    }
    generic_pre_enrollment = [bool]$GenericPreEnrollment
    commissioning_assurance_mode = $commissioningAssuranceMode
    local_dev_publisher_sha256 = $publisherSha256
    service_start_suppressed_in_msi = [bool](-not $GenericPreEnrollment)
    helper_performs_tpm_enrollment = $true
    wix = $wixValidationEvidence
    artifacts = $artifactEntries
    proof_boundary = (
        'Installable Windows IKEv2 demo client package. Hybrid-PQC capability ' +
        'status is supplied independently by fresh hash-bound evidence; live ' +
        'connection badges require exact negotiated algorithm telemetry.')
}
if ($GenericPreEnrollment -and
    $commissioningAssuranceMode -eq 'raVerified') {
    $releaseManifest.expected_ra_verifier_key_id =
        $ExpectedRaVerifierKeyId
}
if (-not $GenericPreEnrollment) {
    $releaseManifest.release_id = $releaseId
    $releaseManifest.commissioned_device_id = $deviceId
    $releaseManifest.commissioned_device_dns_name = $deviceDnsName
    $releaseManifest.device_binding_digest_sha256 = $bindingDigest
    $releaseManifest.uninstall_key_version =
        [int]$uninstallKeyVerifier.version
    $releaseManifest.uninstall_authorization =
        'administrator-held-six-digit-key-verifier-only'
    $releaseManifest.bootstrap_expires_at =
        $bootstrapExpiresAt.ToUniversalTime().ToString('o')
}
Write-JsonFile -Value $releaseManifest -Path $manifestPath

$manifestRoundTrip =
    Get-Content -LiteralPath $manifestPath -Raw |
    ConvertFrom-Json
foreach ($artifact in @($manifestRoundTrip.artifacts)) {
    $artifactPath = Join-Path $releaseRoot ([string]$artifact.path)
    if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf) -or
        (Get-FileSha256 -Path $artifactPath) -ne
            [string]$artifact.sha256) {
        throw "Final release manifest verification failed: $($artifact.path)"
    }
}

$archivePath = "$releaseRoot-package.zip"
Compress-Archive `
    -LiteralPath $releaseRoot `
    -DestinationPath $archivePath `
    -CompressionLevel Optimal `
    -Force
$archiveLength = (Get-Item -LiteralPath $archivePath -Force).Length
if ($archiveLength -lt 1 -or $archiveLength -gt $maximumClientPackageBytes) {
    throw (
        'The client package is outside the server registration limit of ' +
        "$maximumClientPackageBytes bytes: $archiveLength bytes.")
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archiveReader = [IO.Compression.ZipFile]::OpenRead($archivePath)
try {
    if ($archiveReader.Entries.Count -lt 1 -or
        $archiveReader.Entries.Count -gt 4096) {
        throw (
            'The client package ZIP entry count is outside the server ' +
            "registration limit of 1..4096: $($archiveReader.Entries.Count).")
    }
}
finally {
    $archiveReader.Dispose()
}
$archiveSha256 = Get-FileSha256 -Path $archivePath
$archiveHashPath = "$archivePath.sha256.txt"
[IO.File]::WriteAllText(
    $archiveHashPath,
    "$archiveSha256  $([IO.Path]::GetFileName($archivePath))`r`n",
    [Text.ASCIIEncoding]::new())

New-Directory -Path $archiveVerificationRoot
Expand-Archive `
    -LiteralPath $archivePath `
    -DestinationPath $archiveVerificationRoot `
    -Force
$expandedDirectories = @(
    Get-ChildItem `
        -LiteralPath $archiveVerificationRoot `
        -Directory)
if ($expandedDirectories.Count -ne 1) {
    throw 'The ZIP must contain exactly one release directory.'
}
$expandedRelease = $expandedDirectories[0]
$expandedManifestPath =
    Join-Path $expandedRelease.FullName 'release-manifest.json'
$expandedManifest =
    Get-Content -LiteralPath $expandedManifestPath -Raw |
    ConvertFrom-Json
foreach ($artifact in @($expandedManifest.artifacts)) {
    $expandedArtifactPath =
        Join-Path $expandedRelease.FullName ([string]$artifact.path)
    if (-not (Test-Path -LiteralPath $expandedArtifactPath -PathType Leaf) -or
        (Get-FileSha256 -Path $expandedArtifactPath) -ne
            [string]$artifact.sha256) {
        throw "ZIP round-trip verification failed: $($artifact.path)"
    }
}
Remove-VerifiedDirectory -Path $archiveVerificationRoot

if (-not $PreserveExistingReleaseArtifacts) {
    Remove-PreviousLocalReleaseArtifacts `
        -CurrentReleaseRoot $releaseRoot `
        -CurrentArchivePath $archivePath `
        -CurrentArchiveHashPath $archiveHashPath
}

Write-Host ''
Write-Host 'Verified Windows client demo release created.'
Write-Host "Release directory: $releaseRoot"
Write-Host "Package: $archivePath"
Write-Host "SHA-256: $archiveSha256"
Write-Host "Security label: $securityLabel"
