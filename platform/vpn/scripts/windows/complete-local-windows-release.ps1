#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$QaCommissioningPath =
        '.\deploy\runtime\local-windows-release-qa.json',
    [string]$LaptopCommissioningPath =
        '.\deploy\runtime\local-windows-laptop-commissioning.json',
    [string]$LanAddress = '',
    [string]$InteractiveUserSid,
    [int]$InteractiveSessionId = -1
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$envFile = Join-Path $repoRoot '.env.demo'
$builder = Join-Path $PSScriptRoot 'build-windows-client-release.ps1'
$installHarness = Join-Path $PSScriptRoot 'test-local-windows-client-install.ps1'
$firewallSetup = Join-Path $PSScriptRoot '..\demo\configure-local-demo-host.ps1'
$artifactRoot = Join-Path $repoRoot 'client\windows\artifacts\release'
$evidenceRoot = Join-Path $repoRoot 'client\windows\test-evidence'
$resultPath =
    Join-Path $evidenceRoot 'windows-client-local-release-qa-current.json'
$logPath =
    Join-Path $evidenceRoot 'windows-client-local-release-qa-current.log'
$serviceName = 'Secure Transmission VPN Client'
$installDirectory = Join-Path $env:ProgramFiles 'Secure Transmission'
$programDataDirectory = Join-Path $env:ProgramData 'Secure Transmission'
$configPath = Join-Path $programDataDirectory 'client-service.json'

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

function Resolve-WorkspaceFile {
    param([Parameter(Mandatory)][string]$Path)

    $candidate = $Path
    if (-not [IO.Path]::IsPathRooted($candidate)) {
        $candidate = Join-Path $repoRoot $candidate
    }
    $resolved = (Resolve-Path -LiteralPath $candidate).Path
    $fullPath = [IO.Path]::GetFullPath($resolved)
    $prefix = $repoRoot.TrimEnd('\') + '\'
    if (-not $fullPath.StartsWith(
            $prefix,
            [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Required file escapes the workspace: $fullPath"
    }
    return $fullPath
}

function Get-InstalledProducts {
    foreach ($key in @(
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        Get-ItemProperty -Path $key -ErrorAction SilentlyContinue |
            Where-Object {
                $property = $_.PSObject.Properties['DisplayName']
                $null -ne $property -and
                [string]$property.Value -eq $serviceName
            }
    }
}

function Get-Sha256 {
    param([Parameter(Mandatory)][string]$Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).
        Hash.ToLowerInvariant()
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

function Invoke-ReleaseBuild {
    param(
        [Parameter(Mandatory)][string]$CommissioningPath,
        [Parameter(Mandatory)][string]$ProductVersion
    )

    $commissioning =
        Get-Content -LiteralPath $CommissioningPath -Raw |
        ConvertFrom-Json
    $startedAt = [DateTime]::UtcNow
    $builderOutput = @()
    try {
        $builderOutput = @(& $builder `
            -CommissioningPath $CommissioningPath `
            -ProductVersion $ProductVersion `
            -LanAddress $LanAddress `
            -LocalDevTrustedSigning `
            -AllowHostPolicyBlockedIceFallback `
            -AllowHostPolicyBlockedBuildSelfChecks *>&1)
    }
    catch {
        foreach ($line in $builderOutput) {
            Write-Host ([string]$line)
        }
        throw
    }
    foreach ($line in $builderOutput) {
        Write-Host ([string]$line)
    }

    $candidates = @(
        Get-ChildItem -LiteralPath $artifactRoot -Directory |
            Where-Object {
                $_.Name -like "windows-client-$ProductVersion-local-*" -and
                $_.CreationTimeUtc -ge $startedAt.AddSeconds(-2) -and
                (Test-Path -LiteralPath (
                    Join-Path $_.FullName 'release-manifest.json') -PathType Leaf)
            } |
            Sort-Object CreationTimeUtc -Descending)
    if ($candidates.Count -ne 1) {
        throw "Could not identify one completed $ProductVersion release."
    }
    $release = $candidates[0]
    $manifestPath = Join-Path $release.FullName 'release-manifest.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw |
        ConvertFrom-Json
    if ([string]$manifest.product_version -ne $ProductVersion -or
        [string]$manifest.commissioned_device_id -ne
            [string]$commissioning.device_id -or
        [string]$manifest.commissioned_device_dns_name -ne
            [string]$commissioning.device_dns_name) {
        throw "The completed $ProductVersion release identity is incorrect."
    }
    $archivePath = "$($release.FullName)-package.zip"
    $archiveHashPath = "$archivePath.sha256.txt"
    if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $archiveHashPath -PathType Leaf)) {
        throw "The completed $ProductVersion release archive is missing."
    }
    $expectedArchiveHash =
        ([IO.File]::ReadAllText($archiveHashPath) -split '\s+')[0]
    if ((Get-Sha256 -Path $archivePath) -ne $expectedArchiveHash) {
        throw "The completed $ProductVersion archive digest is invalid."
    }
    return [pscustomobject]@{
        Root = $release.FullName
        Archive = $archivePath
        ArchiveSha256 = $expectedArchiveHash
        Manifest = $manifest
    }
}

function Invoke-QaInstall {
    param([Parameter(Mandatory)]$Release)

    function Invoke-InstallHarness {
        $powerShell = Join-Path `
            $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $arguments = @(
            '-NoLogo',
            '-NoProfile',
            '-ExecutionPolicy', 'Bypass',
            '-File', $installHarness,
            '-PackageRoot', $Release.Root,
            '-InteractiveUserSid', $InteractiveUserSid,
            '-InteractiveSessionId', [string]$InteractiveSessionId
        )
        $argumentLine = (($arguments | ForEach-Object {
            ConvertTo-ProcessArgument -Value ([string]$_)
        }) -join ' ')
        $process = Start-Process `
            -FilePath $powerShell `
            -ArgumentList $argumentLine `
            -WindowStyle Hidden `
            -Wait `
            -PassThru
        if ($process.ExitCode -ne 0) {
            throw (
                'Disposable QA install failed with exit code ' +
                "$($process.ExitCode).")
        }
    }

    $outputPath = Join-Path $Release.Root 'install-test-output.log'
    $errorPath = Join-Path $Release.Root 'install-test-error.log'
    $resultPath = Join-Path $Release.Root 'install-test-result.json'
    $requiredOutput = @(
        'MSI installation completed and the Start Menu entry is present.',
        'PASS: configuration semantic and ACL validation',
        'PASS: signed executable inventory validation',
        'PASS: active Windows user/session discovery',
        'Commissioning checks passed; service start was explicitly skipped.'
    )

    Invoke-InstallHarness
    $firstOutput = [IO.File]::ReadAllText($outputPath)
    $firstErrors = [IO.File]::ReadAllText($errorPath).Trim()
    $firstResult = Get-Content -LiteralPath $resultPath -Raw |
        ConvertFrom-Json
    if ([int]$firstResult.exit_code -ne 0 -or
        [bool]$firstResult.service_start_requested -or
        -not [string]::IsNullOrWhiteSpace($firstErrors) -or
        @($requiredOutput |
            Where-Object {
                -not $firstOutput.Contains($_)
            }).Count -ne 0 -or
        $firstOutput.Contains(
            'Reusing the existing commissioned TPM-backed device certificate.')) {
        throw 'Disposable QA first-install evidence is incomplete.'
    }

    $service = Get-Service -Name $serviceName -ErrorAction Stop
    if ($service.Status -ne 'Stopped' -or
        -not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw 'Disposable QA service state is not safely stopped and installed.'
    }
    $config = Get-Content -LiteralPath $configPath -Raw |
        ConvertFrom-Json
    if ([string]$config.deviceId -ne
            [string]$Release.Manifest.commissioned_device_id -or
        [string]$config.approvedSecurityProfileId -ne
            'ikev2-classical-p384-aes256gcm-sha384-v1' -or
        @($config.applicationCatalog).Count -ne 1) {
        throw 'Disposable QA installed configuration is incorrect.'
    }
    $firstCertificateSha256 =
        [string]$config.machineCertificate.certificateThumbprintSha256
    $firstKeyName = [string]$config.machineCertificate.cngKeyName

    Invoke-InstallHarness
    $repairOutput = [IO.File]::ReadAllText($outputPath)
    $repairErrors = [IO.File]::ReadAllText($errorPath).Trim()
    $repairResult = Get-Content -LiteralPath $resultPath -Raw |
        ConvertFrom-Json
    $repairedConfig = Get-Content -LiteralPath $configPath -Raw |
        ConvertFrom-Json
    if ([int]$repairResult.exit_code -ne 0 -or
        [bool]$repairResult.service_start_requested -or
        -not [string]::IsNullOrWhiteSpace($repairErrors) -or
        @($requiredOutput |
            Where-Object {
                -not $repairOutput.Contains($_)
            }).Count -ne 0 -or
        -not $repairOutput.Contains(
            'Reusing the existing commissioned TPM-backed device certificate.') -or
        [string]$repairedConfig.machineCertificate.
            certificateThumbprintSha256 -ne $firstCertificateSha256 -or
        [string]$repairedConfig.machineCertificate.cngKeyName -ne
            $firstKeyName) {
        throw 'Disposable QA repair/certificate-reuse evidence is incomplete.'
    }

    return [ordered]@{
        msi_install = 'pass'
        msi_repair = 'pass'
        tpm_csr_enrollment = 'pass'
        tpm_certificate_reuse = 'pass'
        configuration_validation = 'pass'
        signed_inventory_validation = 'pass'
        wts_session_validation = 'pass'
        service_start_skipped = $true
    }
}

function Remove-ExactDirectory {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedPath
    )

    $fullPath = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $fullExpected = [IO.Path]::GetFullPath($ExpectedPath).TrimEnd('\')
    if (-not $fullPath.Equals(
            $fullExpected,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove unexpected path: $fullPath"
    }
    if (Test-Path -LiteralPath $fullPath) {
        Remove-Item -LiteralPath $fullPath -Recurse -Force
    }
}

function Remove-QaDeviceCertificateAndKey {
    param([Parameter(Mandatory)][guid]$DeviceId)

    $prefix = "SecureTransmission.Device.$($DeviceId.ToString('N'))."
    $keyNames = [Collections.Generic.List[string]]::new()
    $store = [Security.Cryptography.X509Certificates.X509Store]::new(
        [Security.Cryptography.X509Certificates.StoreName]::My,
        [Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    try {
        $store.Open(
            [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        foreach ($certificate in @($store.Certificates)) {
            $rsa = $null
            try {
                if (-not $certificate.HasPrivateKey) {
                    continue
                }
                $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey(
                    $certificate)
                if ($rsa -is [Security.Cryptography.RSACng] -and
                    $rsa.Key.KeyName.StartsWith(
                        $prefix,
                        [StringComparison]::Ordinal)) {
                    $keyNames.Add($rsa.Key.KeyName)
                    $store.Remove($certificate)
                }
            }
            finally {
                if ($null -ne $rsa) {
                    $rsa.Dispose()
                }
                $certificate.Dispose()
            }
        }
    }
    finally {
        $store.Dispose()
    }

    foreach ($keyName in $keyNames) {
        if ([Security.Cryptography.CngKey]::Exists(
                $keyName,
                [Security.Cryptography.CngProvider]::
                    MicrosoftPlatformCryptoProvider,
                [Security.Cryptography.CngKeyOpenOptions]::MachineKey)) {
            $key = [Security.Cryptography.CngKey]::Open(
                $keyName,
                [Security.Cryptography.CngProvider]::
                    MicrosoftPlatformCryptoProvider,
                [Security.Cryptography.CngKeyOpenOptions]::MachineKey)
            try {
                $key.Delete()
            }
            finally {
                $key.Dispose()
            }
        }
    }
}

function Remove-QaInstall {
    param(
        [Parameter(Mandatory)]$Release,
        [Parameter(Mandatory)][guid]$DeviceId
    )

    Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
    $msiPath =
        Join-Path $Release.Root 'installer\SecureTransmission.Client.Installer.msi'
    $uninstallLog = Join-Path $Release.Root 'qa-uninstall.log'
    $process = Start-Process `
        -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') `
        -ArgumentList (
            '/x "{0}" /qn /norestart /l*v "{1}"' -f
                $msiPath, $uninstallLog) `
        -Wait `
        -PassThru
    if ($process.ExitCode -notin @(0, 1605, 3010)) {
        throw "Disposable QA uninstall failed with exit code $($process.ExitCode)."
    }

    Remove-QaDeviceCertificateAndKey -DeviceId $DeviceId
    Remove-ExactDirectory `
        -Path $programDataDirectory `
        -ExpectedPath (Join-Path $env:ProgramData 'Secure Transmission')
    Remove-ExactDirectory `
        -Path $installDirectory `
        -ExpectedPath (Join-Path $env:ProgramFiles 'Secure Transmission')
    if ($null -ne (
            Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or
        @(Get-InstalledProducts).Count -ne 0 -or
        (Test-Path -LiteralPath $installDirectory) -or
        (Test-Path -LiteralPath $programDataDirectory)) {
        throw 'Disposable QA client cleanup was incomplete.'
    }
}

if (-not (Test-Path -LiteralPath $evidenceRoot -PathType Container)) {
    New-Item -ItemType Directory -Path $evidenceRoot -Force | Out-Null
}

if (-not (Test-IsAdministrator)) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ([string]::IsNullOrWhiteSpace($InteractiveUserSid)) {
        $InteractiveUserSid = $identity.User.Value
    }
    if ($InteractiveSessionId -lt 1) {
        $InteractiveSessionId =
            [Diagnostics.Process]::GetCurrentProcess().SessionId
    }
    Remove-Item -LiteralPath $resultPath -Force -ErrorAction SilentlyContinue
    $powerShell = Join-Path `
        $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = @(
        '-NoLogo',
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath,
        '-QaCommissioningPath', $QaCommissioningPath,
        '-LaptopCommissioningPath', $LaptopCommissioningPath,
        '-LanAddress', $LanAddress,
        '-InteractiveUserSid', $InteractiveUserSid,
        '-InteractiveSessionId', [string]$InteractiveSessionId
    )
    $argumentLine = (($arguments | ForEach-Object {
        ConvertTo-ProcessArgument -Value ([string]$_)
    }) -join ' ')
    Write-Host (
        'Administrator approval is required once for strict MSI validation, ' +
        'the disposable install rehearsal, and central firewall setup.')
    $process = Start-Process `
        -FilePath $powerShell `
        -ArgumentList $argumentLine `
        -Verb RunAs `
        -WorkingDirectory $repoRoot `
        -WindowStyle Normal `
        -Wait `
        -PassThru
    if ($process.ExitCode -ne 0) {
        throw (
            'Elevated Windows release completion failed with exit code ' +
            "$($process.ExitCode). Review $logPath")
    }
    Get-Content -LiteralPath $resultPath -Raw
    exit 0
}

$LanAddress = Resolve-ReleaseLanAddress -RequestedAddress $LanAddress
if ($InteractiveUserSid -notmatch
        '^S-[1-9][0-9]*(?:-[0-9]+){1,15}$' -or
    $InteractiveSessionId -lt 1) {
    throw 'The captured interactive Windows identity is invalid.'
}
if ($null -ne (
        Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or
    @(Get-InstalledProducts).Count -ne 0 -or
    (Test-Path -LiteralPath $installDirectory) -or
    (Test-Path -LiteralPath $programDataDirectory)) {
    throw 'The central host already has Secure Transmission client state.'
}

$qaCommissioning =
    Resolve-WorkspaceFile -Path $QaCommissioningPath
$laptopCommissioning =
    Resolve-WorkspaceFile -Path $LaptopCommissioningPath
$qaRecord = Get-Content -LiteralPath $qaCommissioning -Raw |
    ConvertFrom-Json
$qaRelease = $null
$qaCleanupRequired = $false
$transcriptStarted = $false
try {
    Start-Transcript -LiteralPath $logPath -Force | Out-Null
    $transcriptStarted = $true

    $qaRelease = Invoke-ReleaseBuild `
        -CommissioningPath $qaCommissioning `
        -ProductVersion '0.1.13'
    $qaCleanupRequired = $true
    $qaInstallEvidence = Invoke-QaInstall -Release $qaRelease
    Remove-QaInstall `
        -Release $qaRelease `
        -DeviceId ([guid]$qaRecord.device_id)
    $qaCleanupRequired = $false

    $firewallJson = & $firewallSetup `
        -LanAddress $LanAddress `
        -LanCidr '192.168.0.0/24' |
        Where-Object { $_ -is [string] }
    $firewall = ($firewallJson -join [Environment]::NewLine) |
        ConvertFrom-Json
    if (@($firewall.rules).Count -ne 4) {
        throw 'Central firewall setup did not verify all four rules.'
    }

    $finalRelease = Invoke-ReleaseBuild `
        -CommissioningPath $laptopCommissioning `
        -ProductVersion '0.1.14'

    $result = [ordered]@{
        kind = 'secure-transmission.windows-client.local-release-qa.v1'
        verified_at_utc = [DateTime]::UtcNow.ToString('o')
        windows_powershell_version = $PSVersionTable.PSVersion.ToString()
        interactive_user_sid = $InteractiveUserSid
        interactive_session_id = $InteractiveSessionId
        qa = $qaInstallEvidence
        qa_cleanup = 'pass'
        firewall = $firewall
        final_release = [ordered]@{
            root = $finalRelease.Root
            archive = $finalRelease.Archive
            archive_sha256 = $finalRelease.ArchiveSha256
            product_version = [string]$finalRelease.Manifest.product_version
            security_label = [string]$finalRelease.Manifest.security_label
            transport = [string]$finalRelease.Manifest.transport
            pqc = [bool]$finalRelease.Manifest.pqc
            device_id =
                [string]$finalRelease.Manifest.commissioned_device_id
            bootstrap_expires_at =
                [string]$finalRelease.Manifest.bootstrap_expires_at
        }
        result = 'pass'
    }
    [IO.File]::WriteAllText(
        $resultPath,
        (($result | ConvertTo-Json -Depth 16) + [Environment]::NewLine),
        [Text.UTF8Encoding]::new($false))
}
catch {
    $failureException = $_.Exception
    if ($qaCleanupRequired -and $null -ne $qaRelease) {
        try {
            Remove-QaInstall `
                -Release $qaRelease `
                -DeviceId ([guid]$qaRecord.device_id)
        }
        catch {
            Write-Warning 'Disposable QA cleanup also failed.'
        }
    }
    $failure = [ordered]@{
        kind = 'secure-transmission.windows-client.local-release-qa.v1'
        verified_at_utc = [DateTime]::UtcNow.ToString('o')
        result = 'fail'
        error = $failureException.Message
    }
    [IO.File]::WriteAllText(
        $resultPath,
        (($failure | ConvertTo-Json -Depth 8) + [Environment]::NewLine),
        [Text.UTF8Encoding]::new($false))
    throw $failureException
}
finally {
    if ($transcriptStarted) {
        Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
    }
}
