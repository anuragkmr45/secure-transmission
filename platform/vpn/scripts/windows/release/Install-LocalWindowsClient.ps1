#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$InteractiveUserSid,
    [int]$InteractiveSessionId = -1,
    [switch]$SkipMsiInstall,
    [switch]$SkipServiceStart
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$releaseRoot = $PSScriptRoot
$msiPath = Join-Path $releaseRoot 'installer\SecureTransmission.Client.Installer.msi'
$manifestPath = Join-Path $releaseRoot 'release-manifest.json'
$devCertificatePath = Join-Path $releaseRoot 'metadata\local-dev-code-signing.cer'
$tunnelCaPath = Join-Path $releaseRoot 'metadata\tunnel-ca.cer'
$deviceIssuingCaPath = Join-Path $releaseRoot 'metadata\device-issuing-ca.cer'
$enrollmentMetadataPath = Join-Path $releaseRoot 'metadata\local-enrollment.json'
$bootstrapAuthorizationPath =
    Join-Path $releaseRoot 'metadata\local-bootstrap-authorization.txt'
$configPath =
    Join-Path $env:ProgramData 'Secure Transmission\client-service.json'
$installerEvidencePath =
    Join-Path $env:ProgramData 'Secure Transmission\installer-evidence.json'
$trustAnchorOwnershipPath =
    Join-Path $env:ProgramData 'Secure Transmission\trust-anchor-ownership.json'
$installDirectory = Join-Path $env:ProgramFiles 'Secure Transmission'
$serviceExe =
    Join-Path $installDirectory 'SecureTransmission.VpnClient.Service.exe'
$serviceName = 'Secure Transmission VPN Client'
$profileName = 'Secure Transmission Classical IKEv2'
$logPath = Join-Path `
    $env:ProgramData `
    'Secure Transmission\install-local-client.log'
$commissioningLogPath =
    Join-Path $env:ProgramData 'Secure Transmission\commission-local-client.log'
$expectedPipePrefix = 'SecureTransmission.VpnClient.v1.'
$script:lastIpcReadinessProbeOutput = @()
$script:commissioningTranscriptStarted = $false
$script:newlyImportedTrustAnchors = @()
$script:priorTrustOwnershipBytes = $null
$script:trustOwnershipChanged = $false
$script:commissioningSucceeded = $false

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Stop-CommissioningTranscript {
    if (-not $script:commissioningTranscriptStarted) {
        return
    }
    try {
        Stop-Transcript -ErrorAction Stop | Out-Null
    }
    catch {
        Write-Warning 'Could not close the commissioning transcript cleanly.'
    }
    finally {
        $script:commissioningTranscriptStarted = $false
    }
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

function Get-CurrentInteractiveIdentity {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    return [pscustomobject]@{
        Sid = $identity.User.Value
        SessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
    }
}

function Assert-InteractiveIdentity {
    if ([string]::IsNullOrWhiteSpace($InteractiveUserSid) -or
        $InteractiveUserSid -notmatch
            '^S-[1-9][0-9]*(?:-[0-9]+){1,15}$') {
        throw 'Interactive user SID was not captured before elevation.'
    }
    if ($InteractiveSessionId -lt 1) {
        throw 'Interactive session ID was not captured before elevation.'
    }
}

function Get-Sha256 {
    param([Parameter(Mandatory)][string]$Path)

    $hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256
    return $hash.Hash.ToLowerInvariant()
}

function Assert-PackageIntegrity {
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Release manifest is missing: $manifestPath"
    }

    $manifest = Get-Content -LiteralPath $manifestPath -Raw |
        ConvertFrom-Json
    if ($manifest.kind -ne
            'secure-transmission.windows-client.release.v2' -or
        [string]::IsNullOrWhiteSpace($manifest.product_version) -or
        $null -eq $manifest.artifacts -or
        @($manifest.artifacts).Count -lt 12) {
        throw 'Release manifest is malformed or incomplete.'
    }

    $releasePrefix =
        [IO.Path]::GetFullPath($releaseRoot).TrimEnd('\') + '\'
    $manifestPaths = [Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($artifact in @($manifest.artifacts)) {
        $relativePath = [string]$artifact.path
        $expectedHash = [string]$artifact.sha256
        $expectedBytes = [long]$artifact.bytes
        if ([string]::IsNullOrWhiteSpace($relativePath) -or
            [IO.Path]::IsPathRooted($relativePath) -or
            $relativePath.Contains('..') -or
            $expectedHash -notmatch '^[a-f0-9]{64}$' -or
            $expectedBytes -lt 0 -or
            -not $manifestPaths.Add($relativePath)) {
            throw "Unsafe artifact entry in release manifest: $relativePath"
        }

        $fullPath = [IO.Path]::GetFullPath(
            (Join-Path $releaseRoot $relativePath))
        if (-not $fullPath.StartsWith(
                $releasePrefix,
                [StringComparison]::OrdinalIgnoreCase) -or
            -not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            if ($SkipMsiInstall -and
                $relativePath -eq
                    'metadata\local-bootstrap-authorization.txt') {
                continue
            }
            throw "Release artifact is missing or escapes the package: $relativePath"
        }
        $file = Get-Item -LiteralPath $fullPath -Force
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
            $file.Length -ne $expectedBytes -or
            (Get-Sha256 -Path $fullPath) -ne $expectedHash) {
            throw "Release artifact digest mismatch: $relativePath"
        }
    }

    $reparseDirectories = @(
        Get-ChildItem -LiteralPath $releaseRoot -Recurse -Directory -Force |
            Where-Object {
                ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
            })
    if ($reparseDirectories.Count -ne 0) {
        throw 'Release directories cannot contain reparse points.'
    }
    $unexpectedFiles = @(
        Get-ChildItem -LiteralPath $releaseRoot -Recurse -File -Force |
            Where-Object { $_.FullName -ne $manifestPath } |
            Where-Object {
                $relative = $_.FullName.Substring($releasePrefix.Length)
                -not $manifestPaths.Contains($relative)
            })
    if ($unexpectedFiles.Count -ne 0) {
        throw 'The release contains files that are not bound by its manifest.'
    }

    Write-Host (
        "Verified {0} release artifact digests before elevation-sensitive work." -f
            @($manifest.artifacts).Count)
}

function Assert-ReleaseAuthenticodeSignatures {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw |
        ConvertFrom-Json
    $expectedSigner = [string]$manifest.local_dev_publisher_sha256
    if ($expectedSigner -cnotmatch '^[A-F0-9]{64}$') {
        throw 'Release manifest has an invalid publisher SHA-256.'
    }
    $signedPaths = @($msiPath, $PSCommandPath)
    foreach ($helperName in @(
            'Start-LocalWindowsClient.ps1',
            'Diagnose-LocalWindowsClient.ps1')) {
        $helperPath = Join-Path $releaseRoot $helperName
        if (Test-Path -LiteralPath $helperPath -PathType Leaf) {
            $signedPaths += $helperPath
        }
    }
    foreach ($path in $signedPaths) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Signed release artifact is missing: $path"
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        $signerSha256 = if ($null -eq $signature.SignerCertificate) {
            ''
        }
        else {
            $signature.SignerCertificate.GetCertHashString(
                [Security.Cryptography.HashAlgorithmName]::SHA256).
                ToUpperInvariant()
        }
        if ($signature.Status -ne
                [Management.Automation.SignatureStatus]::Valid -or
            $signerSha256 -cne $expectedSigner) {
            throw (
                "Authenticode verification failed for $path. Status=$($signature.Status); " +
                'the exact manifest-pinned publisher is required.')
        }
    }
    Write-Host (
        'PASS: MSI and PowerShell release helpers have valid signatures from ' +
        'the exact manifest-pinned publisher.')
}

function Get-SmartAppControlState {
    $policyPath =
        'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
    $valueName = 'VerifiedAndReputablePolicyState'
    $state = $null
    try {
        if (Test-Path -LiteralPath $policyPath -PathType Container) {
            $policy = Get-ItemProperty `
                -LiteralPath $policyPath `
                -ErrorAction Stop
            $property = $policy.PSObject.Properties[$valueName]
            if ($null -ne $property) {
                $state = [int]$property.Value
            }
        }
    }
    catch {
        throw (
            'Could not determine Smart App Control policy state before ' +
            "installation: $($_.Exception.Message)")
    }

    $mode = 'not_configured_or_unknown'
    if ($null -ne $state) {
        $mode = switch ($state) {
            0 { 'off' }
            1 { 'enforce' }
            2 { 'evaluation' }
            default { 'not_configured_or_unknown' }
        }
    }
    return [pscustomobject]@{
        State = $state
        Mode = $mode
    }
}

function Assert-ApplicationControlCompatibility {
    $smartAppControl = Get-SmartAppControlState
    if ($smartAppControl.State -eq 1) {
        throw (
            'Smart App Control is in Enforce mode ' +
            '(VerifiedAndReputablePolicyState=1). This local validation ' +
            'package uses a self-signed development publisher, which is not ' +
            'a production-trusted Smart App Control publisher. No ' +
            'certificates, files, services, or configuration were changed. ' +
            'Do not disable Smart App Control. Install a production package ' +
            'signed with RSA by a certificate rooted in the Microsoft ' +
            'Trusted Root Program, such as Microsoft Trusted Signing.')
    }
    if ($smartAppControl.State -eq 2) {
        Write-Warning (
            'Smart App Control is in Evaluation mode. This locally ' +
            'self-signed validation package is not suitable for production ' +
            'deployment on Smart App Control managed devices.')
    }
}

function Format-MsiExitCode {
    param([int]$ExitCode)

    switch ($ExitCode) {
        0 { 'success' }
        3010 { 'success_reboot_required' }
        1602 { 'cancelled_by_user' }
        1603 { 'fatal_error_check_verbose_log' }
        1618 { 'another_installation_in_progress' }
        1625 { 'blocked_by_system_policy' }
        1638 { 'another_version_already_installed' }
        default { "msiexec_exit_$ExitCode" }
    }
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

function Get-InstalledProducts {
    function Get-OptionalRegistryValue {
        param(
            [Parameter(Mandatory)]$InputObject,
            [Parameter(Mandatory)][string]$Name
        )

        $property = $InputObject.PSObject.Properties[$Name]
        if ($null -eq $property -or $null -eq $property.Value) {
            return ''
        }
        return [string]$property.Value
    }

    $keys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($key in $keys) {
        Get-ItemProperty -Path $key -ErrorAction SilentlyContinue |
            Where-Object {
                (Get-OptionalRegistryValue `
                    -InputObject $_ `
                    -Name 'DisplayName') -eq $serviceName
            } |
            ForEach-Object {
                [pscustomobject]@{
                    ProductCode = Split-Path -Leaf $_.PSPath
                    DisplayVersion = Get-OptionalRegistryValue `
                        -InputObject $_ `
                        -Name 'DisplayVersion'
                }
            }
    }
}

function Invoke-MsiExec {
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$Operation,
        [int[]]$AcceptedExitCodes = @(0, 3010)
    )

    $argumentLine = (($Arguments | ForEach-Object {
        ConvertTo-ProcessArgument -Value ([string]$_)
    }) -join ' ')
    $process = Start-Process `
        -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') `
        -ArgumentList $argumentLine `
        -Wait `
        -PassThru
    $status = Format-MsiExitCode -ExitCode $process.ExitCode
    Write-Host (
        "Secure Transmission Windows client {0} exit code: {1} ({2})" -f
            $Operation, $process.ExitCode, $status)
    if ($process.ExitCode -notin $AcceptedExitCodes) {
        throw "$Operation failed with exit code $($process.ExitCode) ($status)."
    }
}

function Write-InstalledClientUpgradePlan {
    $packageVersion = Get-MsiProperty -Path $msiPath -Name 'ProductVersion'
    if ([string]::IsNullOrWhiteSpace($packageVersion)) {
        throw 'Could not read ProductVersion from the MSI package.'
    }

    foreach ($product in @(Get-InstalledProducts)) {
        if ($product.DisplayVersion -eq $packageVersion) {
            Write-Host (
                "Repairing Secure Transmission VPN Client {0}." -f
                    $packageVersion)
            continue
        }
        Write-Host (
            ('Upgrading Secure Transmission VPN Client {0} to {1} through ' +
                'the MSI major-upgrade transaction.') -f
                $product.DisplayVersion, $packageVersion)
    }
}

function Import-PublicCertificate {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string[]]$Stores,
        [Parameter(Mandatory)][string]$Purpose
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Purpose certificate is missing: $Path"
    }
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
        $Path)
    if ($certificate.HasPrivateKey) {
        throw "$Purpose bundle unexpectedly contains a private key."
    }
    $certificateSha256 = $certificate.GetCertHashString(
        [Security.Cryptography.HashAlgorithmName]::SHA256).ToUpperInvariant()
    $entries = @()
    foreach ($store in $Stores) {
        if ($store -notin @(
                'Cert:\LocalMachine\Root',
                'Cert:\LocalMachine\TrustedPublisher')) {
            throw "Unsupported certificate store requested for $Purpose."
        }
        $matches = @(
            Get-ChildItem -LiteralPath $store -ErrorAction Stop |
                Where-Object {
                    $_.GetCertHashString(
                        [Security.Cryptography.HashAlgorithmName]::SHA256).
                        ToUpperInvariant() -ceq $certificateSha256
                })
        if ($matches.Count -gt 1) {
            throw "$Purpose certificate is duplicated in $store."
        }
        $previouslyOwned = Test-PreviouslyOwnedTrustAnchor `
            -Store $store `
            -Sha256 $certificateSha256
        $newlyImported = $false
        if ($matches.Count -eq 0) {
            Import-Certificate `
                -FilePath $Path `
                -CertStoreLocation $store | Out-Null
            $newlyImported = $true
            $script:newlyImportedTrustAnchors += [pscustomobject]@{
                Store = $store
                Sha256 = $certificateSha256
            }
        }
        $entries += [ordered]@{
            store = $store
            sha256 = $certificateSha256
            purpose = $Purpose
            remove_on_last_uninstall = [bool]($newlyImported -or $previouslyOwned)
        }
    }
    Write-Host "Imported the public $Purpose certificate."
    return @($entries)
}

function Read-TrustOwnershipRecord {
    if (-not (Test-Path -LiteralPath $trustAnchorOwnershipPath -PathType Leaf)) {
        return $null
    }
    $record = Get-Content -LiteralPath $trustAnchorOwnershipPath -Raw |
        ConvertFrom-Json
    if ([string]$record.kind -cne
            'secure-transmission.windows-client.trust-anchor-ownership.v1' -or
        @($record.entries).Count -lt 1 -or
        @($record.entries).Count -gt 4) {
        throw 'The existing trust-anchor ownership record is invalid.'
    }
    foreach ($entry in @($record.entries)) {
        if ([string]$entry.store -notin @(
                'Cert:\LocalMachine\Root',
                'Cert:\LocalMachine\TrustedPublisher') -or
            [string]$entry.sha256 -cnotmatch '^[A-F0-9]{64}$' -or
            [string]::IsNullOrWhiteSpace([string]$entry.purpose) -or
            $entry.remove_on_last_uninstall -isnot [bool]) {
            throw 'The existing trust-anchor ownership entry is invalid.'
        }
    }
    return $record
}

function Test-PreviouslyOwnedTrustAnchor {
    param(
        [Parameter(Mandatory)][string]$Store,
        [Parameter(Mandatory)][string]$Sha256
    )

    $record = Read-TrustOwnershipRecord
    if ($null -eq $record) {
        return $false
    }
    return @($record.entries | Where-Object {
            [string]$_.store -ceq $Store -and
            [string]$_.sha256 -ceq $Sha256 -and
            [bool]$_.remove_on_last_uninstall
        }).Count -eq 1
}

function Write-TrustOwnershipRecord {
    param([Parameter(Mandatory)][object[]]$Entries)

    $directory = Split-Path -Parent $trustAnchorOwnershipPath
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Set-ProtectedDirectoryAcl -Path $directory
    if (Test-Path -LiteralPath $trustAnchorOwnershipPath -PathType Leaf) {
        $script:priorTrustOwnershipBytes =
            [IO.File]::ReadAllBytes($trustAnchorOwnershipPath)
    }
    $record = [ordered]@{
        kind = 'secure-transmission.windows-client.trust-anchor-ownership.v1'
        written_at_utc = [DateTime]::UtcNow.ToString('o')
        entries = @($Entries)
    }
    [IO.File]::WriteAllText(
        $trustAnchorOwnershipPath,
        (($record | ConvertTo-Json -Depth 8) + [Environment]::NewLine),
        [Text.UTF8Encoding]::new($false))
    Set-ProtectedFileAcl -Path $trustAnchorOwnershipPath
    $script:trustOwnershipChanged = $true
}

function Set-ProtectedDirectoryAcl {
    param([Parameter(Mandatory)][string]$Path)

    $directory = Get-Item -LiteralPath $Path -Force
    if (-not $directory.PSIsContainer -or
        ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'The protected state directory is missing or linked.'
    }
    $administrators = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid,
        $null)
    $system = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::LocalSystemSid,
        $null)
    $security = Get-Acl -LiteralPath $directory.FullName
    $currentOwner = $security.GetOwner(
        [Security.Principal.SecurityIdentifier])
    $security.SetAccessRuleProtection($true, $false)
    foreach ($existingRule in @($security.GetAccessRules(
                $true,
                $false,
                [Security.Principal.SecurityIdentifier]))) {
        $security.RemoveAccessRuleSpecific($existingRule)
    }
    if ($currentOwner -ne $system) {
        $security.SetOwner($administrators)
    }
    $inheritance =
        [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sid in @($administrators, $system)) {
        $security.AddAccessRule(
            [Security.AccessControl.FileSystemAccessRule]::new(
                $sid,
                [Security.AccessControl.FileSystemRights]::FullControl,
                $inheritance,
                [Security.AccessControl.PropagationFlags]::None,
                [Security.AccessControl.AccessControlType]::Allow))
    }
    Set-Acl -LiteralPath $directory.FullName -AclObject $security
}

function Remove-ExactTrustAnchor {
    param(
        [Parameter(Mandatory)][string]$Store,
        [Parameter(Mandatory)][string]$Sha256
    )

    $matches = @(
        Get-ChildItem -LiteralPath $Store -ErrorAction Stop |
            Where-Object {
                $_.GetCertHashString(
                    [Security.Cryptography.HashAlgorithmName]::SHA256).
                    ToUpperInvariant() -ceq $Sha256
            })
    if ($matches.Count -gt 1) {
        throw "Refusing to remove a duplicated trust anchor from $Store."
    }
    if ($matches.Count -eq 1) {
        Remove-Item -LiteralPath $matches[0].PSPath -Force -ErrorAction Stop
    }
}

function Rollback-CommissioningTrustAnchors {
    if ($script:commissioningSucceeded) {
        return
    }
    foreach ($entry in @($script:newlyImportedTrustAnchors)) {
        Remove-ExactTrustAnchor -Store $entry.Store -Sha256 $entry.Sha256
    }
    if ($script:trustOwnershipChanged) {
        if ($null -ne $script:priorTrustOwnershipBytes) {
            [IO.File]::WriteAllBytes(
                $trustAnchorOwnershipPath,
                $script:priorTrustOwnershipBytes)
            Set-ProtectedFileAcl -Path $trustAnchorOwnershipPath
        }
        elseif (Test-Path -LiteralPath $trustAnchorOwnershipPath -PathType Leaf) {
            Remove-Item -LiteralPath $trustAnchorOwnershipPath -Force
        }
    }
}

function Set-ControlPlaneHostsEntry {
    param([string]$ServerName = '')

    $projection = Get-EnrollmentNetworkProjection
    if ([string]::IsNullOrWhiteSpace($ServerName)) {
        $ServerName = $projection.ServerName
    }
    $serviceAddress = if ($ServerName -eq $projection.ServerName) {
        $projection.ApiAddress
    }
    elseif ($ServerName -eq $projection.BrokerServerName) {
        $projection.BrokerAddress
    }
    else {
        ''
    }
    $expectedHost = if ($ServerName -eq $projection.ServerName) {
        $projection.ApiHost
    }
    elseif ($ServerName -eq $projection.BrokerServerName) {
        $projection.BrokerHost
    }
    else {
        ''
    }
    if ([string]::IsNullOrWhiteSpace($serviceAddress) -or
        $ServerName -ne $expectedHost -or
        $ServerName -notmatch
            '^[A-Za-z0-9](?:[A-Za-z0-9.-]{1,251}[A-Za-z0-9])$') {
        throw 'Client metadata has an invalid pinned server name.'
    }

    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $lines = @([IO.File]::ReadAllLines($hostsPath))
    $kept = [Collections.Generic.List[string]]::new()
    $foundExpectedMapping = $false
    $removedStaleMappings = [Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        $splitLine = $line -split '#', 2
        $content = $splitLine[0].Trim()
        if ($content.Length -eq 0) {
            $kept.Add($line)
            continue
        }
        $parts = @($content -split '\s+')
        $names = @($parts | Select-Object -Skip 1)
        if ($names -contains $ServerName) {
            if ($parts[0] -ne $serviceAddress) {
                $removedStaleMappings.Add($parts[0])
                $remainingNames = @(
                    $names | Where-Object { $_ -ne $ServerName })
                if ($remainingNames.Count -gt 0) {
                    $suffix = if ($splitLine.Count -eq 2) {
                        "`t#" + $splitLine[1]
                    }
                    else {
                        ''
                    }
                    $kept.Add(
                        ((@($parts[0]) + $remainingNames) -join "`t") + $suffix)
                }
                continue
            }
            if (-not $foundExpectedMapping) {
                $kept.Add($line)
                $foundExpectedMapping = $true
            }
            continue
        }
        $kept.Add($line)
    }
    if (-not $foundExpectedMapping) {
        $kept.Add(
            "$serviceAddress`t$ServerName`t# Secure Transmission local validation")
    }
    [IO.File]::WriteAllLines(
        $hostsPath,
        $kept,
        [Text.ASCIIEncoding]::new())
    if (Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue) {
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    }
    if ($removedStaleMappings.Count -gt 0) {
        Write-Host (
            "Updated stale $ServerName hosts mapping from [{0}] to $serviceAddress." -f
                (($removedStaleMappings | Select-Object -Unique) -join ', '))
    }
    Write-Host "Pinned $ServerName to $serviceAddress in the Windows hosts file."
}

function Get-DnsResolutionMode {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $mode = [string]$manifest.dns_resolution_mode
    if ($mode -notin @('authoritative', 'managedHostsCompatibility')) {
        throw 'Release manifest has an invalid DNS resolution mode.'
    }
    return $mode
}

function Get-EnrollmentNetworkProjection {
    $config = Get-Content -LiteralPath $enrollmentMetadataPath -Raw |
        ConvertFrom-Json
    $serverName = [string]$config.expectedServerName
    $apiBaseUri = [uri]$config.apiBaseUri
    $apiAddress = $apiBaseUri.DnsSafeHost
    if ($serverName -ne $apiAddress -or
        $serverName -notmatch
            '^[A-Za-z0-9](?:[A-Za-z0-9.-]{1,251}[A-Za-z0-9])$') {
        throw 'Enrollment metadata has an invalid pinned server name.'
    }

    $clientConfig = Get-Content `
        -LiteralPath (Join-Path $releaseRoot 'metadata\client-service.json') `
        -Raw |
        ConvertFrom-Json
    $brokerServerName = [string]$clientConfig.brokerTls.expectedServerName
    $brokerBaseUri = [uri]$clientConfig.broker.apiBaseUri
    $brokerHost = $brokerBaseUri.DnsSafeHost
    if ($brokerServerName -ne $brokerHost -or
        $brokerServerName -notmatch
            '^[A-Za-z0-9](?:[A-Za-z0-9.-]{1,251}[A-Za-z0-9])$') {
        throw 'Client metadata has an invalid device mTLS broker name.'
    }

    $apiEndpoints = @(
        $clientConfig.networkPolicy.controlEndpoints |
            Where-Object { [string]$_.role -eq 'policyControlPlane' })
    $brokerEndpoints = @(
        $clientConfig.networkPolicy.controlEndpoints |
            Where-Object { [string]$_.role -eq 'tunnelBroker' })
    if ($apiEndpoints.Count -ne 1 -or $brokerEndpoints.Count -ne 1) {
        throw 'The package control-plane endpoint inventory is invalid.'
    }
    $apiServiceAddress = [string]$apiEndpoints[0].address
    $brokerServiceAddress = [string]$brokerEndpoints[0].address
    foreach ($serviceAddress in @($apiServiceAddress, $brokerServiceAddress)) {
        $parsedAddress = $null
        if (-not [Net.IPAddress]::TryParse(
                $serviceAddress,
                [ref]$parsedAddress) -or
            $parsedAddress.AddressFamily -ne
                [Net.Sockets.AddressFamily]::InterNetwork -or
            $parsedAddress.ToString() -cne $serviceAddress) {
            throw 'The package control-plane service address is invalid.'
        }
    }

    return [pscustomobject]@{
        ServerName = $serverName
        ApiHost = $apiAddress
        ApiPort = if ($apiBaseUri.IsDefaultPort) { 443 } else { $apiBaseUri.Port }
        BrokerServerName = $brokerServerName
        BrokerHost = $brokerHost
        BrokerPort = if ($brokerBaseUri.IsDefaultPort) {
            443
        }
        else {
            $brokerBaseUri.Port
        }
        ApiAddress = $apiServiceAddress
        BrokerAddress = $brokerServiceAddress
    }
}

function Assert-AuthoritativeDnsResolution {
    param([Parameter(Mandatory)]$Projection)

    $manifest = Get-Content -LiteralPath $manifestPath -Raw |
        ConvertFrom-Json
    $dnsServers = @($manifest.bootstrap_dns_addresses)
    if ($dnsServers.Count -lt 1 -or $dnsServers.Count -gt 4) {
        throw 'Authoritative DNS requires one to four commissioned resolvers.'
    }
    $queries = @(
        [pscustomobject]@{
            Name = $Projection.ServerName
            Address = $Projection.ApiAddress
        },
        [pscustomobject]@{
            Name = $Projection.BrokerServerName
            Address = $Projection.BrokerAddress
        })
    foreach ($dnsServer in $dnsServers) {
        $parsedServer = $null
        if (-not [Net.IPAddress]::TryParse(
                [string]$dnsServer,
                [ref]$parsedServer) -or
            $parsedServer.AddressFamily -ne
                [Net.Sockets.AddressFamily]::InterNetwork -or
            $parsedServer.ToString() -cne [string]$dnsServer) {
            throw 'A commissioned bootstrap DNS address is invalid.'
        }
        foreach ($query in $queries) {
            foreach ($tcpOnly in @($false, $true)) {
                $parameters = @{
                    Name = $query.Name
                    Server = [string]$dnsServer
                    Type = 'A'
                    DnsOnly = $true
                    NoHostsFile = $true
                    QuickTimeout = $true
                    ErrorAction = 'Stop'
                }
                if ($tcpOnly) {
                    $parameters.TcpOnly = $true
                }
                $answers = @(
                    Resolve-DnsName @parameters |
                        Where-Object {
                            -not [string]::IsNullOrWhiteSpace(
                                [string]$_.IPAddress)
                        } |
                        ForEach-Object { [string]$_.IPAddress })
                if ($answers -notcontains $query.Address) {
                    $transport = if ($tcpOnly) { 'TCP' } else { 'UDP' }
                    throw (
                        "Authoritative DNS $dnsServer $transport returned " +
                        "[$($answers -join ', ')] for $($query.Name); " +
                        "expected $($query.Address).")
                }
            }
        }
    }
    Write-Host (
        'PASS: commissioned authoritative DNS returned the exact control and ' +
        'broker addresses over UDP and TCP without hosts-file fallback.')
}

function Assert-ControlPlaneReachable {
    param([switch]$Broker)

    $projection = Get-EnrollmentNetworkProjection
    $ServerName = if ($Broker) {
        $projection.BrokerServerName
    }
    else {
        $projection.ServerName
    }
    $port = if ($Broker) {
        $projection.BrokerPort
    }
    else {
        $projection.ApiPort
    }
    $serviceAddress = if ($Broker) {
        $projection.BrokerAddress
    }
    else {
        $projection.ApiAddress
    }
    $resolved = @(
        [Net.Dns]::GetHostAddresses($ServerName) |
            ForEach-Object { $_.ToString() })
    if ($resolved -notcontains $serviceAddress) {
        throw (
            "{0} resolved to [{1}], expected {2}. Reopen PowerShell or flush DNS if the hosts entry was just changed." -f
                $ServerName,
                ($resolved -join ', '),
                $serviceAddress)
    }

    $client = [Net.Sockets.TcpClient]::new()
    try {
        $connected = $false
        $failure = $null
        try {
            $task = $client.ConnectAsync(
                $serviceAddress,
                [int]$port)
            $connected = $task.Wait(5000) -and $client.Connected
        }
        catch {
            $failure = $_.Exception.Message
        }
        if (-not $connected) {
            $suffix = if ([string]::IsNullOrWhiteSpace($failure)) {
                ''
            } else {
                " Last socket error: $failure"
            }
            throw (
                "Cannot reach {0}:{1} from this laptop. Confirm the central machine is running the demo services and that WiFi-to-Ethernet isolation or Windows Firewall is not blocking TCP {1}.{2}" -f
                    $serviceAddress,
                    $port,
                    $suffix)
        }
    }
    finally {
        $client.Dispose()
    }

    Write-Host (
        "PASS: {0} resolves to {1} and TCP {2} is reachable." -f
            $ServerName,
            $serviceAddress,
            $port)
}

function Set-ProtectedFileAcl {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Cannot protect a missing file ACL: $Path"
    }

    $fullPath = [IO.Path]::GetFullPath($Path)
    $systemSid = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::LocalSystemSid,
        $null)
    $administratorsSid = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid,
        $null)
    $fullControl = [Security.AccessControl.FileSystemRights]::FullControl
    $allow = [Security.AccessControl.AccessControlType]::Allow

    try {
        $security = [IO.File]::GetAccessControl($fullPath)
        $owner = $security.GetOwner(
            [Security.Principal.SecurityIdentifier])
        $ownerAccepted =
            $owner.Value -eq $systemSid.Value -or
            $owner.Value -eq $administratorsSid.Value

        $security.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($security.GetAccessRules(
                    $true,
                    $true,
                    [Security.Principal.SecurityIdentifier]))) {
            [void]$security.RemoveAccessRuleSpecific($rule)
        }

        if (-not $ownerAccepted) {
            $security.SetOwner($administratorsSid)
        }
        $security.SetAccessRule(
            [Security.AccessControl.FileSystemAccessRule]::new(
                $systemSid,
                $fullControl,
                $allow))
        $security.AddAccessRule(
            [Security.AccessControl.FileSystemAccessRule]::new(
                $administratorsSid,
                $fullControl,
                $allow))
        [IO.File]::SetAccessControl($fullPath, $security)
    }
    catch {
        throw "Could not protect the ACL on $Path."
    }

    Assert-ProtectedFileAcl -Path $fullPath
}

function Assert-ProtectedFileAcl {
    param([Parameter(Mandatory)][string]$Path)

    $systemSid = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::LocalSystemSid,
        $null)
    $administratorsSid = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid,
        $null)
    $mutatingRights =
        [Security.AccessControl.FileSystemRights]::WriteData -bor
        [Security.AccessControl.FileSystemRights]::AppendData -bor
        [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership

    try {
        $security = [IO.File]::GetAccessControl($Path)
        $owner = $security.GetOwner(
            [Security.Principal.SecurityIdentifier])
    }
    catch {
        throw "Could not read the protected ACL on $Path."
    }

    if (-not $security.AreAccessRulesProtected -or
        ($owner.Value -ne $systemSid.Value -and
            $owner.Value -ne $administratorsSid.Value)) {
        throw "Could not protect the ACL on $Path."
    }

    foreach ($rule in @($security.GetAccessRules(
                $true,
                $true,
                [Security.Principal.SecurityIdentifier]))) {
        if ($rule.AccessControlType -ne
            [Security.AccessControl.AccessControlType]::Allow -or
            (($rule.FileSystemRights -band $mutatingRights) -eq 0)) {
            continue
        }

        $identity =
            [Security.Principal.SecurityIdentifier]$rule.IdentityReference
        if ($identity.Value -ne $systemSid.Value -and
            $identity.Value -ne $administratorsSid.Value) {
            throw "Could not protect the ACL on $Path."
        }
    }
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

function Get-CertificateEnhancedKeyUsageOidValues {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $values = @()
    $seen = @{}
    foreach ($usage in @($Certificate.EnhancedKeyUsageList)) {
        if ($null -eq $usage) {
            continue
        }

        $candidates = @()
        if ($usage -is [Security.Cryptography.Oid]) {
            $candidates += $usage.Value
        }
        if ($usage.PSObject.Properties['ObjectId']) {
            $objectId = $usage.ObjectId
            if ($objectId -is [Security.Cryptography.Oid]) {
                $candidates += $objectId.Value
            }
            elseif ($null -ne $objectId -and
                $objectId.PSObject.Properties['Value']) {
                $candidates += $objectId.Value
            }
            elseif ($objectId -is [string]) {
                $candidates += $objectId
            }
        }
        if ($usage.PSObject.Properties['Oid']) {
            $oid = $usage.Oid
            if ($oid -is [Security.Cryptography.Oid]) {
                $candidates += $oid.Value
            }
            elseif ($null -ne $oid -and $oid.PSObject.Properties['Value']) {
                $candidates += $oid.Value
            }
            elseif ($oid -is [string]) {
                $candidates += $oid
            }
        }
        if ($usage.PSObject.Properties['Value']) {
            $candidates += $usage.Value
        }

        foreach ($candidate in $candidates) {
            if ($null -eq $candidate) {
                continue
            }

            $candidateText = [string]$candidate
            if ($candidateText -match '^[0-9]+(?:\.[0-9]+)+$' -and
                -not $seen.ContainsKey($candidateText)) {
                $seen[$candidateText] = $true
                $values += $candidateText
            }
        }
    }

    return $values
}

function Find-ExistingDeviceCertificate {
    param(
        [Parameter(Mandatory)][guid]$DeviceId,
        [Parameter(Mandatory)][string]$DeviceDnsName
    )

    $expectedSubject = "CN=$DeviceDnsName"
    $now = [DateTime]::UtcNow
    $tunnelCa =
        [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $tunnelCaPath)
    $expectedTunnelCaSha256 =
        Get-CertificateSha256 -Certificate $tunnelCa
    $matches = @(
        Get-ChildItem Cert:\LocalMachine\My |
            Where-Object {
                $_.HasPrivateKey -and
                $_.Subject -eq $expectedSubject -and
                $_.NotBefore.ToUniversalTime() -le $now -and
                $_.NotAfter.ToUniversalTime() -gt $now.AddMinutes(10)
            }
    )
    try {
        foreach ($certificate in $matches) {
            $rsa = $null
            $chain = $null
            try {
                $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey(
                    $certificate)
                if ($rsa -isnot [Security.Cryptography.RSACng] -or
                    $rsa.KeySize -ne 2048 -or
                    $rsa.Key.Provider.Provider -ne
                        'Microsoft Platform Crypto Provider' -or
                    -not $rsa.Key.IsMachineKey -or
                    ($rsa.Key.ExportPolicy -band
                        [Security.Cryptography.CngExportPolicies]::AllowExport) -ne 0 -or
                    ($rsa.Key.ExportPolicy -band
                        [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport) -ne 0) {
                    continue
                }
                $keyName = $rsa.Key.KeyName
                if ($keyName -notmatch (
                        '^SecureTransmission\.Device\.' +
                        [Regex]::Escape($DeviceId.ToString('N')) +
                        '\.[A-F0-9]{16}$')) {
                    continue
                }

                $clientAuthentication = @(
                    Get-CertificateEnhancedKeyUsageOidValues `
                        -Certificate $certificate |
                        Where-Object { $_ -eq '1.3.6.1.5.5.7.3.2' })
                if ($clientAuthentication.Count -ne 1) {
                    continue
                }

                $chain =
                    [Security.Cryptography.X509Certificates.X509Chain]::new()
                $chain.ChainPolicy.RevocationMode =
                    [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                $chain.ChainPolicy.VerificationFlags =
                    [Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
                if (-not $chain.Build($certificate) -or
                    $chain.ChainElements.Count -lt 2) {
                    continue
                }
                $root = $chain.ChainElements[
                    $chain.ChainElements.Count - 1].Certificate
                if ((Get-CertificateSha256 -Certificate $root) -ne
                    $expectedTunnelCaSha256) {
                    continue
                }

                return [pscustomobject]@{
                    CertificateThumbprintSha256 = (
                        Get-CertificateSha256 -Certificate $certificate
                    ).ToUpperInvariant()
                    CngKeyName = $keyName
                    NotAfter =
                        [DateTimeOffset]$certificate.NotAfter.ToUniversalTime()
                    EnrollmentAttestationVerified = $false
                }
            }
            finally {
                if ($null -ne $chain) {
                    $chain.Dispose()
                }
                if ($null -ne $rsa) {
                    $rsa.Dispose()
                }
            }
        }
    }
    finally {
        $tunnelCa.Dispose()
    }
    return $null
}

function Invoke-LocalEnrollment {
    $metadata = Get-Content -LiteralPath $enrollmentMetadataPath -Raw |
        ConvertFrom-Json
    $deviceId = [guid]$metadata.deviceId
    $existing = Find-ExistingDeviceCertificate `
        -DeviceId $deviceId `
        -DeviceDnsName ([string]$metadata.deviceDnsName)
    if ($null -ne $existing) {
        Write-Host 'Reusing the existing commissioned TPM-backed device certificate.'
        return $existing
    }

    if (-not (Test-Path `
            -LiteralPath $bootstrapAuthorizationPath `
            -PathType Leaf)) {
        throw (
            'No reusable device certificate exists and the one-use ' +
            'bootstrap authorization has already been removed.')
    }
    $authorization =
        [IO.File]::ReadAllText($bootstrapAuthorizationPath).Trim()
    $authorizationPattern =
        '^stb1\.[a-f0-9-]{36}\.[0-9]{10}\.[0-9]{10}\.' +
        '[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$'
    if ($authorization -notmatch $authorizationPattern) {
        throw 'The local enrollment authorization is malformed.'
    }

    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $serviceExe
    $startInfo.Arguments = (
        (ConvertTo-ProcessArgument -Value '--enroll-local-validation') +
        ' ' +
        (ConvertTo-ProcessArgument -Value $enrollmentMetadataPath))
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw 'Could not start the local enrollment process.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.Write($authorization)
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(90000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Local TPM certificate enrollment timed out.'
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            $safeError = ($stderr -replace '[\r\n]+', ' ').Trim()
            throw (
                "Local TPM certificate enrollment failed with exit code {0}: {1}" -f
                    $process.ExitCode, $safeError)
        }
        $result = $stdout | ConvertFrom-Json
        if ($result.kind -ne
                'secure-transmission.local-windows-enrollment-result.v1' -or
            [string]$result.certificate_thumbprint_sha256 -notmatch
                '^[A-F0-9]{64}$' -or
            [string]$result.cng_key_name -notmatch (
                '^SecureTransmission\.Device\.' +
                [Regex]::Escape($deviceId.ToString('N')) +
                '\.[A-F0-9]{16}$') -or
            [bool]$result.enrollment_attestation_verified) {
            throw 'Local enrollment returned invalid certificate evidence.'
        }
        $notAfter = [DateTimeOffset]$result.not_after
        if ($notAfter -le [DateTimeOffset]::UtcNow.AddMinutes(10)) {
            throw 'The enrolled certificate lifetime is invalid.'
        }
        return [pscustomobject]@{
            CertificateThumbprintSha256 =
                [string]$result.certificate_thumbprint_sha256
            CngKeyName = [string]$result.cng_key_name
            NotAfter = $notAfter
            EnrollmentAttestationVerified = $false
        }
    }
    finally {
        $process.Dispose()
        $authorization = $null
    }
}

function Update-ClientConfiguration {
    param([Parameter(Mandatory)]$Enrollment)

    if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
        throw "Installed client configuration was not found: $configPath"
    }
    Assert-InteractiveIdentity
    $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    $config.interactiveSessions = @(
        [pscustomobject]@{
            expectedUserSid = $InteractiveUserSid
            expectedSessionId = $InteractiveSessionId
        }
    )
    $config.localIpc.maximumConsecutiveRejectedPeers = 20
    $config.localIpc.sessionDiscoveryMode = 'windowsWtsActiveSessions'
    $config.machineCertificate.certificateThumbprintSha256 =
        $Enrollment.CertificateThumbprintSha256
    $config.machineCertificate.cngKeyName = $Enrollment.CngKeyName
    $config.machineCertificate.enrollmentAttestationVerified = $false

    $configuredExpiry =
        [DateTimeOffset]$config.localClassicalValidation.expiresAt
    $certificateLimit = $Enrollment.NotAfter.AddMinutes(-5)
    if ($certificateLimit -lt $configuredExpiry) {
        $configuredExpiry = $certificateLimit
    }
    if ($configuredExpiry -le [DateTimeOffset]::UtcNow.AddMinutes(5) -or
        $configuredExpiry -gt [DateTimeOffset]::UtcNow.AddDays(7)) {
        throw 'The local release authorization lifetime is invalid.'
    }
    $config.localClassicalValidation.expiresAt =
        $configuredExpiry.ToUniversalTime().ToString('o')

    $encoding = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText(
        $configPath,
        (($config | ConvertTo-Json -Depth 32) + [Environment]::NewLine),
        $encoding)
    Set-ProtectedFileAcl -Path $configPath
    Write-Host (
        "Commissioned client config for SID {0}, session {1}, device {2}." -f
            $InteractiveUserSid, $InteractiveSessionId, $config.deviceId)
}

function Invoke-ServiceCheck {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string[]]$Arguments
    )

    & $serviceExe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Name failed with exit code $LASTEXITCODE."
    }
    Write-Host "PASS: $Name"
}

function Wait-ServiceStatus {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Running', 'Stopped')]
        [string]$Status,
        [int]$TimeoutSeconds = 60
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $service = Get-Service -Name $serviceName -ErrorAction Stop
        if ([string]$service.Status -eq $Status) {
            return $service
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)

    throw (
        "{0} did not reach {1} state within {2} seconds." -f
            $serviceName, $Status, $TimeoutSeconds)
}

function Restart-CommissionedService {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if (-not $service) {
        throw "Windows service was not installed: $serviceName"
    }

    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -ErrorAction Stop
        [void](Wait-ServiceStatus -Status 'Stopped' -TimeoutSeconds 30)
    }

    Start-Service -Name $serviceName
    [void](Wait-ServiceStatus -Status 'Running' -TimeoutSeconds 60)
}

function Test-ServiceIpcReadiness {
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $serviceExe
    $startInfo.Arguments = (
        (ConvertTo-ProcessArgument -Value '--ipc-readiness-self-check') +
        ' ' +
        (ConvertTo-ProcessArgument -Value ([string]$InteractiveSessionId)))
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw 'IPC readiness self-check process start returned false.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $completed = $process.WaitForExit(5000)
        if (-not $completed) {
            $process.Kill()
            $process.WaitForExit()
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult().Trim()
        $stderr = $stderrTask.GetAwaiter().GetResult().Trim()
        $script:lastIpcReadinessProbeOutput = @(
            @($stdout -split '\r?\n') +
            @($stderr -split '\r?\n') |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        )
        return $completed -and $process.ExitCode -eq 0
    }
    finally {
        $process.Dispose()
    }
}

function Wait-ServiceIpcReadiness {
    param([int]$TimeoutSeconds = 30)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $service = Get-Service -Name $serviceName -ErrorAction Stop
        if ([string]$service.Status -ne 'Running') {
            return $false
        }
        if (Test-ServiceIpcReadiness) {
            return $true
        }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)

    return $false
}

function Invoke-ServiceCheckDiagnostic {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string[]]$Arguments
    )

    try {
        $output = @(& $serviceExe @Arguments 2>&1)
        $exitCode = $LASTEXITCODE
        Write-Warning (
            "Diagnostic {0} exit code: {1}" -f $Name, $exitCode)
        foreach ($line in $output) {
            Write-Warning ("Diagnostic {0}: {1}" -f $Name, $line)
        }
    }
    catch {
        Write-Warning (
            "Diagnostic {0} could not run: {1}" -f
                $Name, $_.Exception.Message)
    }
}

function Write-ServiceStartupDiagnostics {
    param([Parameter(Mandatory)][string]$Phase)

    Write-Warning ("Collecting service startup diagnostics: {0}." -f $Phase)
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($service) {
        Write-Warning ("Diagnostic service status: {0}" -f $service.Status)
    } else {
        Write-Warning 'Diagnostic service status: not installed'
    }

    $serviceProcess = Get-CimInstance Win32_Service -Filter (
        "Name='{0}'" -f ($serviceName -replace "'", "''")) `
        -ErrorAction SilentlyContinue
    if ($serviceProcess) {
        Write-Warning (
            "Diagnostic service PID/exit codes: {0}/{1}/{2}" -f
                $serviceProcess.ProcessId,
                $serviceProcess.ExitCode,
                $serviceProcess.ServiceSpecificExitCode)
    }

    foreach ($line in $script:lastIpcReadinessProbeOutput) {
        Write-Warning ("Diagnostic IPC readiness probe: {0}" -f $line)
    }

    $visiblePipes = @(
        Get-ChildItem -LiteralPath '\\.\pipe\' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like "$expectedPipePrefix*" } |
            Select-Object -ExpandProperty Name
    )
    if ($visiblePipes.Count -gt 0) {
        Write-Warning (
            "Diagnostic visible Secure Transmission pipes: {0}" -f
                ($visiblePipes -join ', '))
    } else {
        Write-Warning 'Diagnostic visible Secure Transmission pipes: none'
    }

    $start = (Get-Date).AddMinutes(-10)
    $events = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'Application'
            StartTime = $start
        } -ErrorAction SilentlyContinue |
            Where-Object {
                $_.ProviderName -eq $serviceName -or
                $_.ProviderName -eq '.NET Runtime' -or
                $_.ProviderName -eq 'Application Error' -or
                $_.Message -like '*Secure Transmission service event*' -or
                $_.Message -like '*Secure Transmission service failure*' -or
                $_.Message -like '*Secure Transmission fatal startup*' -or
                $_.Message -like '*Secure Transmission VPN Client refused*' -or
                $_.Message -like '*SecureTransmission.VpnClient.Service*'
            } |
            Select-Object -First 8
    )
    foreach ($event in $events) {
        Write-Warning (
            "Diagnostic application event {0:u} {1}/{2}: {3}" -f
                $event.TimeCreated,
                $event.ProviderName,
                $event.Id,
                (($event.Message -split '\r?\n')[0]))
    }

    $systemEvents = @(
        Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            ProviderName = 'Service Control Manager'
            StartTime = $start
        } -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Message -like "*$serviceName*" -or
                $_.Message -like '*SecureTransmission.VpnClient.Service*'
            } |
            Select-Object -First 8
    )
    foreach ($event in $systemEvents) {
        Write-Warning (
            "Diagnostic service-control event {0:u} {1}: {2}" -f
                $event.TimeCreated,
                $event.Id,
                (($event.Message -split '\r?\n')[0]))
    }

    $codeIntegrityEvents = @(
        Get-WinEvent `
            -LogName 'Microsoft-Windows-CodeIntegrity/Operational' `
            -MaxEvents 100 `
            -ErrorAction SilentlyContinue |
            Where-Object {
                $_.TimeCreated -ge $start -and
                ($_.Message -like '*SecureTransmission*' -or
                    $_.Message -like '*Secure Transmission*')
            } |
            Select-Object -First 8
    )
    foreach ($event in $codeIntegrityEvents) {
        Write-Warning (
            "Diagnostic Code Integrity event {0:u} {1}: {2}" -f
                $event.TimeCreated,
                $event.Id,
                (($event.Message -split '\r?\n')[0]))
    }
    Invoke-ServiceCheckDiagnostic `
        -Name 'installed WFP fail-closed policy inspection' `
        -Arguments @('--wfp-self-check', $configPath)
}

function Start-AndVerifyService {
    Assert-InteractiveIdentity
    $pipeName = "$expectedPipePrefix$InteractiveSessionId"
    try {
        Restart-CommissionedService
    }
    catch {
        Write-ServiceStartupDiagnostics -Phase 'service start failure'
        throw
    }
    try {
        $ipcReady = Wait-ServiceIpcReadiness -TimeoutSeconds 30
    }
    catch {
        Write-ServiceStartupDiagnostics -Phase 'IPC readiness probe failure'
        throw
    }
    if ($ipcReady) {
        Write-Host (
            "PASS: service IPC $pipeName completed an authenticated " +
            'GetStatus readiness transaction.')
        return
    }

    Write-ServiceStartupDiagnostics -Phase 'IPC readiness failure'
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $status = if ($service) { [string]$service.Status } else { 'NotInstalled' }
    throw (
        "Service IPC readiness failed for $pipeName; current service state: " +
        "$status. Review the diagnostic lines above.")
}

Assert-PackageIntegrity
Assert-ApplicationControlCompatibility

if (-not $SkipMsiInstall -and
    -not (Test-Path -LiteralPath $msiPath -PathType Leaf)) {
    throw "MSI not found: $msiPath"
}

if (-not (Test-IsAdministrator)) {
    $interactive = Get-CurrentInteractiveIdentity
    if ([string]::IsNullOrWhiteSpace($InteractiveUserSid)) {
        $InteractiveUserSid = $interactive.Sid
    }
    if ($InteractiveSessionId -lt 1) {
        $InteractiveSessionId = $interactive.SessionId
    }
    Assert-InteractiveIdentity

    Write-Host 'Requesting administrator elevation for per-machine commissioning...'
    $powerShell = Join-Path `
        $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = @(
        '-NoLogo',
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath,
        '-InteractiveUserSid', $InteractiveUserSid,
        '-InteractiveSessionId', [string]$InteractiveSessionId
    )
    if ($SkipMsiInstall) {
        $arguments += '-SkipMsiInstall'
    }
    if ($SkipServiceStart) {
        $arguments += '-SkipServiceStart'
    }
    $argumentLine = (($arguments | ForEach-Object {
        ConvertTo-ProcessArgument -Value ([string]$_)
    }) -join ' ')
    $elevated = Start-Process `
        -FilePath $powerShell `
        -ArgumentList $argumentLine `
        -Verb RunAs `
        -Wait `
        -PassThru
    exit $elevated.ExitCode
}

if ([string]::IsNullOrWhiteSpace($InteractiveUserSid) -or
    $InteractiveSessionId -lt 1) {
    $interactive = Get-CurrentInteractiveIdentity
    if ([string]::IsNullOrWhiteSpace($InteractiveUserSid)) {
        $InteractiveUserSid = $interactive.Sid
    }
    if ($InteractiveSessionId -lt 1) {
        $InteractiveSessionId = $interactive.SessionId
    }
}
Assert-InteractiveIdentity

try {
    Start-Transcript `
        -LiteralPath $commissioningLogPath `
        -Append `
        -Force | Out-Null
    $script:commissioningTranscriptStarted = $true
}
catch {
    Write-Warning (
        'Could not start the commissioning transcript; MSI and diagnostic ' +
        'logs remain available.')
}
trap {
    Write-Host ''
    Write-Host -ForegroundColor Red (
        'Secure Transmission commissioning failed: ' +
        $_.Exception.Message)
    Stop-CommissioningTranscript
    if (Test-Path -LiteralPath $commissioningLogPath -PathType Leaf) {
        Write-Host "Commissioning log: $commissioningLogPath"
    }
    if (Test-Path -LiteralPath $logPath -PathType Leaf) {
        Write-Host "MSI log: $logPath"
    }
    try {
        Rollback-CommissioningTrustAnchors
    }
    catch {
        Write-Host -ForegroundColor Red (
            'Trust-anchor rollback requires administrator review: ' +
            $_.Exception.Message)
    }
    exit 1
}

$trustOwnershipEntries = @()
$trustOwnershipEntries += Import-PublicCertificate `
    -Path $devCertificatePath `
    -Stores @(
        'Cert:\LocalMachine\Root',
        'Cert:\LocalMachine\TrustedPublisher'
    ) `
    -Purpose 'local development publisher'
$trustOwnershipEntries += Import-PublicCertificate `
    -Path $tunnelCaPath `
    -Stores @('Cert:\LocalMachine\Root') `
    -Purpose 'IKEv2 tunnel CA'
$trustOwnershipEntries += Import-PublicCertificate `
    -Path $deviceIssuingCaPath `
    -Stores @('Cert:\LocalMachine\Root') `
    -Purpose 'device certificate issuing CA'
Write-TrustOwnershipRecord -Entries $trustOwnershipEntries
Assert-ReleaseAuthenticodeSignatures
$networkProjection = Get-EnrollmentNetworkProjection
$dnsResolutionMode = Get-DnsResolutionMode
if ($dnsResolutionMode -eq 'managedHostsCompatibility') {
    Set-ControlPlaneHostsEntry
    if ($networkProjection.BrokerServerName -ne $networkProjection.ServerName) {
        Set-ControlPlaneHostsEntry `
            -ServerName $networkProjection.BrokerServerName
    }
}
else {
    Write-Host (
        'Authoritative DNS is required; the installer will not add or change ' +
        'Secure Transmission hosts-file mappings.')
    Assert-AuthoritativeDnsResolution -Projection $networkProjection
}
Assert-ControlPlaneReachable
Assert-ControlPlaneReachable -Broker

if (-not $SkipMsiInstall) {
    Write-InstalledClientUpgradePlan
    Invoke-MsiExec `
        -Operation 'install' `
        -Arguments @(
            '/i', $msiPath,
            '/passive',
            '/norestart',
            '/l*v', $logPath
        )
    Write-Host 'MSI installation completed and the Start Menu entry is present.'
}
else {
    Write-Host 'Repair mode: retaining the installed MSI payload.'
}

if (-not (Test-Path -LiteralPath $serviceExe -PathType Leaf)) {
    throw "Installed service executable was not found: $serviceExe"
}
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "Installed client configuration was not found: $configPath"
}
if (-not (Test-Path -LiteralPath $installerEvidencePath -PathType Leaf)) {
    throw "Installed installer evidence manifest was not found: $installerEvidencePath"
}
Set-ProtectedFileAcl -Path $configPath
Set-ProtectedFileAcl -Path $installerEvidencePath

Invoke-ServiceCheck `
    -Name 'pre-enrollment configuration semantic and ACL validation' `
    -Arguments @('--validate-config', $configPath)

Invoke-ServiceCheck `
    -Name 'pinned enrollment API network self-check' `
    -Arguments @(
        '--local-enrollment-network-self-check',
        $enrollmentMetadataPath)
Invoke-ServiceCheck `
    -Name 'TPM non-exportable machine-key preflight' `
    -Arguments @('--tpm-key-self-check', $configPath)
$enrollment = Invoke-LocalEnrollment
Update-ClientConfiguration -Enrollment $enrollment
Invoke-ServiceCheck `
    -Name 'configuration semantic and ACL validation' `
    -Arguments @('--validate-config', $configPath)
Invoke-ServiceCheck `
    -Name 'installer evidence manifest validation' `
    -Arguments @(
        '--validate-installer-manifest',
        $installerEvidencePath,
        $configPath)
Invoke-ServiceCheck `
    -Name 'signed executable inventory validation' `
    -Arguments @('--executable-inventory-self-check', $configPath)
Invoke-ServiceCheck `
    -Name 'WFP managed-filter enumeration preflight' `
    -Arguments @('--wfp-enumeration-self-check')
Invoke-ServiceCheck `
    -Name 'WFP complete policy transaction/rollback preflight' `
    -Arguments @('--wfp-policy-transaction-self-check', $configPath)
Write-Host (
    'INFO: active session discovery will be verified from the LocalSystem ' +
    'service context during startup.')

if ($SkipServiceStart) {
    Write-Host 'Commissioning checks passed; service start was explicitly skipped.'
    $script:commissioningSucceeded = $true
    Stop-CommissioningTranscript
    exit 0
}

Start-AndVerifyService
Invoke-ServiceCheck `
    -Name 'installed WFP fail-closed policy inspection' `
    -Arguments @('--wfp-self-check', $configPath)

if (Test-Path -LiteralPath $bootstrapAuthorizationPath -PathType Leaf) {
    Remove-Item -LiteralPath $bootstrapAuthorizationPath -Force
    Write-Host 'Removed the consumed bootstrap authorization from this folder.'
}

Write-Host ''
Write-Host 'Secure Transmission is installed, commissioned, and running.'
Write-Host 'Security profile: PQC-grade architecture'
Write-Host (
    'Hybrid connection status requires fresh verified ML-KEM-768, ' +
    'AES-256-GCM, rekey, and downgrade-rejection evidence.')
Write-Host (
    'Open Start > Secure Transmission > Secure Transmission VPN Client.')
$script:commissioningSucceeded = $true
Stop-CommissioningTranscript
