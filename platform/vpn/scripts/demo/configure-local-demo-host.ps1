#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$LanAddress = '192.168.0.9',
    [string]$LanCidr = '192.168.0.0/24',
    [string]$ManagementDeviceIp = '',
    [string]$DemoCaCertificatePath = '',
    [string]$PortalDnsName = 'secure-transmission.local',
    [string]$ResultPath = '',
    [switch]$SkipHostsFilePin,
    [switch]$ConfigureIntegratedIke,
    [switch]$ReleaseWindowsIkePorts
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$DemoHostRepositoryRoot = [IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot '..\..'))

$definitions = @(
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.Admin.8443'
        Protocol = 'TCP'
        Port = 8443
        RemoteScope = 'lan'
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.App.9443'
        Protocol = 'TCP'
        Port = 9443
        RemoteScope = 'lan'
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.Broker.9444'
        Protocol = 'TCP'
        Port = 9444
        RemoteScope = 'lan'
    },
    [pscustomobject]@{
        Name = 'SecureTransmission.Demo.Admin.8446'
        Protocol = 'TCP'
        Port = 8446
        RemoteScope = 'management'
    }
)

if ($ConfigureIntegratedIke) {
    $definitions += @(
        [pscustomobject]@{
            Name = 'SecureTransmission.Local.IKE.500'
            Protocol = 'UDP'
            Port = 500
            RemoteScope = 'lan'
        },
        [pscustomobject]@{
            Name = 'SecureTransmission.Local.NATT.4500'
            Protocol = 'UDP'
            Port = 4500
            RemoteScope = 'lan'
        },
        [pscustomobject]@{
            Name = 'SecureTransmission.Local.Admission.9445'
            Protocol = 'TCP'
            Port = 9445
            RemoteScope = 'lan'
        }
    )
}

if ($ReleaseWindowsIkePorts -and -not $ConfigureIntegratedIke) {
    throw '-ReleaseWindowsIkePorts requires -ConfigureIntegratedIke.'
}
if ([Uri]::CheckHostName($PortalDnsName) -ne [UriHostNameType]::Dns -or
    $PortalDnsName.Contains('*')) {
    throw "PortalDnsName must be one exact DNS name; received '$PortalDnsName'."
}
if ($SkipHostsFilePin -and $PortalDnsName -cne 'securetransmission.local') {
    throw (
        '-SkipHostsFilePin is reserved for canonical HexDNS name ' +
        "securetransmission.local; received '$PortalDnsName'.")
}
$HostNameResolutionMode = if ($SkipHostsFilePin) {
    'external_dns'
}
else {
    'local_hosts'
}
$HostsOverrideCheck = [ordered]@{
    requested = [bool]$SkipHostsFilePin
    status = if ($SkipHostsFilePin) { 'pending' } else { 'not_requested' }
    dns_name = $PortalDnsName
}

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

function Write-ResultFile {
    param(
        [Parameter(Mandatory)]
        [bool]$Success,

        $Rules = @(),

        $HostsEntry = $null,

        $PortalTlsTrust = $null,

        $IkeExt = $null,

        [string]$ManagementIp = '',

        [string]$ErrorMessage = ''
    )

    if ([string]::IsNullOrWhiteSpace($ResultPath)) {
        return
    }
    $fullPath = [IO.Path]::GetFullPath($ResultPath)
    $payload = [ordered]@{
        kind = 'secure-transmission.local-demo-host-firewall.v1'
        verified_at_utc = [DateTime]::UtcNow.ToString('o')
        success = $Success
        rules = @($Rules)
        hosts_entry = $HostsEntry
        hosts_file_pin_skipped = [bool]$SkipHostsFilePin
        name_resolution_mode = $HostNameResolutionMode
        portal_dns_name = $PortalDnsName
        hosts_override_check = $HostsOverrideCheck
        portal_tls_trust = $PortalTlsTrust
        management_device_ip = $ManagementIp
        integrated_ike_configured = [bool]$ConfigureIntegratedIke
        windows_ikeext = $IkeExt
        error = $ErrorMessage
    }
    [IO.File]::WriteAllText(
        $fullPath,
        (($payload | ConvertTo-Json -Depth 8) + [Environment]::NewLine),
        [Text.UTF8Encoding]::new($false))
}

function Release-WindowsIkev2Ports {
    if (-not $ReleaseWindowsIkePorts) {
        return [ordered]@{
            requested = $false
            status = 'not_changed'
        }
    }

    $service = Get-Service -Name IKEEXT -ErrorAction Stop
    $startType = [string]$service.StartType
    if ($service.Status -eq 'Running') {
        Write-Warning (
            'Stopping Windows IKEEXT for this boot so the dedicated local ' +
            'strongSwan gateway can bind UDP 500 and 4500. Windows-native ' +
            'IPsec/VPN on this server PC is unavailable until IKEEXT is ' +
            'restarted or the PC reboots.')
        Stop-Service -Name IKEEXT -Force -ErrorAction Stop
    }

    $released = $false
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        $ikeExt = Get-CimInstance `
            -ClassName Win32_Service `
            -Filter "Name='IKEEXT'" `
            -ErrorAction Stop
        $occupiedByIkeExt = @(
            Get-NetUDPEndpoint `
                -LocalPort 500, 4500 `
                -ErrorAction SilentlyContinue |
                Where-Object { $_.OwningProcess -eq $ikeExt.ProcessId })
        if ($ikeExt.State -ne 'Running' -and $occupiedByIkeExt.Count -eq 0) {
            $released = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    $service = Get-Service -Name IKEEXT -ErrorAction Stop
    if (-not $released -or $service.Status -ne 'Stopped') {
        throw 'Windows IKEEXT did not release UDP 500 and 4500.'
    }
    if ([string]$service.StartType -ne $startType) {
        throw 'Windows IKEEXT startup configuration changed unexpectedly.'
    }

    return [ordered]@{
        requested = $true
        status = 'stopped_for_current_boot'
        start_type = $startType
        udp_500_and_4500_released = $true
    }
}

function Assert-WindowsIkev2PortsStillReleased {
    if (-not $ReleaseWindowsIkePorts) {
        return
    }

    $ikeExt = Get-CimInstance `
        -ClassName Win32_Service `
        -Filter "Name='IKEEXT'" `
        -ErrorAction Stop
    $occupiedByIkeExt = @(
        Get-NetUDPEndpoint `
            -LocalPort 500, 4500 `
            -ErrorAction SilentlyContinue |
            Where-Object { $_.OwningProcess -eq $ikeExt.ProcessId })
    if ($ikeExt.State -eq 'Running' -or $occupiedByIkeExt.Count -ne 0) {
        throw (
            'Windows IKEEXT still owns UDP 500/4500 after the requested ' +
            'release. Confirm no Windows-native VPN/IPsec client is active ' +
            'on this dedicated validation host, then rerun demo-windows.ps1 ' +
            'start with -ReleaseWindowsIkePorts.')
    }
}

function Set-LocalHostsPin {
    $serverName = $PortalDnsName
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $escapedName = [regex]::Escape($serverName)
    $linePattern = "^\s*\S+\s+$escapedName(?:\s|$)"
    $desiredLine =
        "$LanAddress`t$serverName`t# Secure Transmission local validation"

    $existingLines = @([IO.File]::ReadAllLines($hostsPath))
    $retainedLines = @(
        $existingLines |
            Where-Object { $_ -notmatch $linePattern }
    )
    $updatedLines = @($retainedLines + $desiredLine)
    [IO.File]::WriteAllLines(
        $hostsPath,
        $updatedLines,
        [Text.UTF8Encoding]::new($false))

    $matchingLines = @(
        [IO.File]::ReadAllLines($hostsPath) |
            Where-Object { $_ -match $linePattern }
    )
    if ($matchingLines.Count -ne 1 -or
        $matchingLines[0] -notmatch "^\s*$([regex]::Escape($LanAddress))\s+$escapedName(?:\s|$)") {
        throw "Hosts-file verification failed for $serverName."
    }

    return [ordered]@{
        name = $serverName
        address = $LanAddress
        path = $hostsPath
        status = 'pinned'
    }
}

function Assert-DemoNoHostsOverride {
    $canonicalName = 'securetransmission.local'
    if ($PortalDnsName -cne $canonicalName) {
        throw (
            "External DNS host verification requires $canonicalName; " +
            "received '$PortalDnsName'.")
    }

    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $hostsLines = @([IO.File]::ReadAllLines($hostsPath))
    $taggedOverrides = @(
        $hostsLines |
            Where-Object {
                $_ -match '#\s*Secure Transmission local validation\s*$'
            }
    )
    if ($taggedOverrides.Count -gt 0) {
        throw (
            'External DNS host preparation rejected the tagged Secure ' +
            "Transmission local hosts-file override in $hostsPath. The helper " +
            'does not remove or edit it.')
    }

    $activeOverrides = @(
        foreach ($line in $hostsLines) {
            $record = ($line -split '#', 2)[0].Trim()
            if ([string]::IsNullOrWhiteSpace($record)) {
                continue
            }
            $fields = @($record -split '\s+')
            if ($fields.Count -gt 1 -and
                @($fields[1..($fields.Count - 1)] |
                    Where-Object {
                        $_.TrimEnd('.').ToLowerInvariant() -ceq $canonicalName
                    }).Count -gt 0) {
                $line
            }
        }
    )
    if ($activeOverrides.Count -gt 0) {
        throw (
            "External DNS host preparation rejected a hosts-file answer for " +
            "$canonicalName in $hostsPath. The helper does not remove or edit it.")
    }

    return [ordered]@{
        requested = $true
        status = 'clear'
        dns_name = $canonicalName
        path = $hostsPath
        tagged_override_count = 0
        active_override_count = 0
        checked_at_utc = [DateTime]::UtcNow.ToString('o')
    }
}

function Initialize-DemoTlsFileReader {
    if ($null -ne (
            'SecureTransmission.DemoHostPreparation.BoundedLocalFileReader' `
                -as [type])) {
        return
    }

    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SecureTransmission.DemoHostPreparation
{
    public static class BoundedLocalFileReader
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FileAttributeTagInfo
        {
            public uint FileAttributes;
            public uint ReparseTag;
        }

        private const uint GenericRead = 0x80000000u;
        private const uint FileShareRead = 0x00000001u;
        private const uint OpenExisting = 3u;
        private const uint FileFlagOpenReparsePoint = 0x00200000u;
        private const uint FileFlagSequentialScan = 0x08000000u;
        private const uint FileAttributeDirectory = 0x00000010u;
        private const uint FileAttributeReparsePoint = 0x00000400u;
        private const uint FileUnavailableAttributes = 0x00441000u;
        private const uint CloudTagFamilyMask = 0xFFFF0FFFu;
        private const uint CloudTagFamily = 0x9000001Au;
        private const uint CloudStatePlaceholder = 0x00000001u;
        private const uint CloudStatePartial = 0x00000010u;
        private const uint CloudStatePartiallyOnDisk = 0x00000020u;
        private const uint CloudStateInvalid = 0xFFFFFFFFu;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string fileName,
            uint desiredAccess,
            uint shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(
            SafeFileHandle file,
            int fileInformationClass,
            out FileAttributeTagInfo fileInformation,
            uint bufferSize);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle file,
            StringBuilder filePath,
            uint filePathLength,
            uint flags);

        [DllImport("cldapi.dll")]
        private static extern uint CfGetPlaceholderStateFromAttributeTag(
            uint fileAttributes,
            uint reparseTag);

        public static bool IsAcceptableMetadata(
            uint fileAttributes,
            uint reparseTag,
            uint cloudState)
        {
            if ((fileAttributes & FileAttributeDirectory) != 0u ||
                (fileAttributes & FileUnavailableAttributes) != 0u)
            {
                return false;
            }

            bool isReparsePoint =
                (fileAttributes & FileAttributeReparsePoint) != 0u;
            if (!isReparsePoint)
            {
                return reparseTag == 0u;
            }

            bool isCloudTag =
                (reparseTag & CloudTagFamilyMask) == CloudTagFamily;
            bool isReadyCloudFile =
                cloudState != CloudStateInvalid &&
                (cloudState & CloudStatePlaceholder) != 0u &&
                (cloudState &
                    (CloudStatePartial | CloudStatePartiallyOnDisk)) == 0u;
            return isCloudTag && isReadyCloudFile;
        }

        public static string Read(string path, int minimumBytes, int maximumBytes)
        {
            if (String.IsNullOrWhiteSpace(path))
            {
                throw new ArgumentException("The TLS material path is empty.", "path");
            }
            if (minimumBytes < 1 || maximumBytes < minimumBytes)
            {
                throw new ArgumentOutOfRangeException("maximumBytes");
            }

            string expectedPath = Path.GetFullPath(path);
            using (SafeFileHandle handle = CreateFileW(
                expectedPath,
                GenericRead,
                FileShareRead,
                IntPtr.Zero,
                OpenExisting,
                FileFlagOpenReparsePoint | FileFlagSequentialScan,
                IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                FileAttributeTagInfo tagInfo;
                if (!GetFileInformationByHandleEx(
                    handle,
                    9,
                    out tagInfo,
                    (uint)Marshal.SizeOf(typeof(FileAttributeTagInfo))))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                uint cloudState = 0u;
                if ((tagInfo.FileAttributes & FileAttributeReparsePoint) != 0u)
                {
                    cloudState = CfGetPlaceholderStateFromAttributeTag(
                        tagInfo.FileAttributes,
                        tagInfo.ReparseTag);
                }
                if (!IsAcceptableMetadata(
                    tagInfo.FileAttributes,
                    tagInfo.ReparseTag,
                    cloudState))
                {
                    throw new InvalidDataException(
                        "The file is a link, an unknown reparse point, or is not fully local.");
                }

                string finalPath = ReadFinalPath(handle);
                if (!String.Equals(
                    expectedPath,
                    finalPath,
                    StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(
                        "The opened file resolves outside its exact approved path.");
                }

                using (var stream = new FileStream(
                    handle,
                    FileAccess.Read,
                    4096,
                    false))
                {
                    long length = stream.Length;
                    if (length < minimumBytes || length > maximumBytes)
                    {
                        throw new InvalidDataException(
                            "The file length is outside the approved bounds.");
                    }

                    byte[] data = new byte[(int)length];
                    int offset = 0;
                    while (offset < data.Length)
                    {
                        int read = stream.Read(data, offset, data.Length - offset);
                        if (read == 0)
                        {
                            throw new EndOfStreamException(
                                "The file ended before its inspected length.");
                        }
                        offset += read;
                    }
                    if (stream.ReadByte() != -1 || stream.Length != length)
                    {
                        throw new InvalidDataException(
                            "The file changed while it was being inspected.");
                    }
                    return new UTF8Encoding(false, true).GetString(data);
                }
            }
        }

        private static string ReadFinalPath(SafeFileHandle handle)
        {
            var buffer = new StringBuilder(512);
            uint length = GetFinalPathNameByHandleW(
                handle,
                buffer,
                (uint)buffer.Capacity,
                0u);
            if (length == 0u)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            if (length >= buffer.Capacity)
            {
                buffer = new StringBuilder((int)length + 1);
                length = GetFinalPathNameByHandleW(
                    handle,
                    buffer,
                    (uint)buffer.Capacity,
                    0u);
                if (length == 0u || length >= buffer.Capacity)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }

            string value = buffer.ToString();
            const string uncPrefix = @"\\?\UNC\";
            const string devicePrefix = @"\\?\";
            if (value.StartsWith(uncPrefix, StringComparison.OrdinalIgnoreCase))
            {
                value = @"\\" + value.Substring(uncPrefix.Length);
            }
            else if (value.StartsWith(
                devicePrefix,
                StringComparison.OrdinalIgnoreCase))
            {
                value = value.Substring(devicePrefix.Length);
            }
            return Path.GetFullPath(value);
        }
    }
}
'@ -ErrorAction Stop
}

function Read-StrictDemoPemCertificates {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateRange(1, 2)][int]$ExpectedCount
    )

    Initialize-DemoTlsFileReader
    try {
        $text =
            [SecureTransmission.DemoHostPreparation.BoundedLocalFileReader]::Read(
                $Path,
                512,
                65536)
    }
    catch {
        $detail = $_.Exception.GetBaseException().Message
        throw (
            'Demo TLS material must be a bounded regular file; symlinks, ' +
            'junctions, unknown reparse points, and online-only cloud files ' +
            "are forbidden: $Path. $detail")
    }
    if ($text -match '-----BEGIN (?:ENCRYPTED |RSA |EC )?PRIVATE KEY-----') {
        throw "Demo TLS trust material must not contain a private key: $Path"
    }
    $pattern = '(?s)-----BEGIN CERTIFICATE-----\s*(?<body>[A-Za-z0-9+/=\r\n]+?)\s*-----END CERTIFICATE-----'
    $matches = [regex]::Matches($text, $pattern)
    $remainder = [regex]::Replace($text, $pattern, '')
    if ($matches.Count -ne $ExpectedCount -or
        -not [string]::IsNullOrWhiteSpace($remainder)) {
        throw "Demo TLS material contains an unexpected PEM payload: $Path"
    }

    $certificates = @()
    foreach ($match in $matches) {
        try {
            $der = [Convert]::FromBase64String(
                ([string]$match.Groups['body'].Value -replace '\s', ''))
            $certificates += [Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
        }
        catch {
            foreach ($certificate in $certificates) {
                $certificate.Dispose()
            }
            throw "Demo TLS material contains an invalid certificate: $Path"
        }
    }
    return $certificates
}

function Assert-DemoCertificateChain {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Leaf,

        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Certificate2]$Root
    )

    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode =
            [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $chain.ChainPolicy.VerificationFlags =
            [Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
        [void]$chain.ChainPolicy.ExtraStore.Add($Root)
        $built = $chain.Build($Leaf)
        $unexpectedStatuses = @(
            $chain.ChainStatus |
                Where-Object {
                    $_.Status -ne
                    [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot -and
                    $_.Status -ne
                    [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::NoError
                }
        )
        $lastElement = $chain.ChainElements |
            Select-Object -Last 1
        if (($chain.ChainElements.Count -lt 1) -or
            $null -eq $lastElement -or
            $lastElement.Certificate.Thumbprint -cne $Root.Thumbprint -or
            $unexpectedStatuses.Count -ne 0 -or
            (-not $built -and $chain.ChainStatus.Count -eq 0)) {
            throw 'The current portal certificate does not build only to the generated demo CA.'
        }
    }
    finally {
        $chain.Dispose()
    }
}

function Read-DemoDerLength {
    param(
        [Parameter(Mandatory)][byte[]]$Data,
        [Parameter(Mandatory)][ref]$Offset
    )

    $position = [int]$Offset.Value
    if ($position -ge $Data.Length) {
        throw 'The portal certificate SAN has a truncated DER length.'
    }
    $first = [int]$Data[$position]
    $position++
    if (($first -band 0x80) -eq 0) {
        $Offset.Value = $position
        return $first
    }

    $byteCount = $first -band 0x7f
    if ($byteCount -lt 1 -or $byteCount -gt 2 -or
        ($position + $byteCount) -gt $Data.Length -or
        $Data[$position] -eq 0) {
        throw 'The portal certificate SAN has a non-canonical DER length.'
    }
    $length = 0
    for ($index = 0; $index -lt $byteCount; $index++) {
        $length = ($length -shl 8) -bor [int]$Data[$position]
        $position++
    }
    if ($length -lt 128) {
        throw 'The portal certificate SAN has a non-minimal DER length.'
    }
    $Offset.Value = $position
    return $length
}

function Read-DemoPortalSubjectAlternativeNames {
    param(
        [Parameter(Mandatory)]
        [Security.Cryptography.X509Certificates.X509Extension]$Extension
    )

    $raw = [byte[]]$Extension.RawData
    $offset = 0
    if ($raw.Length -lt 2 -or $raw[$offset] -ne 0x30) {
        throw 'The portal certificate SAN is not a DER sequence.'
    }
    $offset++
    $sequenceLength = Read-DemoDerLength -Data $raw -Offset ([ref]$offset)
    if ($sequenceLength -ne ($raw.Length - $offset)) {
        throw 'The portal certificate SAN has trailing or truncated DER data.'
    }

    $dnsNames = @()
    $ipAddresses = @()
    while ($offset -lt $raw.Length) {
        $tag = [int]$raw[$offset]
        $offset++
        $length = Read-DemoDerLength -Data $raw -Offset ([ref]$offset)
        if ($length -lt 1 -or ($offset + $length) -gt $raw.Length) {
            throw 'The portal certificate SAN contains a truncated value.'
        }
        $lastIndex = $offset + $length - 1
        $value = [byte[]]$raw[$offset..$lastIndex]
        if ($tag -eq 0x82) {
            if (@($value | Where-Object { $_ -gt 0x7f }).Count -ne 0) {
                throw 'The portal certificate DNS SAN is not IA5String data.'
            }
            $dnsNames += [Text.Encoding]::ASCII.GetString($value)
        }
        elseif ($tag -eq 0x87) {
            if ($length -ne 4) {
                throw 'The local-demo portal certificate requires one IPv4 SAN.'
            }
            $ipAddresses += [Net.IPAddress]::new($value).ToString()
        }
        else {
            throw 'The local-demo portal certificate contains an unexpected SAN type.'
        }
        $offset += $length
    }

    return [pscustomobject]@{
        dns_names = @($dnsNames)
        ip_addresses = @($ipAddresses)
    }
}

function Install-DemoPortalRootTrust {
    param(
        [AllowEmptyString()][string]$CertificatePath,
        [string]$ExpectedDnsName = 'secure-transmission.local'
    )

    if ([string]::IsNullOrWhiteSpace($CertificatePath)) {
        return [ordered]@{
            requested = $false
            status = 'not_configured'
        }
    }

    $repositoryRoot = $DemoHostRepositoryRoot
    $expectedCaPath = [IO.Path]::GetFullPath(
        (Join-Path $repositoryRoot 'deploy\runtime\tls\demo-ca.pem'))
    $suppliedCaPath = [IO.Path]::GetFullPath($CertificatePath)
    if (-not $suppliedCaPath.Equals(
        $expectedCaPath,
        [StringComparison]::OrdinalIgnoreCase)) {
        throw (
            'DemoCaCertificatePath must be the generated repository demo CA: ' +
            $expectedCaPath)
    }

    $portalChainPath = [IO.Path]::GetFullPath(
        (Join-Path $repositoryRoot 'deploy\runtime\tls\fullchain.pem'))
    $caCertificates = @(Read-StrictDemoPemCertificates `
        -Path $suppliedCaPath `
        -ExpectedCount 1)
    $portalCertificates = @()
    try {
        $ca = $caCertificates[0]
        $expectedCaSubject = 'CN=Secure Transmission Demo CA'
        $basicConstraints = @(
            $ca.Extensions |
                Where-Object { $_.Oid.Value -eq '2.5.29.19' }
        )
        $keyUsage = @(
            $ca.Extensions |
                Where-Object { $_.Oid.Value -eq '2.5.29.15' }
        )
        $expectedKeyUsage =
            [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor
            [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign
        $now = [DateTime]::UtcNow
        if ($ca.Subject -cne $expectedCaSubject -or
            $ca.Issuer -cne $expectedCaSubject -or
            $ca.Version -ne 3 -or
            $ca.HasPrivateKey -or
            $ca.SignatureAlgorithm.Value -cne '1.2.840.113549.1.1.11' -or
            $ca.PublicKey.Oid.Value -cne '1.2.840.113549.1.1.1' -or
            $ca.PublicKey.Key.KeySize -ne 3072 -or
            $basicConstraints.Count -ne 1 -or
            -not $basicConstraints[0].Critical -or
            -not $basicConstraints[0].CertificateAuthority -or
            $keyUsage.Count -ne 1 -or
            -not $keyUsage[0].Critical -or
            $keyUsage[0].KeyUsages -ne $expectedKeyUsage -or
            $ca.NotBefore.ToUniversalTime() -gt $now.AddMinutes(5) -or
            $ca.NotAfter.ToUniversalTime() -le $now.AddHours(24) -or
            ($ca.NotAfter.ToUniversalTime() - $ca.NotBefore.ToUniversalTime()).TotalDays -gt 31) {
            throw 'The generated demo CA certificate is outside the approved local-demo profile.'
        }

        $portalCertificates = @(Read-StrictDemoPemCertificates `
            -Path $portalChainPath `
            -ExpectedCount 2)
        $portalLeaf = $portalCertificates[0]
        $portalRoot = $portalCertificates[1]
        $serverEku = @(
            $portalLeaf.Extensions |
                Where-Object { $_.Oid.Value -eq '2.5.29.37' }
        )
        $subjectAlternativeName = @(
            $portalLeaf.Extensions |
                Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        )
        $serverEkuOids = @(
            $serverEku |
                ForEach-Object { $_.EnhancedKeyUsages } |
                ForEach-Object { $_.Value }
        )
        $sanProfile = if ($subjectAlternativeName.Count -eq 1) {
            Read-DemoPortalSubjectAlternativeNames `
                -Extension $subjectAlternativeName[0]
        }
        else {
            $null
        }
        if ($portalLeaf.Subject -cne "CN=$ExpectedDnsName" -or
            $portalLeaf.Issuer -cne $expectedCaSubject -or
            $portalLeaf.HasPrivateKey -or
            $portalLeaf.GetNameInfo(
                [Security.Cryptography.X509Certificates.X509NameType]::DnsName,
                $false) -cne $ExpectedDnsName -or
            $serverEku.Count -ne 1 -or
            $serverEkuOids.Count -ne 1 -or
            $serverEkuOids[0] -cne '1.3.6.1.5.5.7.3.1' -or
            $subjectAlternativeName.Count -ne 1 -or
            $subjectAlternativeName[0].Critical -or
            $null -eq $sanProfile -or
            $sanProfile.dns_names.Count -ne 1 -or
            $sanProfile.dns_names[0] -cne $ExpectedDnsName -or
            $sanProfile.ip_addresses.Count -ne 1 -or
            $sanProfile.ip_addresses[0] -cne $LanAddress -or
            [Convert]::ToBase64String($portalRoot.RawData) -cne
                [Convert]::ToBase64String($ca.RawData)) {
            throw 'The current portal certificate is not bound to the generated demo CA and DNS name.'
        }
        Assert-DemoCertificateChain -Leaf $portalLeaf -Root $ca

        $store = [Security.Cryptography.X509Certificates.X509Store]::new(
            [Security.Cryptography.X509Certificates.StoreName]::Root,
            [Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        try {
            $store.Open(
                [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            $matches = @(
                $store.Certificates |
                    Where-Object { $_.Thumbprint -ceq $ca.Thumbprint }
            )
            if ($matches.Count -gt 1) {
                throw 'The generated demo CA has duplicate machine-root entries.'
            }
            $status = if ($matches.Count -eq 0) {
                $store.Add($ca)
                'installed'
            }
            else {
                'already_trusted'
            }
        }
        finally {
            $store.Close()
        }

        $verificationStore = [Security.Cryptography.X509Certificates.X509Store]::new(
            [Security.Cryptography.X509Certificates.StoreName]::Root,
            [Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        try {
            $verificationStore.Open(
                [Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            $verified = @(
                $verificationStore.Certificates |
                    Where-Object {
                        $_.Thumbprint -ceq $ca.Thumbprint -and
                        [Convert]::ToBase64String($_.RawData) -ceq
                            [Convert]::ToBase64String($ca.RawData)
                    }
            )
            if ($verified.Count -ne 1) {
                throw 'The generated demo CA was not installed exactly once in LocalMachine Root.'
            }
        }
        finally {
            $verificationStore.Close()
        }

        return [ordered]@{
            requested = $true
            status = $status
            store = 'LocalMachine\Root'
            dns_name = $ExpectedDnsName
            ca_thumbprint = $ca.Thumbprint
            portal_certificate_thumbprint = $portalLeaf.Thumbprint
            ca_not_after_utc = $ca.NotAfter.ToUniversalTime().ToString('o')
        }
    }
    finally {
        foreach ($certificate in @($portalCertificates + $caCertificates)) {
            if ($null -ne $certificate) {
                $certificate.Dispose()
            }
        }
    }
}

function Convert-DemoIPv4ToNumber {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$Name
    )

    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Value, [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.ToString() -cne $Value) {
        throw "$Name must be a canonical dotted-decimal IPv4 address."
    }
    $bytes = $parsed.GetAddressBytes()
    return [uint64](
        ([uint64]$bytes[0] * 16777216) +
        ([uint64]$bytes[1] * 65536) +
        ([uint64]$bytes[2] * 256) +
        [uint64]$bytes[3])
}

function Get-DemoCidrRange {
    param([Parameter(Mandatory)][string]$Cidr)

    if ($Cidr -notmatch '^([^/]+)/([1-9]|[12][0-9]|3[0-2])$') {
        throw 'LanCidr must be a canonical non-default IPv4 CIDR.'
    }
    $networkText = $Matches[1]
    $prefixLength = [int]$Matches[2]
    $networkNumber = Convert-DemoIPv4ToNumber `
        -Value $networkText `
        -Name 'LanCidr network address'
    $mask = [uint64]4294967295 -
        [uint64]([Math]::Pow(2, 32 - $prefixLength) - 1)
    $start = $networkNumber -band $mask
    if ($start -ne $networkNumber) {
        throw 'LanCidr must use the canonical network address for its prefix.'
    }
    return [pscustomobject]@{
        Start = $start
        End = $start + ([uint64]4294967295 - $mask)
    }
}

function Resolve-DemoManagementDeviceIp {
    param(
        [AllowEmptyString()][string]$Value,
        [Parameter(Mandatory)][string]$DefaultAddress,
        [Parameter(Mandatory)]$AllowedLanRange
    )

    $resolved = if ([string]::IsNullOrWhiteSpace($Value)) {
        $DefaultAddress
    }
    else {
        $Value
    }
    $number = Convert-DemoIPv4ToNumber `
        -Value $resolved `
        -Name 'ManagementDeviceIp'
    $bytes = ([Net.IPAddress]$resolved).GetAddressBytes()
    if ($bytes[0] -eq 0 -or
        $bytes[0] -eq 127 -or
        ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or
        $bytes[0] -ge 224 -or
        $number -le $AllowedLanRange.Start -or
        $number -ge $AllowedLanRange.End) {
        throw (
            'ManagementDeviceIp must be a canonical, usable unicast IPv4 ' +
            'host address strictly inside LanCidr.')
    }
    return $resolved
}

function Convert-CidrToNetmaskAddress {
    param([Parameter(Mandatory)][string]$Cidr)

    $parts = @($Cidr -split '/', 2)
    $prefixLength = [int]$parts[1]
    $mask = [uint64]4294967295 -
        [uint64]([Math]::Pow(2, 32 - $prefixLength) - 1)
    $bytes = [byte[]]@(
        [byte](($mask -shr 24) -band 255),
        [byte](($mask -shr 16) -band 255),
        [byte](($mask -shr 8) -band 255),
        [byte]($mask -band 255)
    )
    return [Net.IPAddress]::new($bytes).ToString()
}

function Test-RemoteAddressMatchesExpectedScope {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$Scope
    )

    if ($Scope -eq 'management') {
        return (
            $Value -eq $ManagementDeviceIp -or
            $Value -eq "${ManagementDeviceIp}/32" -or
            $Value -eq "${ManagementDeviceIp}/255.255.255.255")
    }
    if ($Scope -ne 'lan') {
        throw "Unknown firewall remote scope: $Scope"
    }
    $parts = @($LanCidr -split '/', 2)
    $netmaskNotation =
        "$($parts[0])/$(Convert-CidrToNetmaskAddress -Cidr $LanCidr)"
    return $Value -eq $LanCidr -or $Value -eq $netmaskNotation
}

function Get-VerifiedRules {
    $results = @()
    foreach ($definition in $definitions) {
        $rules = @(Get-NetFirewallRule `
            -PolicyStore ActiveStore `
            -Name $definition.Name `
            -ErrorAction Stop)
        if ($rules.Count -ne 1) {
            throw "Expected exactly one active rule $($definition.Name)."
        }
        $rule = $rules[0]
        $port = @($rule | Get-NetFirewallPortFilter)
        $address = @($rule | Get-NetFirewallAddressFilter)
        if ($port.Count -ne 1 -or
            $address.Count -ne 1 -or
            [string]$rule.Enabled -ne 'True' -or
            [string]$rule.Direction -ne 'Inbound' -or
            [string]$rule.Action -ne 'Allow' -or
            [string]$rule.Profile -ne 'Private' -or
            [string]$port[0].Protocol -ne $definition.Protocol -or
            [int]$port[0].LocalPort -ne $definition.Port -or
            [string]$port[0].RemotePort -ne 'Any' -or
            [string]$address[0].LocalAddress -ne $LanAddress -or
            -not (Test-RemoteAddressMatchesExpectedScope `
                -Value ([string]$address[0].RemoteAddress) `
                -Scope $definition.RemoteScope)) {
            throw "Firewall verification failed for $($definition.Name)."
        }
        $results += [ordered]@{
            name = [string]$rule.Name
            protocol = [string]$port[0].Protocol
            local_port = [int]$port[0].LocalPort
            local_address = [string]$address[0].LocalAddress
            remote_address = [string]$address[0].RemoteAddress
            profile = [string]$rule.Profile
            action = [string]$rule.Action
        }
    }
    return $results
}

$demoLanRange = Get-DemoCidrRange -Cidr $LanCidr
$ManagementDeviceIp = Resolve-DemoManagementDeviceIp `
    -Value $ManagementDeviceIp `
    -DefaultAddress $LanAddress `
    -AllowedLanRange $demoLanRange

if (-not (Test-IsAdministrator)) {
    $childResultPath = Join-Path `
        ([IO.Path]::GetTempPath()) `
        ('secure-transmission-local-demo-host-firewall-' +
            [guid]::NewGuid().ToString('N') + '.json')
    $powerShell = Join-Path `
        $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = @(
        '-NoLogo',
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $PSCommandPath,
        '-LanAddress', $LanAddress,
        '-LanCidr', $LanCidr,
        '-ManagementDeviceIp', $ManagementDeviceIp,
        '-PortalDnsName', $PortalDnsName,
        '-ResultPath', $childResultPath
    )
    if (-not [string]::IsNullOrWhiteSpace($DemoCaCertificatePath)) {
        $arguments += @(
            '-DemoCaCertificatePath',
            ([IO.Path]::GetFullPath($DemoCaCertificatePath))
        )
    }
    if ($ConfigureIntegratedIke) {
        $arguments += '-ConfigureIntegratedIke'
    }
    if ($SkipHostsFilePin) {
        $arguments += '-SkipHostsFilePin'
    }
    if ($ReleaseWindowsIkePorts) {
        $arguments += '-ReleaseWindowsIkePorts'
    }
    $argumentLine = (($arguments | ForEach-Object {
        ConvertTo-ProcessArgument -Value ([string]$_)
    }) -join ' ')
    $process = Start-Process `
        -FilePath $powerShell `
        -ArgumentList $argumentLine `
        -Verb RunAs `
        -WorkingDirectory (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path `
        -WindowStyle Normal `
        -Wait `
        -PassThru
    $childReport = if (Test-Path -LiteralPath $childResultPath) {
        Get-Content -LiteralPath $childResultPath -Raw |
            ConvertFrom-Json
    }
    else {
        $null
    }
    Remove-Item `
        -LiteralPath $childResultPath `
        -Force `
        -ErrorAction SilentlyContinue
    if ($process.ExitCode -ne 0 -or
        $null -eq $childReport -or
        -not [bool]$childReport.success) {
        $detail = if ($null -ne $childReport -and
            -not [string]::IsNullOrWhiteSpace([string]$childReport.error)) {
            [string]$childReport.error
        }
        else {
            'The elevated process did not return diagnostic details.'
        }
        throw (
            'Elevated local gateway firewall setup failed with exit code ' +
            "$($process.ExitCode): $detail")
    }
    $verified = @($childReport.rules)
    $hostsEntry = $childReport.hosts_entry
    $HostsOverrideCheck = $childReport.hosts_override_check
    $portalTlsTrust = $childReport.portal_tls_trust
    if ([string]$childReport.management_device_ip -cne $ManagementDeviceIp) {
        throw 'The elevated host setup returned a different management device IP.'
    }
    if ([bool]$childReport.integrated_ike_configured -ne
        [bool]$ConfigureIntegratedIke) {
        throw 'The elevated host setup returned a different integrated-IKE mode.'
    }
    if ([bool]$childReport.hosts_file_pin_skipped -ne
        [bool]$SkipHostsFilePin) {
        throw 'The elevated host setup returned a different hosts-file pin mode.'
    }
    if ([string]$childReport.portal_dns_name -cne $PortalDnsName) {
        throw 'The elevated host setup returned a different portal DNS name.'
    }
    $expectedHostsCheckStatus = if ($SkipHostsFilePin) {
        'clear'
    }
    else {
        'not_requested'
    }
    if ([bool]$HostsOverrideCheck.requested -ne [bool]$SkipHostsFilePin -or
        [string]$HostsOverrideCheck.status -cne $expectedHostsCheckStatus -or
        [string]$HostsOverrideCheck.dns_name -cne $PortalDnsName) {
        throw 'The elevated host setup returned invalid hosts-override evidence.'
    }
    $ikeExtEvidence = $childReport.windows_ikeext
}
else {
    try {
        if ($SkipHostsFilePin) {
            # Repeat the launcher check inside the elevated child immediately
            # before the first host write. This closes the setup/UAC interval
            # and makes direct helper use fail closed without editing hosts.
            try {
                $HostsOverrideCheck = Assert-DemoNoHostsOverride
            }
            catch {
                $HostsOverrideCheck = [ordered]@{
                    requested = $true
                    status = 'blocked'
                    dns_name = $PortalDnsName
                    checked_at_utc = [DateTime]::UtcNow.ToString('o')
                    error = $_.Exception.Message
                }
                throw
            }
        }
        & (Join-Path $PSScriptRoot 'configure-demo-firewall.ps1') `
            -LanAddress $LanAddress `
            -LanCidr $LanCidr `
            -ManagementDeviceIp $ManagementDeviceIp
        $integratedFirewallAction = if ($ConfigureIntegratedIke) {
            'Apply'
        }
        else {
            'Remove'
        }
        & (Join-Path $PSScriptRoot 'configure-local-strongswan-firewall.ps1') `
            -LanAddress $LanAddress `
            -LanCidr $LanCidr `
            -Action $integratedFirewallAction
        if ($SkipHostsFilePin) {
            $hostsEntry = $null
        }
        else {
            $hostsEntry = Set-LocalHostsPin
        }
        $portalTlsTrust = Install-DemoPortalRootTrust `
            -CertificatePath $DemoCaCertificatePath `
            -ExpectedDnsName $PortalDnsName
        $ikeExtEvidence = Release-WindowsIkev2Ports
        Assert-WindowsIkev2PortsStillReleased
        $verified = @(Get-VerifiedRules)
        Write-ResultFile `
            -Success $true `
            -Rules $verified `
            -HostsEntry $hostsEntry `
            -PortalTlsTrust $portalTlsTrust `
            -ManagementIp $ManagementDeviceIp `
            -IkeExt $ikeExtEvidence
    }
    catch {
        Write-ResultFile `
            -Success $false `
            -ManagementIp $ManagementDeviceIp `
            -ErrorMessage $_.Exception.Message
        throw
    }
}

$result = [ordered]@{
    kind = 'secure-transmission.local-demo-host-firewall.v1'
    verified_at_utc = [DateTime]::UtcNow.ToString('o')
    rules = $verified
    hosts_entry = $hostsEntry
    hosts_file_pin_skipped = [bool]$SkipHostsFilePin
    name_resolution_mode = $HostNameResolutionMode
    portal_dns_name = $PortalDnsName
    hosts_override_check = $HostsOverrideCheck
    portal_tls_trust = $portalTlsTrust
    management_device_ip = $ManagementDeviceIp
    integrated_ike_configured = [bool]$ConfigureIntegratedIke
    windows_ikeext = $ikeExtEvidence
}
$result | ConvertTo-Json -Depth 8
