using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SecureTransmission.Client.Service;

internal sealed record DeviceInstallationBindingManifest(
    int SchemaVersion,
    string Kind,
    Guid DeviceId,
    string Hostname,
    string Ipv4Address,
    string MacAddress,
    string DigestSha256);

internal sealed record DeviceInstallationBindingInspection(
    bool IsValid,
    Guid DeviceId,
    string StatusCode);

internal sealed record DeviceNetworkIdentity(
    string Hostname,
    IReadOnlyCollection<DeviceNetworkAdapterIdentity> Adapters);

internal sealed record DeviceNetworkAdapterIdentity(
    string MacAddress,
    IReadOnlyCollection<string> Ipv4Addresses);

internal enum CommissionedNetworkAdapterStatus
{
    NotEnforced,
    Available,
    AdapterUnavailable,
    Ipv4AddressMismatch,
    BindingInvalid,
    InspectionFailed,
}

internal interface IDeviceInstallationBindingMonitor
{
    bool IsEnforced { get; }

    DeviceInstallationBindingInspection Inspect();

    CommissionedNetworkAdapterStatus InspectApprovedNetworkAdapter();
}

/// <summary>
/// Latches installation-binding enforcement at service composition time. A
/// generic package explicitly identified by the installer remains unbound for
/// the lifetime of that service process. A commissioned package remains
/// enforced even if its manifest was deleted before a service restart.
/// </summary>
internal sealed class OptionalDeviceInstallationBindingMonitor :
    IDeviceInstallationBindingMonitor
{
    private readonly string _manifestPath;
    private readonly string _expectedDeviceId;
    private readonly string? _approvedMacAddress;
    private readonly string? _approvedIpv4Address;

    public OptionalDeviceInstallationBindingMonitor(
        string manifestPath,
        Guid expectedDeviceId,
        bool allowUnboundPackage = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(manifestPath);
        if (!Path.IsPathFullyQualified(manifestPath))
        {
            throw new ArgumentException(
                "The installation-binding manifest path must be absolute.",
                nameof(manifestPath));
        }

        if (expectedDeviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "The commissioned device identifier is required.",
                nameof(expectedDeviceId));
        }

        _manifestPath = manifestPath;
        _expectedDeviceId = expectedDeviceId.ToString("D");
        IsEnforced = File.Exists(manifestPath) || !allowUnboundPackage;
        if (IsEnforced)
        {
            try
            {
                var manifest = DeviceInstallationBindingVerifier.Load(
                    manifestPath);
                if (manifest.DeviceId == expectedDeviceId)
                {
                    _approvedMacAddress = manifest.MacAddress;
                    _approvedIpv4Address = manifest.Ipv4Address;
                }
            }
            catch (Exception exception) when (
                exception is ServiceConfigurationException or IOException or
                    UnauthorizedAccessException or InvalidOperationException)
            {
                // Inspect() retains the bounded root-cause status. Until it is
                // valid, the commissioned physical-network probe fails closed.
            }
        }
    }

    public bool IsEnforced { get; }

    public DeviceInstallationBindingInspection Inspect()
    {
        if (!IsEnforced)
        {
            return new DeviceInstallationBindingInspection(
                true,
                Guid.Empty,
                "device_install_binding_not_configured");
        }

        return DeviceInstallationBindingVerifier.RequirePackageDevice(
            DeviceInstallationBindingVerifier.VerifyCurrentDevice(
                _manifestPath),
            _expectedDeviceId);
    }

    public CommissionedNetworkAdapterStatus InspectApprovedNetworkAdapter()
    {
        if (!IsEnforced)
        {
            return CommissionedNetworkAdapterStatus.NotEnforced;
        }

        if (_approvedMacAddress is null || _approvedIpv4Address is null)
        {
            return CommissionedNetworkAdapterStatus.BindingInvalid;
        }

        try
        {
            var approvedAdapters = NetworkInterface
                .GetAllNetworkInterfaces()
                .Where(adapter =>
                    adapter.NetworkInterfaceType is not (
                    NetworkInterfaceType.Loopback or
                    NetworkInterfaceType.Tunnel) &&
                    string.Equals(
                        DeviceInstallationBindingVerifier.FormatMacAddress(
                            adapter.GetPhysicalAddress()),
                        _approvedMacAddress,
                        StringComparison.Ordinal))
                .ToArray();
            var operational = approvedAdapters
                .Where(adapter =>
                    adapter.OperationalStatus == OperationalStatus.Up)
                .ToArray();
            if (operational.Length == 0)
            {
                return CommissionedNetworkAdapterStatus.AdapterUnavailable;
            }

            return operational.Any(adapter =>
                adapter.GetIPProperties().UnicastAddresses.Any(address =>
                    address.Address.AddressFamily ==
                        AddressFamily.InterNetwork &&
                    string.Equals(
                        address.Address.ToString(),
                        _approvedIpv4Address,
                        StringComparison.Ordinal)))
                ? CommissionedNetworkAdapterStatus.Available
                : CommissionedNetworkAdapterStatus.Ipv4AddressMismatch;
        }
        catch (Exception exception) when (
            exception is NetworkInformationException or SocketException or
                InvalidOperationException)
        {
            return CommissionedNetworkAdapterStatus.InspectionFailed;
        }
    }
}

internal static partial class DeviceInstallationBindingVerifier
{
    internal const string ExpectedKind =
        "secure-transmission.windows-client.device-install-binding.v1";
    private const int MaximumManifestBytes = 16 * 1024;
    private static readonly Regex MacAddressPattern = new(
        "^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Sha256Pattern = new(
        "^[a-f0-9]{64}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web)
        {
            MaxDepth = 4,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };

    public static DeviceInstallationBindingInspection VerifyCurrentDevice(
        string manifestPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new DeviceInstallationBindingInspection(
                false,
                Guid.Empty,
                "windows_required");
        }

        try
        {
            var manifest = Load(manifestPath);
            return Verify(manifest, CaptureCurrentIdentity());
        }
        catch (ServiceConfigurationException exception)
        {
            return new DeviceInstallationBindingInspection(
                false,
                Guid.Empty,
                exception.SafeCode);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                NetworkInformationException or SocketException or
                InvalidOperationException)
        {
            return new DeviceInstallationBindingInspection(
                false,
                Guid.Empty,
                "device_install_binding_inspection_failed");
        }
    }

    internal static DeviceInstallationBindingManifest Load(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path) ||
            !File.Exists(path))
        {
            throw new ServiceConfigurationException(
                "device_install_binding_manifest_invalid");
        }

        var information = new FileInfo(path);
        if (information.Length is <= 0 or > MaximumManifestBytes ||
            (information.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new ServiceConfigurationException(
                "device_install_binding_manifest_invalid");
        }

        try
        {
            var bytes = File.ReadAllBytes(path);
            using var document = JsonDocument.Parse(
                bytes,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = SerializerOptions.MaxDepth,
                });
            ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
                document.RootElement);
            var manifest =
                JsonSerializer.Deserialize<DeviceInstallationBindingManifest>(
                    bytes,
                    SerializerOptions) ??
                throw new ServiceConfigurationException(
                    "device_install_binding_manifest_invalid");
            ValidateManifest(manifest);
            return manifest;
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is JsonException or NotSupportedException or
                ArgumentException or InvalidOperationException or
                IOException or UnauthorizedAccessException)
        {
            throw new ServiceConfigurationException(
                "device_install_binding_manifest_invalid");
        }
    }

    internal static DeviceInstallationBindingInspection Verify(
        DeviceInstallationBindingManifest manifest,
        DeviceNetworkIdentity current)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(current);
        try
        {
            ValidateManifest(manifest);
        }
        catch (ServiceConfigurationException exception)
        {
            return new DeviceInstallationBindingInspection(
                false,
                Guid.Empty,
                exception.SafeCode);
        }

        if (!string.Equals(
                current.Hostname,
                manifest.Hostname,
                StringComparison.Ordinal))
        {
            return new DeviceInstallationBindingInspection(
                false,
                manifest.DeviceId,
                "device_install_hostname_mismatch");
        }

        var matchingAdapter = current.Adapters.Any(adapter =>
            string.Equals(
                adapter.MacAddress,
                manifest.MacAddress,
                StringComparison.Ordinal) &&
            adapter.Ipv4Addresses.Contains(
                manifest.Ipv4Address,
                StringComparer.Ordinal));
        return new DeviceInstallationBindingInspection(
            matchingAdapter,
            manifest.DeviceId,
            matchingAdapter
                ? "ok"
                : "device_install_network_identity_mismatch");
    }

    internal static DeviceInstallationBindingInspection RequirePackageDevice(
        DeviceInstallationBindingInspection inspection,
        string expectedDeviceIdText)
    {
        ArgumentNullException.ThrowIfNull(inspection);
        if (!inspection.IsValid)
        {
            return inspection;
        }

        if (!Guid.TryParseExact(expectedDeviceIdText, "D", out var expectedDeviceId) ||
            expectedDeviceId == Guid.Empty ||
            inspection.DeviceId != expectedDeviceId)
        {
            return inspection with
            {
                IsValid = false,
                StatusCode = "device_install_package_identity_mismatch",
            };
        }

        return inspection;
    }

    internal static string ComputeDigest(
        Guid deviceId,
        string hostname,
        string ipv4Address,
        string macAddress)
    {
        var canonical = CanonicalPayload(
            deviceId,
            hostname,
            ipv4Address,
            macAddress);
        return Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static void ValidateManifest(
        DeviceInstallationBindingManifest manifest)
    {
        if (manifest.SchemaVersion != 1 ||
            !string.Equals(
                manifest.Kind,
                ExpectedKind,
                StringComparison.Ordinal) ||
            manifest.DeviceId == Guid.Empty ||
            !IsCanonicalHostname(manifest.Hostname) ||
            !IsCanonicalIpv4(manifest.Ipv4Address) ||
            !IsCanonicalMacAddress(manifest.MacAddress) ||
            !Sha256Pattern.IsMatch(manifest.DigestSha256 ?? string.Empty) ||
            !CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(manifest.DigestSha256!),
                Convert.FromHexString(ComputeDigest(
                    manifest.DeviceId,
                    manifest.Hostname,
                    manifest.Ipv4Address,
                    manifest.MacAddress))))
        {
            throw new ServiceConfigurationException(
                "device_install_binding_manifest_invalid");
        }
    }

    private static string CanonicalPayload(
        Guid deviceId,
        string hostname,
        string ipv4Address,
        string macAddress) =>
        $"{{\"device_id\":\"{deviceId:D}\",\"hostname\":\"{hostname}\"," +
        $"\"ipv4_address\":\"{ipv4Address}\",\"mac_address\":\"{macAddress}\"}}";

    private static bool IsCanonicalHostname(string? hostname) =>
        !string.IsNullOrWhiteSpace(hostname) &&
        hostname.Length <= 253 &&
        string.Equals(
            hostname,
            hostname.ToLowerInvariant(),
            StringComparison.Ordinal) &&
        !hostname.EndsWith('.') &&
        Uri.CheckHostName(hostname) == UriHostNameType.Dns;

    private static bool IsCanonicalIpv4(string? address) =>
        IPAddress.TryParse(address, out var parsed) &&
        parsed.AddressFamily == AddressFamily.InterNetwork &&
        string.Equals(parsed.ToString(), address, StringComparison.Ordinal);

    private static bool IsCanonicalMacAddress(string? address)
    {
        if (address is null || !MacAddressPattern.IsMatch(address))
        {
            return false;
        }

        var bytes = Convert.FromHexString(address.Replace(":", string.Empty));
        return bytes.Any(value => value != 0) && (bytes[0] & 1) == 0;
    }

    private static DeviceNetworkIdentity CaptureCurrentIdentity()
    {
        var hostname = Dns.GetHostName().TrimEnd('.').ToLowerInvariant();
        if (!IsCanonicalHostname(hostname))
        {
            throw new ServiceConfigurationException(
                "device_install_hostname_invalid");
        }

        var adapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(adapter =>
                adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(adapter => new DeviceNetworkAdapterIdentity(
                FormatMacAddress(adapter.GetPhysicalAddress()),
                adapter.GetIPProperties().UnicastAddresses
                    .Select(address => address.Address)
                    .Where(address =>
                        address.AddressFamily == AddressFamily.InterNetwork)
                    .Select(address => address.ToString())
                    .Distinct(StringComparer.Ordinal)
                    .ToArray()))
            .Where(adapter =>
                IsCanonicalMacAddress(adapter.MacAddress) &&
                adapter.Ipv4Addresses.Count != 0)
            .ToArray();
        return new DeviceNetworkIdentity(hostname, adapters);
    }

    internal static string FormatMacAddress(PhysicalAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes.Length == 6
            ? string.Join(
                ":",
                bytes.Select(value =>
                    value.ToString("X2", CultureInfo.InvariantCulture)))
            : string.Empty;
    }
}
