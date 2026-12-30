using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace SecureTransmission.ComputerCollector;

internal sealed record ComputerNetworkDetails(
    string Hostname,
    string Ipv4Address,
    string MacAddress,
    string AdapterName,
    long AdapterSpeed)
{
    public string DisplayName => string.Create(
        CultureInfo.InvariantCulture,
        $"{AdapterName} — {Ipv4Address} ({MacAddress})");
}

internal static class ComputerDetailsDetector
{
    private static readonly string[] VirtualAdapterMarkers =
    [
        "bluetooth",
        "docker",
        "hyper-v",
        "loopback",
        "tap",
        "teredo",
        "tunnel",
        "virtual",
        "virtualbox",
        "vmware",
        "vpn",
        "vbox",
        "wsl",
    ];

    public static IReadOnlyList<ComputerNetworkDetails> Detect()
    {
        var hostname = Dns.GetHostName().Trim();
        if (hostname.Length is 0 or > 63)
        {
            throw new InvalidOperationException(
                "Windows did not provide a usable computer name.");
        }

        var candidates = new List<ComputerNetworkDetails>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!IsCandidatePhysicalAdapter(adapter))
            {
                continue;
            }

            IPInterfaceProperties properties;
            try
            {
                properties = adapter.GetIPProperties();
            }
            catch (NetworkInformationException)
            {
                continue;
            }

            var hasIpv4DefaultGateway = properties.GatewayAddresses.Any(
                gateway => gateway.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !gateway.Address.Equals(IPAddress.Any));
            if (!hasIpv4DefaultGateway)
            {
                continue;
            }

            var ipv4Address = properties.UnicastAddresses
                .Where(address => IsUsableIpv4Address(address.Address))
                .OrderByDescending(address => IsPrivateIpv4Address(address.Address))
                .ThenBy(address => address.Address.ToString(), StringComparer.Ordinal)
                .Select(address => address.Address.ToString())
                .FirstOrDefault();
            if (ipv4Address is null)
            {
                continue;
            }

            var macAddress = FormatMacAddress(adapter.GetPhysicalAddress());
            if (macAddress is null)
            {
                continue;
            }

            candidates.Add(new ComputerNetworkDetails(
                hostname,
                ipv4Address,
                macAddress,
                adapter.Name.Trim(),
                adapter.Speed));
        }

        return candidates
            .OrderByDescending(candidate => IsPrivateIpv4Address(
                IPAddress.Parse(candidate.Ipv4Address)))
            .ThenByDescending(candidate => candidate.AdapterSpeed)
            .ThenBy(candidate => candidate.AdapterName, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    internal static bool LooksVirtual(string name, string description)
    {
        var combined = string.Concat(name, " ", description);
        return VirtualAdapterMarkers.Any(marker =>
            combined.Contains(marker, StringComparison.OrdinalIgnoreCase));
    }

    internal static bool IsUsableIpv4Address(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var octets = address.GetAddressBytes();
        return octets[0] is not 0 and not 127 &&
            !(octets[0] == 169 && octets[1] == 254) &&
            octets[0] < 224;
    }

    private static bool IsCandidatePhysicalAdapter(NetworkInterface adapter)
    {
        if (adapter.OperationalStatus != OperationalStatus.Up ||
            LooksVirtual(adapter.Name, adapter.Description))
        {
            return false;
        }

        return adapter.NetworkInterfaceType is
            NetworkInterfaceType.Ethernet or
            NetworkInterfaceType.FastEthernetFx or
            NetworkInterfaceType.FastEthernetT or
            NetworkInterfaceType.GigabitEthernet or
            NetworkInterfaceType.Wireless80211;
    }

    private static bool IsPrivateIpv4Address(IPAddress address)
    {
        var octets = address.GetAddressBytes();
        return octets[0] == 10 ||
            (octets[0] == 172 && octets[1] is >= 16 and <= 31) ||
            (octets[0] == 192 && octets[1] == 168);
    }

    private static string? FormatMacAddress(PhysicalAddress address)
    {
        var bytes = address.GetAddressBytes();
        if (bytes.Length != 6 || bytes.All(value => value == 0) || (bytes[0] & 1) != 0)
        {
            return null;
        }

        return string.Join(":", bytes.Select(value => value.ToString("X2", CultureInfo.InvariantCulture)));
    }
}

internal static class ComputerInventoryCsv
{
    public const string Header = "hostname,ipv4_address,mac_address,label";

    public static string Create(ComputerNetworkDetails details, string label)
    {
        ArgumentNullException.ThrowIfNull(details);
        label = label.Trim();
        ValidateLabel(label);

        return string.Concat(
            Header,
            "\r\n",
            Escape(details.Hostname),
            ",",
            Escape(details.Ipv4Address),
            ",",
            Escape(details.MacAddress),
            ",",
            Escape(label),
            "\r\n");
    }

    public static void Save(string path, ComputerNetworkDetails details, string label)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        File.WriteAllText(path, Create(details, label), new UTF8Encoding(false));
    }

    internal static void ValidateLabel(string label)
    {
        if (label.Length > 100)
        {
            throw new ArgumentException("The optional label must be 100 characters or fewer.", nameof(label));
        }

        if (label.Any(character => char.IsControl(character)))
        {
            throw new ArgumentException("The optional label cannot contain control characters.", nameof(label));
        }

        if (label.Length > 0 && label[0] is '=' or '+' or '-' or '@')
        {
            throw new ArgumentException(
                "The optional label cannot begin with =, +, -, or @.",
                nameof(label));
        }
    }

    private static string Escape(string value) =>
        string.Concat('"', value.Replace("\"", "\"\"", StringComparison.Ordinal), '"');
}
