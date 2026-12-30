using System.Net;
using SecureTransmission.ComputerCollector;

namespace SecureTransmission.Client.Tests;

public sealed class ComputerCollectorTests
{
    [Fact]
    public void Csv_uses_the_exact_import_contract_and_escapes_the_optional_label()
    {
        var details = new ComputerNetworkDetails(
            "GRIFFINDOR",
            "192.168.0.25",
            "AA:BB:CC:DD:EE:25",
            "Ethernet",
            1_000_000_000);

        var csv = ComputerInventoryCsv.Create(details, "Front desk, west");

        Assert.Equal(
            "hostname,ipv4_address,mac_address,label\r\n" +
            "\"GRIFFINDOR\",\"192.168.0.25\",\"AA:BB:CC:DD:EE:25\",\"Front desk, west\"\r\n",
            csv);
    }

    [Theory]
    [InlineData("127.0.0.1", false)]
    [InlineData("169.254.10.20", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("192.168.0.25", true)]
    [InlineData("10.10.0.4", true)]
    public void Address_filter_rejects_non_lan_ipv4_candidates(
        string address,
        bool expected)
    {
        Assert.Equal(
            expected,
            ComputerDetailsDetector.IsUsableIpv4Address(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter")]
    [InlineData("Ethernet", "TAP-Windows Adapter V9")]
    [InlineData("Wi-Fi", "VMware Virtual Ethernet Adapter")]
    public void Adapter_filter_rejects_known_virtual_interfaces(
        string name,
        string description)
    {
        Assert.True(ComputerDetailsDetector.LooksVirtual(name, description));
    }

    [Theory]
    [InlineData("=2+2")]
    [InlineData("@SUM(A1:A2)")]
    [InlineData("line\nbreak")]
    public void Csv_rejects_unsafe_labels(string label)
    {
        var details = new ComputerNetworkDetails(
            "GRIFFINDOR",
            "192.168.0.25",
            "AA:BB:CC:DD:EE:25",
            "Ethernet",
            1_000_000_000);

        Assert.Throws<ArgumentException>(() => ComputerInventoryCsv.Create(details, label));
    }
}
