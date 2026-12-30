using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SecureTransmission.Client.Tunnel;

public enum WfpRuleAddressFamily
{
    Ipv4,
    Ipv6,
}

public enum WfpRuleAction
{
    Permit,
    Block,
}

public enum WfpRuleLayer
{
    OutboundTransport,
    AleAuthConnect,
}

public enum WfpConditionKind
{
    Loopback,
    IpProtocol,
    LocalPort,
    RemotePort,
    RemoteAddress,
    RemoteNetwork,
    InterfaceIndex,
    ApplicationPath,
}

public sealed record WfpCompiledCondition(
    WfpConditionKind Kind,
    ulong NumericValue,
    IPAddress? Address,
    string? ApplicationPath = null);

public sealed record WfpCompiledRule(
    string RuleId,
    WfpRuleAddressFamily AddressFamily,
    WfpRuleAction Action,
    ulong Weight,
    IReadOnlyList<WfpCompiledCondition> Conditions,
    WfpRuleLayer Layer = WfpRuleLayer.OutboundTransport);

/// <summary>
/// Converts a signed, service-owned network policy into a closed WFP rule set.
/// Every transport permit has positive address/protocol/port or interface
/// conditions and each address family ends with an unconditional hard block.
/// External endpoint exceptions are additionally guarded at ALE connect by
/// exact application IDs with a lower-priority all-process block.
/// </summary>
public static class WfpKillSwitchRuleCompiler
{
    private const byte Tcp = 6;
    private const byte Udp = 17;
    private const byte IcmpV6 = 58;
    private const ulong LoopbackWeight = 65_000;
    private const ulong ApprovedDnsWeight = 64_000;
    private const ulong DnsBlockWeight = 63_000;
    private const ulong TunnelWeight = 62_000;
    private const ulong ExternalEndpointWeight = 61_000;
    private const ulong ProtectedNetworkBlockWeight = 60_000;
    private const ulong EncryptedDnsAndQuicBlockWeight = 59_000;
    private const ulong BootstrapNetworkWeight = 35_000;
    private const ulong FallbackBlockWeight = 1;
    private const ulong AleApplicationPermitWeight = 65_000;
    private const ulong AleAllProcessBlockWeight = 64_000;
    private const int MaximumGatewayEndpoints = 16;
    private const int MaximumControlEndpointsPerRole = 8;
    private const int MaximumControlEndpointDeclarations = 56;
    private const int MaximumBootstrapDnsServers = 4;
    private const int MaximumProtectedNetworks = 64;
    private const int MaximumDnsServers = 8;
    private const int MaximumApplicationPathsPerRole = 16;
    private const int MaximumApplicationPathLength = 32_767;
    private static readonly byte[] DnsProtocols = [Udp, Tcp];
    private static readonly (byte Protocol, ushort Port, string Name)[] EncryptedDnsAndQuicTransports =
    [
        (Tcp, 443, "doh-https"),
        (Udp, 443, "doh-quic"),
        (Tcp, 853, "dot"),
        (Udp, 853, "doq"),
        (Tcp, 8853, "dot-alt"),
        (Udp, 8853, "doq-alt"),
    ];
    private static readonly ushort[] NeighborDiscoveryTypes = [133, 135, 136];
    private static readonly ControlEndpointRole[] RequiredControlRoles =
        Enum.GetValues<ControlEndpointRole>();
    private static readonly KillSwitchApplicationRole[] RequiredApplicationRoles =
    [
        KillSwitchApplicationRole.ClientService,
        KillSwitchApplicationRole.TunnelTransport,
        KillSwitchApplicationRole.OidcInteractiveBrowser,
    ];
    private static readonly ControlEndpointRole[] PreEnrollmentControlRoles =
    [
        ControlEndpointRole.PolicyControlPlane,
        ControlEndpointRole.OidcInteractiveBrowser,
        ControlEndpointRole.DeviceEnrollment,
        ControlEndpointRole.CertificateTrust,
    ];
    private static readonly KillSwitchApplicationRole[]
        PreEnrollmentApplicationRoles =
    [
        KillSwitchApplicationRole.ClientService,
        KillSwitchApplicationRole.OidcInteractiveBrowser,
    ];
    private static readonly Regex GatewayIdPattern =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static IReadOnlyList<WfpCompiledRule> Compile(FailClosedNetworkPolicy policy)
    {
        var parsed = ValidateAndParse(policy);
        var rules = new List<WfpCompiledRule>();

        CompileAddressFamily(
            rules,
            WfpRuleAddressFamily.Ipv4,
            parsed.Gateways,
            parsed.ControlEndpoints,
            parsed.BootstrapDnsServers,
            parsed.ProtectedNetworks,
            parsed.DnsServers,
            parsed.ApplicationPaths,
            policy);
        CompileAddressFamily(
            rules,
            WfpRuleAddressFamily.Ipv6,
            parsed.Gateways,
            parsed.ControlEndpoints,
            parsed.BootstrapDnsServers,
            parsed.ProtectedNetworks,
            parsed.DnsServers,
            parsed.ApplicationPaths,
            policy);

        return rules.AsReadOnly();
    }

    public static void Validate(FailClosedNetworkPolicy policy)
    {
        _ = ValidateAndParse(policy);
    }

    public static IReadOnlyList<WfpCompiledRule> CompilePreEnrollment(
        PreEnrollmentNetworkPolicy policy)
    {
        var parsed = ValidateAndParsePreEnrollment(policy);
        var rules = new List<WfpCompiledRule>();
        CompilePreEnrollmentAddressFamily(
            rules,
            WfpRuleAddressFamily.Ipv4,
            parsed.ControlEndpoints,
            parsed.BootstrapDnsServers,
            parsed.ApplicationPaths);
        CompilePreEnrollmentAddressFamily(
            rules,
            WfpRuleAddressFamily.Ipv6,
            parsed.ControlEndpoints,
            parsed.BootstrapDnsServers,
            parsed.ApplicationPaths);
        return rules.AsReadOnly();
    }

    public static void ValidatePreEnrollment(PreEnrollmentNetworkPolicy policy) =>
        _ = ValidateAndParsePreEnrollment(policy);

    private static ParsedPreEnrollmentPolicy ValidateAndParsePreEnrollment(
        PreEnrollmentNetworkPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(policy.ControlEndpoints);
        ArgumentNullException.ThrowIfNull(policy.BootstrapDnsEndpoints);
        ArgumentNullException.ThrowIfNull(policy.ApplicationPaths);
        if (policy.PolicyGeneration < 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(policy),
                "A positive pre-enrollment policy generation is required.");
        }

        if (policy.ControlEndpoints.Count is < 1 or > MaximumControlEndpointDeclarations ||
            policy.BootstrapDnsEndpoints.Count is < 1 or > MaximumBootstrapDnsServers)
        {
            throw new ArgumentException(
                "The pre-enrollment endpoint inventory is outside its bounds.",
                nameof(policy));
        }

        var controlEndpoints = policy.ControlEndpoints
            .Select(ParseControlEndpoint)
            .ToArray();
        if (controlEndpoints.Distinct().Count() != controlEndpoints.Length ||
            controlEndpoints.Any(endpoint =>
                !PreEnrollmentControlRoles.Contains(endpoint.Role)))
        {
            throw new ArgumentException(
                "The pre-enrollment control endpoint inventory is invalid.",
                nameof(policy));
        }

        foreach (var role in PreEnrollmentControlRoles)
        {
            var count = controlEndpoints.Count(endpoint => endpoint.Role == role);
            if (count is < 1 or > MaximumControlEndpointsPerRole)
            {
                throw new ArgumentException(
                    $"Pre-enrollment endpoint role {role} requires between one and {MaximumControlEndpointsPerRole} exact endpoints.",
                    nameof(policy));
            }
        }

        var bootstrapDnsServers = policy.BootstrapDnsEndpoints
            .Select(ParseBootstrapDnsAddress)
            .ToArray();
        if (bootstrapDnsServers.Distinct(IPAddressComparer.Instance).Count() !=
            bootstrapDnsServers.Length)
        {
            throw new ArgumentException(
                "Duplicate pre-enrollment bootstrap DNS addresses are not allowed.",
                nameof(policy));
        }

        var applicationPaths = policy.ApplicationPaths
            .Select(ParseApplicationPath)
            .ToArray();
        if (applicationPaths.Any(application =>
                !PreEnrollmentApplicationRoles.Contains(application.Role)))
        {
            throw new ArgumentException(
                "The pre-enrollment application inventory contains a tunnel-capable role.",
                nameof(policy));
        }

        foreach (var role in PreEnrollmentApplicationRoles)
        {
            var rolePaths = applicationPaths
                .Where(application => application.Role == role)
                .Select(application => application.ExecutablePath)
                .ToArray();
            if (rolePaths.Length is < 1 or > MaximumApplicationPathsPerRole ||
                rolePaths.Distinct(StringComparer.OrdinalIgnoreCase).Count() !=
                    rolePaths.Length)
            {
                throw new ArgumentException(
                    $"Pre-enrollment application role {role} has an invalid executable inventory.",
                    nameof(policy));
            }
        }

        if (applicationPaths
            .GroupBy(
                application => application.ExecutablePath,
                StringComparer.OrdinalIgnoreCase)
            .Any(group => group.Select(application => application.Role)
                .Distinct().Skip(1).Any()))
        {
            throw new ArgumentException(
                "Each pre-enrollment executable path must have exactly one role.",
                nameof(policy));
        }

        return new ParsedPreEnrollmentPolicy(
            controlEndpoints,
            bootstrapDnsServers,
            applicationPaths);
    }

    private static ParsedPolicy ValidateAndParse(FailClosedNetworkPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(policy.TunnelGatewayEndpoints);
        ArgumentNullException.ThrowIfNull(policy.ControlEndpoints);
        ArgumentNullException.ThrowIfNull(policy.BootstrapDnsEndpoints);
        ArgumentNullException.ThrowIfNull(policy.ApplicationPaths);
        ArgumentNullException.ThrowIfNull(policy.ProtectedNetworks);
        ArgumentNullException.ThrowIfNull(policy.ProtectedDnsServers);
        if (policy.PolicyGeneration < 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(policy),
                "A positive policy generation is required.");
        }

        if (policy.TunnelGatewayEndpoints.Count is < 1 or > MaximumGatewayEndpoints)
        {
            throw new ArgumentException(
                $"Between one and {MaximumGatewayEndpoints} tunnel gateway endpoints are required.",
                nameof(policy));
        }

        if (policy.ControlEndpoints.Count is < 1 or > MaximumControlEndpointDeclarations)
        {
            throw new ArgumentException(
                $"Between one and {MaximumControlEndpointDeclarations} role-separated control endpoints are required.",
                nameof(policy));
        }

        if (policy.BootstrapDnsEndpoints.Count is < 1 or > MaximumBootstrapDnsServers)
        {
            throw new ArgumentException(
                $"Between one and {MaximumBootstrapDnsServers} exact bootstrap DNS servers are required.",
                nameof(policy));
        }

        if (policy.ProtectedNetworks.Count is < 1 or > MaximumProtectedNetworks)
        {
            throw new ArgumentException(
                $"Between one and {MaximumProtectedNetworks} protected networks are required.",
                nameof(policy));
        }

        if (policy.ProtectedDnsServers.Count > MaximumDnsServers ||
            (policy.ProtectedResolverEstablished && policy.ProtectedDnsServers.Count == 0) ||
            (!policy.ProtectedResolverEstablished && policy.ProtectedDnsServers.Count != 0))
        {
            throw new ArgumentException(
                "Approved DNS addresses must be empty until the protected resolver is established and non-empty afterwards.",
                nameof(policy));
        }

        var gateways = policy.TunnelGatewayEndpoints
            .SelectMany(ParseGateway)
            .ToArray();
        if (gateways.Distinct().Count() != gateways.Length)
        {
            throw new ArgumentException(
                "Duplicate tunnel gateway endpoints are not allowed.",
                nameof(policy));
        }

        if (gateways
            .GroupBy(gateway => new PhysicalEndpoint(
                gateway.Address,
                gateway.Port,
                gateway.Protocol))
            .Any(group => group
                .Select(gateway => gateway.GatewayId)
                .Distinct(StringComparer.Ordinal)
                .Count() != 1))
        {
            throw new ArgumentException(
                "One physical tunnel endpoint must not be assigned to multiple gateway IDs.",
                nameof(policy));
        }

        var controlEndpoints = policy.ControlEndpoints
            .Select(ParseControlEndpoint)
            .ToArray();
        if (controlEndpoints.Distinct().Count() != controlEndpoints.Length)
        {
            throw new ArgumentException(
                "Duplicate endpoint declarations for the same control role are not allowed.",
                nameof(policy));
        }

        foreach (var role in RequiredControlRoles)
        {
            var count = controlEndpoints.Count(endpoint => endpoint.Role == role);
            if (count is < 1 or > MaximumControlEndpointsPerRole)
            {
                throw new ArgumentException(
                    $"Control endpoint role {role} requires between one and {MaximumControlEndpointsPerRole} exact endpoints.",
                    nameof(policy));
            }
        }

        if (gateways.Any(gateway =>
                gateway.Protocol == Tcp &&
                controlEndpoints.Any(control =>
                    control.Port == gateway.Port &&
                    control.Address.Equals(gateway.Address))))
        {
            throw new ArgumentException(
                "A TCP tunnel gateway must not share its physical address and port with a control or trust endpoint.",
                nameof(policy));
        }

        var bootstrapDnsServers = policy.BootstrapDnsEndpoints
            .Select(ParseBootstrapDnsAddress)
            .ToArray();
        if (bootstrapDnsServers
                .Distinct(IPAddressComparer.Instance)
                .Count() != bootstrapDnsServers.Length)
        {
            throw new ArgumentException(
                "Duplicate bootstrap DNS addresses are not allowed.",
                nameof(policy));
        }

        var applicationPaths = policy.ApplicationPaths
            .Select(ParseApplicationPath)
            .ToArray();
        foreach (var role in RequiredApplicationRoles)
        {
            var rolePaths = applicationPaths
                .Where(application => application.Role == role)
                .Select(application => application.ExecutablePath)
                .ToArray();
            if (rolePaths.Length is < 1 or > MaximumApplicationPathsPerRole)
            {
                throw new ArgumentException(
                    $"Application role {role} requires between one and {MaximumApplicationPathsPerRole} exact executable paths.",
                    nameof(policy));
            }

            if (rolePaths.Distinct(StringComparer.OrdinalIgnoreCase).Count() !=
                rolePaths.Length)
            {
                throw new ArgumentException(
                    $"Application role {role} contains duplicate executable paths.",
                    nameof(policy));
            }
        }

        var pathsWithMultipleRoles = applicationPaths
            .GroupBy(
                application => application.ExecutablePath,
                StringComparer.OrdinalIgnoreCase)
            .Where(group =>
                group.Select(application => application.Role)
                    .Distinct()
                    .Skip(1)
                    .Any())
            .ToArray();
        if (pathsWithMultipleRoles.Length != 0)
        {
            throw new ArgumentException(
                "Each WFP application executable path must be assigned to exactly one network role.",
                nameof(policy));
        }

        var protectedNetworks = policy.ProtectedNetworks
            .Select(ParseProtectedNetwork)
            .ToArray();
        if (protectedNetworks.Distinct().Count() != protectedNetworks.Length)
        {
            throw new ArgumentException(
                "Duplicate protected networks are not allowed.",
                nameof(policy));
        }

        for (var left = 0; left < protectedNetworks.Length; left++)
        {
            for (var right = left + 1; right < protectedNetworks.Length; right++)
            {
                if (protectedNetworks[left].Overlaps(protectedNetworks[right]))
                {
                    throw new ArgumentException(
                        "Protected networks must be canonical and non-overlapping.",
                        nameof(policy));
                }
            }
        }

        var dnsServers = policy.ProtectedDnsServers
            .Select(ParseApprovedAddress)
            .ToArray();
        if (dnsServers.Distinct(IPAddressComparer.Instance).Count() != dnsServers.Length)
        {
            throw new ArgumentException(
                "Duplicate approved DNS addresses are not allowed.",
                nameof(policy));
        }

        return new ParsedPolicy(
            gateways,
            controlEndpoints,
            bootstrapDnsServers,
            protectedNetworks,
            dnsServers,
            applicationPaths);
    }

    private static void CompilePreEnrollmentAddressFamily(
        List<WfpCompiledRule> rules,
        WfpRuleAddressFamily family,
        IReadOnlyList<ParsedControlEndpoint> controlEndpoints,
        IReadOnlyList<IPAddress> bootstrapDnsServers,
        IReadOnlyList<ParsedApplicationPath> applicationPaths)
    {
        var familyName = family == WfpRuleAddressFamily.Ipv4 ? "v4" : "v6";
        rules.Add(Permit(
            $"pre-enrollment-permit-loopback-{familyName}",
            family,
            LoopbackWeight,
            Numeric(WfpConditionKind.Loopback, 1)));

        foreach (var address in bootstrapDnsServers.Where(
                     address => IsFamily(address, family)))
        {
            foreach (var protocol in DnsProtocols)
            {
                rules.Add(Permit(
                    $"pre-enrollment-permit-dns-{familyName}-{SanitizeAddress(address)}-{protocol}",
                    family,
                    ApprovedDnsWeight,
                    Address(address),
                    Numeric(WfpConditionKind.IpProtocol, protocol),
                    Numeric(WfpConditionKind.RemotePort, 53)));
            }
        }

        foreach (var protocol in DnsProtocols)
        {
            rules.Add(Block(
                $"pre-enrollment-block-unapproved-dns-{familyName}-{protocol}",
                family,
                DnsBlockWeight,
                Numeric(WfpConditionKind.IpProtocol, protocol),
                Numeric(WfpConditionKind.RemotePort, 53)));
        }

        foreach (var transport in EncryptedDnsAndQuicTransports)
        {
            rules.Add(Block(
                $"pre-enrollment-block-encrypted-dns-quic-{familyName}-{transport.Name}-{transport.Protocol}-{transport.Port}",
                family,
                EncryptedDnsAndQuicBlockWeight,
                Numeric(WfpConditionKind.IpProtocol, transport.Protocol),
                Numeric(WfpConditionKind.RemotePort, transport.Port)));
        }

        foreach (var endpoint in controlEndpoints.Where(
                     endpoint => IsFamily(endpoint.Address, family)))
        {
            rules.Add(Permit(
                $"pre-enrollment-permit-control-{RoleSlug(endpoint.Role)}-{familyName}-{SanitizeAddress(endpoint.Address)}-{endpoint.Port}",
                family,
                ExternalEndpointWeight,
                Address(endpoint.Address),
                Numeric(WfpConditionKind.IpProtocol, Tcp),
                Numeric(WfpConditionKind.RemotePort, endpoint.Port)));
        }

        if (family == WfpRuleAddressFamily.Ipv4)
        {
            rules.Add(Permit(
                "pre-enrollment-permit-dhcp-v4",
                family,
                BootstrapNetworkWeight,
                Numeric(WfpConditionKind.IpProtocol, Udp),
                Numeric(WfpConditionKind.LocalPort, 68),
                Numeric(WfpConditionKind.RemotePort, 67)));
        }
        else
        {
            rules.Add(Permit(
                "pre-enrollment-permit-dhcp-v6",
                family,
                BootstrapNetworkWeight,
                Numeric(WfpConditionKind.IpProtocol, Udp),
                Numeric(WfpConditionKind.LocalPort, 546),
                Numeric(WfpConditionKind.RemotePort, 547)));
            foreach (var neighborDiscoveryType in NeighborDiscoveryTypes)
            {
                rules.Add(Permit(
                    $"pre-enrollment-permit-ndp-v6-{neighborDiscoveryType}",
                    family,
                    BootstrapNetworkWeight,
                    Numeric(WfpConditionKind.IpProtocol, IcmpV6),
                    Numeric(WfpConditionKind.LocalPort, neighborDiscoveryType)));
            }
        }

        rules.Add(Block(
            $"pre-enrollment-block-all-{familyName}",
            family,
            FallbackBlockWeight));

        CompileAleEndpointGuards(
            rules,
            family,
            [],
            controlEndpoints,
            bootstrapDnsServers,
            [],
            applicationPaths,
            protectedResolverEstablished: false);
    }

    private static void CompileAddressFamily(
        List<WfpCompiledRule> rules,
        WfpRuleAddressFamily family,
        IReadOnlyList<ParsedGatewayEndpoint> gateways,
        IReadOnlyList<ParsedControlEndpoint> controlEndpoints,
        IReadOnlyList<IPAddress> bootstrapDnsServers,
        IReadOnlyList<ParsedNetwork> protectedNetworks,
        IReadOnlyList<IPAddress> dnsServers,
        IReadOnlyList<ParsedApplicationPath> applicationPaths,
        FailClosedNetworkPolicy policy)
    {
        var familyName = family == WfpRuleAddressFamily.Ipv4 ? "v4" : "v6";
        rules.Add(Permit(
            $"permit-loopback-{familyName}",
            family,
            LoopbackWeight,
            Numeric(WfpConditionKind.Loopback, 1)));

        if (policy.ProtectedResolverEstablished)
        {
            if (policy.TunnelInterfaceIndex != 0)
            {
                foreach (var address in dnsServers.Where(address => IsFamily(address, family)))
                {
                    foreach (var protocol in DnsProtocols)
                    {
                        rules.Add(Permit(
                            $"permit-dns-{familyName}-{SanitizeAddress(address)}-{protocol}",
                            family,
                            ApprovedDnsWeight,
                            Address(address),
                            Numeric(WfpConditionKind.IpProtocol, protocol),
                            Numeric(WfpConditionKind.RemotePort, 53),
                            Numeric(
                                WfpConditionKind.InterfaceIndex,
                                policy.TunnelInterfaceIndex)));
                    }
                }
            }
        }
        else
        {
            foreach (var address in bootstrapDnsServers.Where(
                         address => IsFamily(address, family)))
            {
                foreach (var protocol in DnsProtocols)
                {
                    rules.Add(Permit(
                        $"permit-bootstrap-dns-{familyName}-{SanitizeAddress(address)}-{protocol}",
                        family,
                        ApprovedDnsWeight,
                        Address(address),
                        Numeric(WfpConditionKind.IpProtocol, protocol),
                        Numeric(WfpConditionKind.RemotePort, 53)));
                }
            }
        }

        foreach (var protocol in DnsProtocols)
        {
            rules.Add(Block(
                $"block-unapproved-dns-{familyName}-{protocol}",
                family,
                DnsBlockWeight,
                Numeric(WfpConditionKind.IpProtocol, protocol),
                Numeric(WfpConditionKind.RemotePort, 53)));
        }

        foreach (var transport in EncryptedDnsAndQuicTransports)
        {
            rules.Add(Block(
                $"block-unapproved-encrypted-dns-quic-{familyName}-{transport.Name}-{transport.Protocol}-{transport.Port}",
                family,
                EncryptedDnsAndQuicBlockWeight,
                Numeric(WfpConditionKind.IpProtocol, transport.Protocol),
                Numeric(WfpConditionKind.RemotePort, transport.Port)));
        }

        if (policy.TunnelInterfaceIndex != 0)
        {
            rules.Add(Permit(
                $"permit-tunnel-interface-{familyName}",
                family,
                TunnelWeight,
                Numeric(
                    WfpConditionKind.InterfaceIndex,
                    policy.TunnelInterfaceIndex)));
        }

        foreach (var gateway in gateways.Where(endpoint => IsFamily(endpoint.Address, family)))
        {
            rules.Add(Permit(
                $"permit-gateway-{SanitizeIdentifier(gateway.GatewayId)}-{familyName}-{SanitizeAddress(gateway.Address)}-{gateway.Port}-{gateway.Protocol}",
                family,
                ExternalEndpointWeight,
                Address(gateway.Address),
                Numeric(WfpConditionKind.IpProtocol, gateway.Protocol),
                Numeric(WfpConditionKind.RemotePort, gateway.Port)));
        }

        foreach (var endpoint in controlEndpoints.Where(
                     endpoint => IsFamily(endpoint.Address, family)))
        {
            rules.Add(Permit(
                $"permit-control-{RoleSlug(endpoint.Role)}-{familyName}-{SanitizeAddress(endpoint.Address)}-{endpoint.Port}",
                family,
                ExternalEndpointWeight,
                Address(endpoint.Address),
                Numeric(WfpConditionKind.IpProtocol, Tcp),
                Numeric(WfpConditionKind.RemotePort, endpoint.Port)));
        }

        foreach (var network in protectedNetworks.Where(
                     network => IsFamily(network.NetworkAddress, family)))
        {
            rules.Add(Block(
                $"block-protected-{familyName}-{SanitizeAddress(network.NetworkAddress)}-p{network.PrefixLength}",
                family,
                ProtectedNetworkBlockWeight,
                Network(network)));
        }

        if (family == WfpRuleAddressFamily.Ipv4)
        {
            rules.Add(Permit(
                "permit-dhcp-v4",
                family,
                BootstrapNetworkWeight,
                Numeric(WfpConditionKind.IpProtocol, Udp),
                Numeric(WfpConditionKind.LocalPort, 68),
                Numeric(WfpConditionKind.RemotePort, 67)));
        }
        else
        {
            rules.Add(Permit(
                "permit-dhcp-v6",
                family,
                BootstrapNetworkWeight,
                Numeric(WfpConditionKind.IpProtocol, Udp),
                Numeric(WfpConditionKind.LocalPort, 546),
                Numeric(WfpConditionKind.RemotePort, 547)));

            foreach (var neighborDiscoveryType in NeighborDiscoveryTypes)
            {
                rules.Add(Permit(
                    $"permit-ndp-v6-{neighborDiscoveryType}",
                    family,
                    BootstrapNetworkWeight,
                    Numeric(WfpConditionKind.IpProtocol, IcmpV6),
                    Numeric(WfpConditionKind.LocalPort, neighborDiscoveryType)));
            }
        }

        rules.Add(Block(
            $"block-all-{familyName}",
            family,
            FallbackBlockWeight));

        CompileAleEndpointGuards(
            rules,
            family,
            gateways,
            controlEndpoints,
            bootstrapDnsServers,
            dnsServers,
            applicationPaths,
            policy.ProtectedResolverEstablished);
    }

    private static void CompileAleEndpointGuards(
        List<WfpCompiledRule> rules,
        WfpRuleAddressFamily family,
        IReadOnlyList<ParsedGatewayEndpoint> gateways,
        IReadOnlyList<ParsedControlEndpoint> controlEndpoints,
        IReadOnlyList<IPAddress> bootstrapDnsServers,
        IReadOnlyList<IPAddress> dnsServers,
        IReadOnlyList<ParsedApplicationPath> applicationPaths,
        bool protectedResolverEstablished)
    {
        var endpoints = new Dictionary<PhysicalEndpoint, HashSet<KillSwitchApplicationRole>>();
        foreach (var endpoint in controlEndpoints.Where(
                     endpoint => IsFamily(endpoint.Address, family)))
        {
            AddAleEndpoint(
                endpoints,
                new PhysicalEndpoint(endpoint.Address, endpoint.Port, Tcp),
                endpoint.Role switch
                {
                    ControlEndpointRole.OidcInteractiveBrowser =>
                        KillSwitchApplicationRole.OidcInteractiveBrowser,
                    ControlEndpointRole.TunnelAdmission =>
                        KillSwitchApplicationRole.TunnelTransport,
                    _ => KillSwitchApplicationRole.ClientService,
                });
        }

        var familyName = family == WfpRuleAddressFamily.Ipv4 ? "v4" : "v6";
        foreach (var pair in endpoints
                     .OrderBy(pair => pair.Key.Address.ToString(), StringComparer.Ordinal)
                     .ThenBy(pair => pair.Key.Port)
                     .ThenBy(pair => pair.Key.Protocol))
        {
            var endpoint = pair.Key;
            if (pair.Value.Contains(
                    KillSwitchApplicationRole.OidcInteractiveBrowser))
            {
                // Windows chooses the commissioned system browser at runtime.
                // The transport rules still constrain it to this exact tuple.
                continue;
            }

            var endpointId =
                $"{familyName}-{SanitizeAddress(endpoint.Address)}-{endpoint.Port}-{endpoint.Protocol}";
            var approvedPaths = applicationPaths
                .Where(application => pair.Value.Contains(application.Role))
                .OrderBy(application => application.Role)
                .ThenBy(application => application.ExecutablePath, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            foreach (var application in approvedPaths)
            {
                rules.Add(Permit(
                    $"permit-app-{endpointId}-{ApplicationRoleSlug(application.Role)}-{ApplicationPathToken(application.ExecutablePath)}",
                    family,
                    AleApplicationPermitWeight,
                    WfpRuleLayer.AleAuthConnect,
                    Address(endpoint.Address),
                    Numeric(WfpConditionKind.IpProtocol, endpoint.Protocol),
                    Numeric(WfpConditionKind.RemotePort, endpoint.Port),
                    Application(application.ExecutablePath)));
            }

            rules.Add(Block(
                $"block-all-processes-{endpointId}",
                family,
                AleAllProcessBlockWeight,
                WfpRuleLayer.AleAuthConnect,
                Address(endpoint.Address),
                Numeric(WfpConditionKind.IpProtocol, endpoint.Protocol),
                Numeric(WfpConditionKind.RemotePort, endpoint.Port)));
        }
    }

    private static void AddAleEndpoint(
        IDictionary<PhysicalEndpoint, HashSet<KillSwitchApplicationRole>> endpoints,
        PhysicalEndpoint endpoint,
        KillSwitchApplicationRole applicationRole)
    {
        if (!endpoints.TryGetValue(endpoint, out var roles))
        {
            roles = [];
            endpoints.Add(endpoint, roles);
        }

        roles.Add(applicationRole);
    }

    private static WfpCompiledRule Permit(
        string ruleId,
        WfpRuleAddressFamily family,
        ulong weight,
        params WfpCompiledCondition[] conditions)
    {
        if (conditions.Length == 0)
        {
            throw new InvalidOperationException("A WFP permit rule must never be unconditional.");
        }

        return new WfpCompiledRule(ruleId, family, WfpRuleAction.Permit, weight, conditions);
    }

    private static WfpCompiledRule Permit(
        string ruleId,
        WfpRuleAddressFamily family,
        ulong weight,
        WfpRuleLayer layer,
        params WfpCompiledCondition[] conditions)
    {
        if (conditions.Length == 0)
        {
            throw new InvalidOperationException("A WFP permit rule must never be unconditional.");
        }

        return new WfpCompiledRule(
            ruleId,
            family,
            WfpRuleAction.Permit,
            weight,
            conditions,
            layer);
    }

    private static WfpCompiledRule Block(
        string ruleId,
        WfpRuleAddressFamily family,
        ulong weight,
        params WfpCompiledCondition[] conditions) =>
        new(ruleId, family, WfpRuleAction.Block, weight, conditions);

    private static WfpCompiledRule Block(
        string ruleId,
        WfpRuleAddressFamily family,
        ulong weight,
        WfpRuleLayer layer,
        params WfpCompiledCondition[] conditions) =>
        new(ruleId, family, WfpRuleAction.Block, weight, conditions, layer);

    private static WfpCompiledCondition Numeric(WfpConditionKind kind, ulong value) =>
        new(kind, value, null);

    private static WfpCompiledCondition Address(IPAddress address) =>
        new(WfpConditionKind.RemoteAddress, 0, address);

    private static WfpCompiledCondition Network(ParsedNetwork network) =>
        new(
            WfpConditionKind.RemoteNetwork,
            checked((ulong)network.PrefixLength),
            network.NetworkAddress);

    private static WfpCompiledCondition Application(string executablePath) =>
        new(WfpConditionKind.ApplicationPath, 0, null, executablePath);

    private static IReadOnlyList<ParsedGatewayEndpoint> ParseGateway(TunnelGatewayEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (endpoint.GatewayId is null ||
            !GatewayIdPattern.IsMatch(endpoint.GatewayId))
        {
            throw new ArgumentException(
                "The tunnel gateway ID is missing or invalid.");
        }

        var address = ParseEndpointAddress(endpoint.Address, "tunnel gateway");
        if (endpoint.Protocol == TunnelTransportProtocol.Ikev2)
        {
            if (endpoint.Port != 500)
            {
                throw new ArgumentException(
                    "IKEv2 tunnel gateway endpoints must use UDP port 500; NAT traversal UDP port 4500 is added automatically.");
            }

            return
            [
                new ParsedGatewayEndpoint(
                    endpoint.GatewayId,
                    address,
                    500,
                    Udp),
                new ParsedGatewayEndpoint(
                    endpoint.GatewayId,
                    address,
                    4500,
                    Udp),
            ];
        }

        if (endpoint.Port == 0 || endpoint.Port == 53)
        {
            throw new ArgumentException(
                "Tunnel gateway ports must be nonzero and must not use DNS port 53.");
        }

        var protocol = endpoint.Protocol switch
        {
            TunnelTransportProtocol.Tcp => Tcp,
            TunnelTransportProtocol.Udp => Udp,
            _ => throw new ArgumentException(
                "Tunnel gateway protocols are limited to IKEv2, TCP or UDP."),
        };
        return
        [
            new ParsedGatewayEndpoint(
                endpoint.GatewayId,
                address,
                endpoint.Port,
                protocol),
        ];
    }

    private static ParsedControlEndpoint ParseControlEndpoint(ControlEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!Enum.IsDefined(endpoint.Role))
        {
            throw new ArgumentException("The control endpoint role is invalid.");
        }

        var address = ParseEndpointAddress(endpoint.Address, "control or trust");
        if (endpoint.Port == 0 || endpoint.Port == 53)
        {
            throw new ArgumentException(
                "Control and trust endpoints must use a nonzero TCP port other than DNS port 53.");
        }

        return new ParsedControlEndpoint(endpoint.Role, address, endpoint.Port);
    }

    private static IPAddress ParseEndpointAddress(string value, string purpose)
    {
        if (!IPAddress.TryParse(value, out var parsedAddress))
        {
            throw new ArgumentException(
                $"The {purpose} endpoint must use a literal IP address so the kill switch never depends on unprotected DNS.");
        }

        var address = NormalizeAddress(parsedAddress);
        ValidateUnicastAddress(address, purpose);
        return address;
    }

    private static ParsedNetwork ParseProtectedNetwork(string value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Count(character => character == '/') != 1)
        {
            throw new ArgumentException(
                "Protected networks must be canonical IP CIDR prefixes.");
        }

        var separator = value.IndexOf('/');
        if (!IPAddress.TryParse(value[..separator], out var parsedAddress) ||
            !int.TryParse(
                value.AsSpan(separator + 1),
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var prefixLength))
        {
            throw new ArgumentException(
                "Protected networks must be canonical IP CIDR prefixes.");
        }

        var address = NormalizeAddress(parsedAddress);
        ValidateUnicastAddress(address, "protected network");
        var maximumPrefix = address.AddressFamily == AddressFamily.InterNetwork
            ? 32
            : 128;
        if (prefixLength is < 1 || prefixLength > maximumPrefix)
        {
            throw new ArgumentException(
                "A protected-network prefix length is outside its address family.");
        }

        var networkAddress = ApplyPrefix(address, prefixLength);
        if (!networkAddress.Equals(address))
        {
            throw new ArgumentException(
                "Protected networks must not contain host bits.");
        }

        return new ParsedNetwork(networkAddress, prefixLength);
    }

    private static IPAddress ParseApprovedAddress(string value)
    {
        if (!IPAddress.TryParse(value, out var parsedAddress))
        {
            throw new ArgumentException("Approved DNS servers must be literal IP addresses.");
        }

        var address = NormalizeAddress(parsedAddress);
        ValidateUnicastAddress(address, "DNS");
        return address;
    }

    private static IPAddress ParseBootstrapDnsAddress(BootstrapDnsEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        return ParseEndpointAddress(endpoint.Address, "bootstrap DNS");
    }

    private static ParsedApplicationPath ParseApplicationPath(
        KillSwitchApplicationPath application)
    {
        ArgumentNullException.ThrowIfNull(application);
        if (!Enum.IsDefined(application.Role))
        {
            throw new ArgumentException("The kill-switch application role is invalid.");
        }

        var path = application.ExecutablePath;
        if (string.IsNullOrWhiteSpace(path) ||
            path.Length > MaximumApplicationPathLength ||
            path.Length < 7 ||
            !IsAsciiLetter(path[0]) ||
            path[1] != ':' ||
            path[2] != '\\' ||
            path.Contains('/') ||
            path.AsSpan(2).Contains(':') ||
            path.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0 ||
            path.Any(char.IsControl) ||
            !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Application inventory entries must be fully qualified local-drive .exe paths without wildcards, device paths, UNC paths, or alternate data streams.");
        }

        var segments = path[3..].Split('\\');
        if (segments.Any(segment =>
                segment.Length == 0 ||
                segment is "." or ".." ||
                segment.EndsWith(' ') ||
                segment.EndsWith('.')))
        {
            throw new ArgumentException(
                "Application inventory paths must be canonical and must not contain empty, dot, or Windows-trimmed path segments.");
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(path);
        }
        catch (Exception exception) when (
            exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException(
                "The application inventory contains an invalid executable path.",
                exception);
        }

        if (!Path.IsPathFullyQualified(path) ||
            !string.Equals(path, normalizedPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Application inventory paths must already be canonical fully qualified local paths.");
        }

        return new ParsedApplicationPath(application.Role, normalizedPath);
    }

    private static IPAddress NormalizeAddress(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static void ValidateUnicastAddress(IPAddress address, string purpose)
    {
        var bytes = address.GetAddressBytes();
        var invalid = IPAddress.IsLoopback(address) ||
                      address.Equals(IPAddress.Any) ||
                      address.Equals(IPAddress.IPv6Any) ||
                      address.Equals(IPAddress.Broadcast) ||
                      address.IsIPv6Multicast ||
                      address.IsIPv6LinkLocal ||
                      (address.AddressFamily == AddressFamily.InterNetworkV6 &&
                       address.ScopeId != 0) ||
                      (address.AddressFamily == AddressFamily.InterNetwork &&
                       (bytes[0] == 0 ||
                        bytes[0] >= 224 ||
                        (bytes[0] == 169 && bytes[1] == 254)));
        if (invalid)
        {
            throw new ArgumentException(
                $"The {purpose} address must be an unambiguous unicast address.");
        }
    }

    private static IPAddress ApplyPrefix(IPAddress address, int prefixLength)
    {
        var bytes = address.GetAddressBytes();
        var wholeBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;
        if (remainingBits != 0)
        {
            bytes[wholeBytes] &= checked((byte)(0xff << (8 - remainingBits)));
            wholeBytes++;
        }

        bytes.AsSpan(wholeBytes).Clear();
        return new IPAddress(bytes);
    }

    private static bool IsFamily(IPAddress address, WfpRuleAddressFamily family) =>
        (family == WfpRuleAddressFamily.Ipv4 &&
         address.AddressFamily == AddressFamily.InterNetwork) ||
        (family == WfpRuleAddressFamily.Ipv6 &&
         address.AddressFamily == AddressFamily.InterNetworkV6);

    private static string RoleSlug(ControlEndpointRole role) =>
        role switch
        {
            ControlEndpointRole.PolicyControlPlane => "policy",
            ControlEndpointRole.OidcBackChannel => "oidc-backchannel",
            ControlEndpointRole.OidcInteractiveBrowser => "oidc-browser",
            ControlEndpointRole.TunnelBroker => "broker",
            ControlEndpointRole.TunnelAdmission => "tunnel-admission",
            ControlEndpointRole.DeviceEnrollment => "enrollment",
            ControlEndpointRole.CertificateRenewal => "renewal",
            ControlEndpointRole.CertificateTrust => "trust",
            _ => throw new ArgumentOutOfRangeException(nameof(role)),
        };

    private static string ApplicationRoleSlug(KillSwitchApplicationRole role) =>
        role switch
        {
            KillSwitchApplicationRole.ClientService => "client-service",
            KillSwitchApplicationRole.TunnelTransport => "tunnel-transport",
            KillSwitchApplicationRole.DnsResolver => "dns-resolver",
            KillSwitchApplicationRole.OidcInteractiveBrowser => "oidc-browser",
            _ => throw new ArgumentOutOfRangeException(nameof(role)),
        };

    private static string ApplicationPathToken(string executablePath)
    {
        var material = Encoding.UTF8.GetBytes(executablePath.ToUpperInvariant());
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(material, digest);
        return Convert.ToHexString(digest[..16]).ToLowerInvariant();
    }

    private static string SanitizeAddress(IPAddress address) =>
        address.ToString().Replace(':', '-').Replace('.', '-');

    private static string SanitizeIdentifier(string value) =>
        value.Replace(':', '-').Replace('.', '-').Replace('_', '-');

    private static bool IsAsciiLetter(char value) =>
        value is >= 'A' and <= 'Z' or >= 'a' and <= 'z';

    private sealed record ParsedPolicy(
        IReadOnlyList<ParsedGatewayEndpoint> Gateways,
        IReadOnlyList<ParsedControlEndpoint> ControlEndpoints,
        IReadOnlyList<IPAddress> BootstrapDnsServers,
        IReadOnlyList<ParsedNetwork> ProtectedNetworks,
        IReadOnlyList<IPAddress> DnsServers,
        IReadOnlyList<ParsedApplicationPath> ApplicationPaths);

    private sealed record ParsedPreEnrollmentPolicy(
        IReadOnlyList<ParsedControlEndpoint> ControlEndpoints,
        IReadOnlyList<IPAddress> BootstrapDnsServers,
        IReadOnlyList<ParsedApplicationPath> ApplicationPaths);

    private sealed record ParsedGatewayEndpoint(
        string GatewayId,
        IPAddress Address,
        ushort Port,
        byte Protocol);

    private sealed record PhysicalEndpoint(
        IPAddress Address,
        ushort Port,
        byte Protocol);

    private sealed record ParsedControlEndpoint(
        ControlEndpointRole Role,
        IPAddress Address,
        ushort Port);

    private sealed record ParsedApplicationPath(
        KillSwitchApplicationRole Role,
        string ExecutablePath);

    private sealed record ParsedNetwork(IPAddress NetworkAddress, int PrefixLength)
    {
        public bool Overlaps(ParsedNetwork other) =>
            NetworkAddress.AddressFamily == other.NetworkAddress.AddressFamily &&
            (Contains(other.NetworkAddress) || other.Contains(NetworkAddress));

        private bool Contains(IPAddress address) =>
            ApplyPrefix(address, PrefixLength).Equals(NetworkAddress);
    }

    private sealed class IPAddressComparer : IEqualityComparer<IPAddress>
    {
        public static IPAddressComparer Instance { get; } = new();

        public bool Equals(IPAddress? x, IPAddress? y) =>
            x is not null && y is not null && x.Equals(y);

        public int GetHashCode(IPAddress obj) => obj.GetHashCode();
    }
}
