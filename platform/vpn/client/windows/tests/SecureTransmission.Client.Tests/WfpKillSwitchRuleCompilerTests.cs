using System.Net;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Tests;

public sealed class WfpKillSwitchRuleCompilerTests
{
    [Fact]
    public void Compile_AleGuardsProtectOnlyServiceOwnedControlEndpoints()
    {
        var policy = Policy();
        var rules = WfpKillSwitchRuleCompiler.Compile(policy);
        var aleRules = rules
            .Where(rule => rule.Layer == WfpRuleLayer.AleAuthConnect)
            .ToArray();

        Assert.Equal(12, aleRules.Length);
        Assert.Equal(6, aleRules.Count(rule => rule.Action == WfpRuleAction.Permit));
        Assert.Equal(6, aleRules.Count(rule => rule.Action == WfpRuleAction.Block));
        Assert.DoesNotContain(aleRules, rule => rule.Conditions.Count == 0);
        Assert.All(
            rules.Where(rule => rule.Layer == WfpRuleLayer.OutboundTransport),
            rule => Assert.DoesNotContain(
                rule.Conditions,
                condition => condition.Kind == WfpConditionKind.ApplicationPath));

        var endpointGroups = aleRules.GroupBy(AleEndpointKey).ToArray();
        Assert.Equal(6, endpointGroups.Length);
        Assert.All(
            endpointGroups,
            group =>
            {
                var block = Assert.Single(
                    group,
                    rule => rule.Action == WfpRuleAction.Block);
                Assert.Equal(64_000UL, block.Weight);
                Assert.Equal(3, block.Conditions.Count);
                Assert.DoesNotContain(
                    block.Conditions,
                    condition => condition.Kind == WfpConditionKind.ApplicationPath);

                var permits = group
                    .Where(rule => rule.Action == WfpRuleAction.Permit)
                    .ToArray();
                Assert.NotEmpty(permits);
                Assert.All(
                    permits,
                    permit =>
                    {
                        Assert.Equal(65_000UL, permit.Weight);
                        Assert.True(permit.Weight > block.Weight);
                        Assert.Equal(4, permit.Conditions.Count);
                        var application = Assert.Single(
                            permit.Conditions,
                            condition =>
                                condition.Kind == WfpConditionKind.ApplicationPath);
                        var expectedRole = HasNumericCondition(
                            permit,
                            WfpConditionKind.RemotePort,
                            9445)
                                ? KillSwitchApplicationRole.TunnelTransport
                                : KillSwitchApplicationRole.ClientService;
                        Assert.Equal(
                            ApplicationPath(policy, expectedRole),
                            application.ApplicationPath,
                            ignoreCase: true);
                    });
            });

        Assert.DoesNotContain(
            aleRules,
            rule => HasAddressCondition(rule, IPAddress.Parse("192.0.2.25")));
        Assert.DoesNotContain(
            aleRules,
            rule => HasAddressCondition(rule, IPAddress.Parse("192.0.2.53")));
        Assert.DoesNotContain(
            aleRules,
            rule => HasAddressCondition(rule, IPAddress.Parse("198.51.100.20")));
    }

    [Fact]
    public void Compile_DnsAndNativeIkeEndpointsDoNotUseExecutableAleGuards()
    {
        var bootstrapRules = WfpKillSwitchRuleCompiler.Compile(Policy())
            .Where(rule => rule.Layer == WfpRuleLayer.AleAuthConnect)
            .ToArray();
        Assert.DoesNotContain(
            bootstrapRules,
            rule => HasAddressCondition(rule, IPAddress.Parse("192.0.2.53")));
        Assert.DoesNotContain(
            bootstrapRules,
            rule => HasAddressCondition(rule, IPAddress.Parse("192.0.2.25")));

        var protectedPolicy = Policy() with
        {
            ProtectedResolverEstablished = true,
            ProtectedDnsServers = ["10.40.0.53", "2001:db8:40::53"],
        };
        var protectedRules = WfpKillSwitchRuleCompiler.Compile(protectedPolicy)
            .Where(rule => rule.Layer == WfpRuleLayer.AleAuthConnect)
            .ToArray();

        Assert.DoesNotContain(
            protectedRules,
            rule => HasAddressCondition(rule, IPAddress.Parse("192.0.2.53")));
        Assert.DoesNotContain(
            protectedRules,
            rule => HasAddressCondition(rule, IPAddress.Parse("10.40.0.53")));
    }

    [Fact]
    public void Compile_ClosedResolverProducesOnlyNarrowPermitsAndTwoFallbackBlocks()
    {
        var rules = WfpKillSwitchRuleCompiler.Compile(Policy());

        Assert.All(
            rules.Where(rule => rule.Action == WfpRuleAction.Permit),
            rule => Assert.NotEmpty(rule.Conditions));
        Assert.Equal(
            2,
            rules.Count(rule =>
                rule.Action == WfpRuleAction.Block &&
                rule.Conditions.Count == 0));
        Assert.DoesNotContain(
            rules,
            rule =>
                rule.Action == WfpRuleAction.Permit &&
                rule.RuleId.StartsWith("permit-dns-", StringComparison.Ordinal));
        Assert.Equal(
            4,
            rules.Count(rule =>
                rule.Action == WfpRuleAction.Block &&
                rule.RuleId.StartsWith("block-unapproved-dns-", StringComparison.Ordinal)));
        Assert.Equal(
            4,
            rules.Count(rule =>
                rule.Action == WfpRuleAction.Permit &&
                rule.RuleId.StartsWith("permit-bootstrap-dns-", StringComparison.Ordinal)));
        Assert.Equal(
            0,
            rules.Count(rule =>
                rule.Action == WfpRuleAction.Permit &&
                rule.RuleId.StartsWith(
                    "permit-tunnel-interface-",
                    StringComparison.Ordinal)));
        Assert.DoesNotContain(
            rules,
            rule => rule.Conditions.Any(
                condition => condition.Kind == WfpConditionKind.InterfaceIndex));
        Assert.Contains(
            rules,
            rule =>
                rule.RuleId == "permit-gateway-gateway-primary-v4-192-0-2-25-500-17" &&
                HasAddressCondition(rule, IPAddress.Parse("192.0.2.25")) &&
                HasNumericCondition(rule, WfpConditionKind.IpProtocol, 17) &&
                HasNumericCondition(rule, WfpConditionKind.RemotePort, 500));
        Assert.Contains(
            rules,
            rule =>
                rule.RuleId == "permit-gateway-gateway-primary-v4-192-0-2-25-4500-17" &&
                HasAddressCondition(rule, IPAddress.Parse("192.0.2.25")) &&
                HasNumericCondition(rule, WfpConditionKind.IpProtocol, 17) &&
                HasNumericCondition(rule, WfpConditionKind.RemotePort, 4500));
        Assert.Equal(
            8,
            rules.Count(rule =>
                rule.RuleId.StartsWith("permit-control-", StringComparison.Ordinal)));
        Assert.Equal(
            2,
            rules.Count(rule =>
                rule.RuleId.StartsWith("block-protected-", StringComparison.Ordinal)));
        Assert.Contains(rules, rule => rule.RuleId == "permit-dhcp-v4");
        Assert.Contains(rules, rule => rule.RuleId == "permit-dhcp-v6");
        Assert.Equal(
            3,
            rules.Count(rule => rule.RuleId.StartsWith("permit-ndp-v6-", StringComparison.Ordinal)));
    }

    [Fact]
    public void Compile_BootstrapDnsUsesOnlyExactResolversUntilProtectedDnsExists()
    {
        var bootstrapRules = WfpKillSwitchRuleCompiler.Compile(Policy())
            .Where(rule =>
                rule.RuleId.StartsWith("permit-bootstrap-dns-", StringComparison.Ordinal))
            .ToArray();

        Assert.Equal(4, bootstrapRules.Length);
        Assert.All(
            bootstrapRules,
            rule =>
            {
                Assert.Equal(WfpRuleAction.Permit, rule.Action);
                Assert.Equal(64_000UL, rule.Weight);
                Assert.Equal(3, rule.Conditions.Count);
                Assert.Single(
                    rule.Conditions,
                    condition => condition.Kind == WfpConditionKind.RemoteAddress);
                Assert.Contains(
                    rule.Conditions,
                    condition =>
                        condition.Kind == WfpConditionKind.IpProtocol &&
                        condition.NumericValue is 6 or 17);
                Assert.True(HasNumericCondition(rule, WfpConditionKind.RemotePort, 53));
                Assert.DoesNotContain(
                    rule.Conditions,
                    condition => condition.Kind == WfpConditionKind.InterfaceIndex);
            });

        var protectedPolicy = Policy() with
        {
            ProtectedResolverEstablished = true,
            ProtectedDnsServers = ["10.40.0.53"],
        };
        Assert.DoesNotContain(
            WfpKillSwitchRuleCompiler.Compile(protectedPolicy),
            rule => rule.RuleId.StartsWith(
                "permit-bootstrap-dns-",
                StringComparison.Ordinal));
    }

    [Fact]
    public void Compile_ControlAndTrustRolesRemainSeparateAndUseExactTcpTuples()
    {
        var rules = WfpKillSwitchRuleCompiler.Compile(Policy());
        var controlRules = rules
            .Where(rule => rule.RuleId.StartsWith("permit-control-", StringComparison.Ordinal))
            .ToArray();

        Assert.Equal(8, controlRules.Length);
        Assert.All(
            controlRules,
            rule =>
            {
                Assert.Equal(WfpRuleAction.Permit, rule.Action);
                Assert.Equal(61_000UL, rule.Weight);
                Assert.Equal(3, rule.Conditions.Count);
                Assert.Single(
                    rule.Conditions,
                    condition => condition.Kind == WfpConditionKind.RemoteAddress);
                Assert.True(HasNumericCondition(rule, WfpConditionKind.IpProtocol, 6));
                Assert.Single(
                    rule.Conditions,
                    condition => condition.Kind == WfpConditionKind.RemotePort);
                Assert.DoesNotContain(
                    rule.Conditions,
                    condition =>
                        condition.Kind is WfpConditionKind.RemoteNetwork or
                            WfpConditionKind.InterfaceIndex);
            });

        var expectedRoleSlugs = new[]
        {
            "policy",
            "oidc-backchannel",
            "oidc-browser",
            "broker",
            "tunnel-admission",
            "enrollment",
            "renewal",
            "trust",
        };
        Assert.All(
            expectedRoleSlugs,
            slug => Assert.Single(
                controlRules,
                rule => rule.RuleId.StartsWith(
                    $"permit-control-{slug}-",
                    StringComparison.Ordinal)));
        Assert.Equal(
            2,
            controlRules.Count(rule =>
                HasAddressCondition(rule, IPAddress.Parse("198.51.100.20")) &&
                HasNumericCondition(rule, WfpConditionKind.RemotePort, 443)));
        Assert.Single(
            controlRules,
            rule =>
                rule.RuleId.StartsWith(
                    "permit-control-tunnel-admission-",
                    StringComparison.Ordinal) &&
                HasAddressCondition(rule, IPAddress.Parse("198.51.100.30")) &&
                HasNumericCondition(rule, WfpConditionKind.RemotePort, 9445));
    }

    [Fact]
    public void Compile_ProtectedNetworksBlockPhysicalPathsButPermitTunnelAndExactExceptions()
    {
        const uint tunnelInterfaceIndex = 42;
        var rules = WfpKillSwitchRuleCompiler.Compile(
            Policy() with { TunnelInterfaceIndex = tunnelInterfaceIndex });
        var protectedBlocks = rules
            .Where(rule => rule.RuleId.StartsWith("block-protected-", StringComparison.Ordinal))
            .ToArray();

        Assert.Equal(2, protectedBlocks.Length);
        Assert.All(
            protectedBlocks,
            rule =>
            {
                Assert.Equal(WfpRuleAction.Block, rule.Action);
                Assert.Equal(60_000UL, rule.Weight);
                Assert.Single(rule.Conditions);
                Assert.Equal(WfpConditionKind.RemoteNetwork, rule.Conditions[0].Kind);
            });
        Assert.Contains(
            protectedBlocks,
            rule =>
                rule.AddressFamily == WfpRuleAddressFamily.Ipv4 &&
                HasNetworkCondition(rule, IPAddress.Parse("10.40.0.0"), 16));
        Assert.Contains(
            protectedBlocks,
            rule =>
                rule.AddressFamily == WfpRuleAddressFamily.Ipv6 &&
                HasNetworkCondition(rule, IPAddress.Parse("2001:db8:40::"), 48));
        Assert.All(
            rules.Where(rule =>
                rule.RuleId.StartsWith(
                    "permit-tunnel-interface-",
                    StringComparison.Ordinal)),
            rule =>
            {
                Assert.True(rule.Weight > protectedBlocks[0].Weight);
                Assert.True(HasNumericCondition(
                    rule,
                    WfpConditionKind.InterfaceIndex,
                    tunnelInterfaceIndex));
            });
        Assert.All(
            rules.Where(rule =>
                rule.RuleId.StartsWith("permit-control-", StringComparison.Ordinal) ||
                rule.RuleId.StartsWith("permit-gateway-", StringComparison.Ordinal)),
            rule => Assert.True(rule.Weight > protectedBlocks[0].Weight));
    }

    [Fact]
    public void Compile_EstablishedResolverAllowsOnlyExactDnsThroughTunnel()
    {
        var policy = Policy() with
        {
            TunnelInterfaceIndex = 42,
            ProtectedResolverEstablished = true,
            ProtectedDnsServers = ["10.40.0.53", "2001:db8:40::53"],
        };

        var rules = WfpKillSwitchRuleCompiler.Compile(policy);
        var dnsPermits = rules
            .Where(rule =>
                rule.Action == WfpRuleAction.Permit &&
                rule.RuleId.StartsWith("permit-dns-", StringComparison.Ordinal))
            .ToArray();

        Assert.Equal(4, dnsPermits.Length);
        Assert.All(
            dnsPermits,
            rule =>
            {
                Assert.Equal(64_000UL, rule.Weight);
                Assert.True(HasNumericCondition(
                    rule,
                    WfpConditionKind.InterfaceIndex,
                    policy.TunnelInterfaceIndex));
                Assert.True(HasNumericCondition(rule, WfpConditionKind.RemotePort, 53));
                Assert.Contains(
                    rule.Conditions,
                    condition =>
                        condition.Kind == WfpConditionKind.IpProtocol &&
                        condition.NumericValue is 6 or 17);
                Assert.Contains(
                    rule.Conditions,
                    condition =>
                        condition.Kind == WfpConditionKind.RemoteAddress &&
                        condition.Address is not null);
            });
        Assert.All(
            rules.Where(rule =>
                rule.RuleId.StartsWith("block-unapproved-dns-", StringComparison.Ordinal)),
            rule => Assert.Equal(63_000UL, rule.Weight));
        Assert.All(
            rules.Where(rule =>
                rule.RuleId.StartsWith(
                    "permit-tunnel-interface-",
                    StringComparison.Ordinal)),
            rule => Assert.Equal(62_000UL, rule.Weight));
    }

    [Fact]
    public void Compile_EstablishedResolverWithoutTunnelInterfaceRemainsDnsFailClosed()
    {
        var policy = Policy() with
        {
            ProtectedResolverEstablished = true,
            ProtectedDnsServers = ["10.40.0.53", "2001:db8:40::53"],
            TunnelInterfaceIndex = 0,
        };

        var rules = WfpKillSwitchRuleCompiler.Compile(policy);

        Assert.DoesNotContain(
            rules,
            rule => rule.RuleId.StartsWith("permit-dns-", StringComparison.Ordinal));
        Assert.DoesNotContain(
            rules,
            rule => rule.RuleId.StartsWith(
                "permit-bootstrap-dns-",
                StringComparison.Ordinal));
        Assert.DoesNotContain(
            rules,
            rule => rule.RuleId.StartsWith(
                "permit-tunnel-interface-",
                StringComparison.Ordinal));
    }

    [Fact]
    public void Compile_BlocksUnapprovedEncryptedDnsAndQuicBelowExactPermits()
    {
        var rules = WfpKillSwitchRuleCompiler.Compile(
            Policy() with { TunnelInterfaceIndex = 42 });
        var encryptedDnsBlocks = rules
            .Where(rule => rule.RuleId.StartsWith(
                "block-unapproved-encrypted-dns-quic-",
                StringComparison.Ordinal))
            .ToArray();

        Assert.Equal(12, encryptedDnsBlocks.Length);
        Assert.All(
            encryptedDnsBlocks,
            rule =>
            {
                Assert.Equal(WfpRuleAction.Block, rule.Action);
                Assert.Equal(59_000UL, rule.Weight);
                Assert.Equal(2, rule.Conditions.Count);
                Assert.Contains(
                    rule.Conditions,
                    condition =>
                        condition.Kind == WfpConditionKind.IpProtocol &&
                        condition.NumericValue is 6 or 17);
                Assert.Contains(
                    rule.Conditions,
                    condition =>
                        condition.Kind == WfpConditionKind.RemotePort &&
                        condition.NumericValue is 443 or 853 or 8853);
            });

        Assert.All(
            new[]
            {
                (Protocol: 6UL, Port: 443UL),
                (Protocol: 17UL, Port: 443UL),
                (Protocol: 6UL, Port: 853UL),
                (Protocol: 17UL, Port: 853UL),
                (Protocol: 6UL, Port: 8853UL),
                (Protocol: 17UL, Port: 8853UL),
            },
            transport =>
            {
                Assert.Contains(
                    encryptedDnsBlocks,
                    rule =>
                        rule.AddressFamily == WfpRuleAddressFamily.Ipv4 &&
                        HasNumericCondition(rule, WfpConditionKind.IpProtocol, transport.Protocol) &&
                        HasNumericCondition(rule, WfpConditionKind.RemotePort, transport.Port));
                Assert.Contains(
                    encryptedDnsBlocks,
                    rule =>
                        rule.AddressFamily == WfpRuleAddressFamily.Ipv6 &&
                        HasNumericCondition(rule, WfpConditionKind.IpProtocol, transport.Protocol) &&
                        HasNumericCondition(rule, WfpConditionKind.RemotePort, transport.Port));
            });

        Assert.All(
            rules.Where(rule =>
                rule.RuleId.StartsWith("permit-gateway-", StringComparison.Ordinal) ||
                rule.RuleId.StartsWith("permit-control-", StringComparison.Ordinal) ||
                rule.RuleId.StartsWith(
                    "permit-tunnel-interface-",
                    StringComparison.Ordinal)),
            rule => Assert.True(rule.Weight > encryptedDnsBlocks[0].Weight));
        Assert.All(
            rules.Where(rule =>
                rule.RuleId.StartsWith("permit-dhcp-", StringComparison.Ordinal) ||
                rule.RuleId.StartsWith("permit-ndp-", StringComparison.Ordinal) ||
                (rule.Layer == WfpRuleLayer.OutboundTransport &&
                    rule.RuleId.StartsWith("block-all-", StringComparison.Ordinal))),
            rule => Assert.True(rule.Weight < encryptedDnsBlocks[0].Weight));
    }

    [Theory]
    [InlineData("gateway.example")]
    [InlineData("0.0.0.0")]
    [InlineData("0.0.0.1")]
    [InlineData("224.0.0.1")]
    [InlineData("240.0.0.1")]
    [InlineData("169.254.20.1")]
    [InlineData("::")]
    [InlineData("fe80::1")]
    [InlineData("ff02::1")]
    [InlineData("2001:db8::1%4")]
    public void Validate_RejectsAmbiguousOrNonLiteralGateway(string address)
    {
        var policy = Policy() with
        {
            TunnelGatewayEndpoints =
            [
                new TunnelGatewayEndpoint(
                    "gateway-primary",
                    address,
                    443,
                    TunnelTransportProtocol.Udp),
            ],
        };

        Assert.Throws<ArgumentException>(() => WfpKillSwitchRuleCompiler.Validate(policy));
    }

    [Fact]
    public void Validate_RequiresEveryControlAndTrustRole()
    {
        var missingBrowser = Policy() with
        {
            ControlEndpoints = NetworkPolicyTestFixtures.ControlEndpoints()
                .Where(endpoint =>
                    endpoint.Role != ControlEndpointRole.OidcInteractiveBrowser)
                .ToArray(),
        };
        var invalidRole = Policy() with
        {
            ControlEndpoints =
            [
                .. NetworkPolicyTestFixtures.ControlEndpoints(),
                new ControlEndpoint(
                    (ControlEndpointRole)100,
                    "198.51.100.99",
                    443),
            ],
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(missingBrowser));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(invalidRole));
    }

    [Fact]
    public void Validate_RejectsNonliteralAndDnsPortControlEndpoints()
    {
        var nonliteral = ReplaceControlRole(
            ControlEndpointRole.TunnelBroker,
            new(
                ControlEndpointRole.TunnelBroker,
                "broker.example.test",
                443));
        var dnsPort = ReplaceControlRole(
            ControlEndpointRole.CertificateTrust,
            new(
                ControlEndpointRole.CertificateTrust,
                "198.51.100.50",
                53));

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(nonliteral));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(dnsPort));
    }

    [Fact]
    public void Validate_RejectsMissingDuplicateOrNonliteralBootstrapDns()
    {
        var missing = Policy() with { BootstrapDnsEndpoints = [] };
        var duplicate = Policy() with
        {
            BootstrapDnsEndpoints =
            [
                new BootstrapDnsEndpoint("192.0.2.53"),
                new BootstrapDnsEndpoint("192.0.2.53"),
            ],
        };
        var nonliteral = Policy() with
        {
            BootstrapDnsEndpoints =
            [
                new BootstrapDnsEndpoint("resolver.example.test"),
            ],
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(missing));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(duplicate));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(nonliteral));
    }

    [Fact]
    public void Validate_RejectsDuplicateRoleEndpointAndTcpGatewayCollision()
    {
        var controls = NetworkPolicyTestFixtures.ControlEndpoints();
        var duplicate = Policy() with
        {
            ControlEndpoints = [.. controls, controls[0]],
        };
        var sharedTcpTuple = Policy() with
        {
            TunnelGatewayEndpoints =
            [
                new TunnelGatewayEndpoint(
                    "gateway-primary",
                    "198.51.100.10",
                    443,
                    TunnelTransportProtocol.Tcp),
            ],
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(duplicate));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(sharedTcpTuple));
    }

    [Fact]
    public void Validate_RejectsInvalidGatewayIdAndSharedTupleAcrossGatewayIds()
    {
        var invalidId = Policy() with
        {
            TunnelGatewayEndpoints =
            [
                new TunnelGatewayEndpoint(
                    "invalid gateway id",
                    "192.0.2.25",
                    443,
                    TunnelTransportProtocol.Udp),
            ],
        };
        var sharedTuple = Policy() with
        {
            TunnelGatewayEndpoints =
            [
                new TunnelGatewayEndpoint(
                    "gateway-primary",
                    "192.0.2.25",
                    443,
                    TunnelTransportProtocol.Udp),
                new TunnelGatewayEndpoint(
                    "gateway-secondary",
                    "192.0.2.25",
                    443,
                    TunnelTransportProtocol.Udp),
            ],
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(invalidId));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(sharedTuple));
    }

    [Theory]
    [InlineData("10.40.1.1/16")]
    [InlineData("10.40.0.0/33")]
    [InlineData("0.0.0.0/0")]
    [InlineData("10.40.0.0")]
    [InlineData("fe80::/64")]
    public void Validate_RejectsInvalidOrNoncanonicalProtectedNetwork(string network)
    {
        var policy = Policy() with { ProtectedNetworks = [network] };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(policy));
    }

    [Fact]
    public void Validate_RejectsOverlappingProtectedNetworks()
    {
        var policy = Policy() with
        {
            ProtectedNetworks = ["10.40.0.0/16", "10.40.1.0/24"],
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(policy));
    }

    [Fact]
    public void Validate_RejectsDuplicateGatewayAndDnsPortButAcceptsUnknownInterface()
    {
        var duplicate = Policy() with
        {
            TunnelGatewayEndpoints =
            [
                new TunnelGatewayEndpoint(
                    "gateway-primary",
                    "192.0.2.25",
                    443,
                    TunnelTransportProtocol.Udp),
                new TunnelGatewayEndpoint(
                    "gateway-primary",
                    "192.0.2.25",
                    443,
                    TunnelTransportProtocol.Udp),
            ],
        };
        var dnsPort = Policy() with
        {
            TunnelGatewayEndpoints =
            [
                new TunnelGatewayEndpoint(
                    "gateway-primary",
                    "192.0.2.25",
                    53,
                    TunnelTransportProtocol.Udp),
            ],
        };
        var noInterface = Policy() with { TunnelInterfaceIndex = 0 };

        Assert.Throws<ArgumentException>(() => WfpKillSwitchRuleCompiler.Validate(duplicate));
        Assert.Throws<ArgumentException>(() => WfpKillSwitchRuleCompiler.Validate(dnsPort));
        WfpKillSwitchRuleCompiler.Validate(noInterface);
    }

    [Fact]
    public void Validate_RequiresEveryApplicationRoleAndRejectsCaseInsensitiveDuplicates()
    {
        var missing = Policy() with
        {
            ApplicationPaths = NetworkPolicyTestFixtures.ApplicationPaths()
                .Where(application =>
                    application.Role != KillSwitchApplicationRole.TunnelTransport)
                .ToArray(),
        };
        var duplicate = Policy() with
        {
            ApplicationPaths =
            [
                .. NetworkPolicyTestFixtures.ApplicationPaths(),
                new(
                    KillSwitchApplicationRole.ClientService,
                    @"c:\program files\secure transmission\SECURETRANSMISSION.VPNCLIENT.SERVICE.EXE"),
            ],
        };
        var invalidRole = Policy() with
        {
            ApplicationPaths =
            [
                .. NetworkPolicyTestFixtures.ApplicationPaths(),
                new(
                    (KillSwitchApplicationRole)100,
                    @"C:\Program Files\Secure Transmission\unknown.exe"),
            ],
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(missing));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(duplicate));
        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(invalidRole));
    }

    [Fact]
    public void Validate_RejectsOneExecutableAssignedToMultipleNetworkRoles()
    {
        var reusedClientServicePath = Policy() with
        {
            ApplicationPaths = NetworkPolicyTestFixtures.ApplicationPaths()
                .Select(application =>
                    application.Role == KillSwitchApplicationRole.OidcInteractiveBrowser
                        ? application with
                        {
                            ExecutablePath =
                                @"c:\program files\secure transmission\SecureTransmission.VpnClient.Service.exe",
                        }
                        : application)
                .ToArray(),
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(reusedClientServicePath));
        Assert.Contains(
            "exactly one network role",
            exception.Message,
            StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("openvpn.exe")]
    [InlineData(@"\\server\share\openvpn.exe")]
    [InlineData(@"\\?\C:\Program Files\Secure Transmission\openvpn.exe")]
    [InlineData(@"C:/Program Files/Secure Transmission/openvpn.exe")]
    [InlineData(@"C:\Program Files\Secure Transmission\openvpn.exe:stream")]
    [InlineData(@"C:\Program Files\Secure Transmission\open*.exe")]
    [InlineData(@"C:\Program Files\Secure Transmission\openvpn.dll")]
    [InlineData(@"C:\Program Files\Secure Transmission\..\openvpn.exe")]
    [InlineData(@"C:\Program Files\Secure Transmission.\openvpn.exe")]
    public void Validate_RejectsNoncanonicalOrNonlocalApplicationPath(string path)
    {
        var policy = Policy() with
        {
            ApplicationPaths = NetworkPolicyTestFixtures.ApplicationPaths()
                .Select(application =>
                    application.Role == KillSwitchApplicationRole.TunnelTransport
                        ? application with { ExecutablePath = path }
                        : application)
                .ToArray(),
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.Validate(policy));
    }

    private static FailClosedNetworkPolicy Policy() =>
        NetworkPolicyTestFixtures.Create();

    private static FailClosedNetworkPolicy ReplaceControlRole(
        ControlEndpointRole role,
        ControlEndpoint replacement) =>
        Policy() with
        {
            ControlEndpoints = NetworkPolicyTestFixtures.ControlEndpoints()
                .Select(endpoint => endpoint.Role == role ? replacement : endpoint)
                .ToArray(),
        };

    private static bool HasNumericCondition(
        WfpCompiledRule rule,
        WfpConditionKind kind,
        ulong value) =>
        rule.Conditions.Any(condition =>
            condition.Kind == kind &&
            condition.NumericValue == value);

    private static bool HasAddressCondition(WfpCompiledRule rule, IPAddress address) =>
        rule.Conditions.Any(condition =>
            condition.Kind == WfpConditionKind.RemoteAddress &&
            Equals(condition.Address, address));

    private static bool HasNetworkCondition(
        WfpCompiledRule rule,
        IPAddress address,
        ulong prefixLength) =>
        rule.Conditions.Any(condition =>
            condition.Kind == WfpConditionKind.RemoteNetwork &&
            condition.NumericValue == prefixLength &&
            Equals(condition.Address, address));

    private static string AleEndpointKey(WfpCompiledRule rule)
    {
        var address = Assert.Single(
            rule.Conditions,
            condition => condition.Kind == WfpConditionKind.RemoteAddress);
        var protocol = Assert.Single(
            rule.Conditions,
            condition => condition.Kind == WfpConditionKind.IpProtocol);
        var port = Assert.Single(
            rule.Conditions,
            condition => condition.Kind == WfpConditionKind.RemotePort);
        return $"{rule.AddressFamily}|{address.Address}|{protocol.NumericValue}|{port.NumericValue}";
    }

    private static string ApplicationPath(
        FailClosedNetworkPolicy policy,
        KillSwitchApplicationRole role) =>
        policy.ApplicationPaths.Single(application => application.Role == role).ExecutablePath;

    private static string ApplicationPath(WfpCompiledRule rule) =>
        Assert.Single(
            rule.Conditions,
            condition => condition.Kind == WfpConditionKind.ApplicationPath)
        .ApplicationPath!;
}
