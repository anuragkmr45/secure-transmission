using SecureTransmission.Client.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Tests;

public sealed class TunnelCoordinatorTests
{
    private static readonly string ClientNonce = new('A', 43);
    private static readonly string CertificateThumbprint = new('B', 64);
    private static readonly Guid DeviceId =
        Guid.Parse("b34b71bf-f96a-4c70-9ed2-a3d99b66831d");
    private static readonly Guid ApplicationId =
        Guid.Parse("77777777-7777-4777-8777-777777777777");

    [Fact]
    public async Task Connect_AppliesWfpBeforeStartingTunnelAndDns()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(plan)),
            new RecordingDns(events));

        await coordinator.ConnectAsync(NetworkPolicy(), plan);

        Assert.Equal(
            [
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:connect",
                "wfp:apply:42",
                "wfp:inspect:42:active",
                "dns:enable",
            ],
            events);
        Assert.Equal(ClientConnectionState.Connected, coordinator.State);
    }

    [Fact]
    public async Task Connect_InactiveWfpInspectionStopsBeforeTunnelStartup()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events, verified: false),
            new RecordingTunnel(events, Evidence(plan)),
            new RecordingDns(events));

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Equal(
            [
                "wfp:apply:0",
                "wfp:inspect:0:inactive",
                "dns:disable",
                "tunnel:disconnect",
            ],
            events);
        Assert.DoesNotContain("tunnel:connect", events);
        Assert.Equal(ClientConnectionState.FaultedProtected, coordinator.State);
    }

    [Fact]
    public async Task Connect_DowngradeEvidenceTearsDownAndRemainsProtected()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        var downgraded = Evidence(plan) with { SecurityProfileId = "unapproved-profile" };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, downgraded),
            new RecordingDns(events));

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Equal(
            [
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:connect",
                "dns:disable",
                "tunnel:disconnect",
            ],
            events);
        Assert.Equal(ClientConnectionState.FaultedProtected, coordinator.State);
    }

    [Fact]
    public async Task Connect_TunnelFailureLeavesWfpApplied()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(plan), failConnect: true),
            new RecordingDns(events));

        await Assert.ThrowsAsync<IOException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Equal(
            [
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:connect",
                "dns:disable",
                "tunnel:disconnect",
            ],
            events);
        Assert.Equal(ClientConnectionState.FaultedProtected, coordinator.State);
    }

    [Fact]
    public async Task Connect_GatewayFailoverRequiresNewAssertionForSelectedGateway()
    {
        var events = new List<string>();
        var primaryPlan = ConnectionPlan();
        var secondary = new TunnelGatewayEndpoint(
            "gateway-secondary",
            "192.0.2.26",
            500,
            TunnelTransportProtocol.Ikev2);
        var policy = NetworkPolicy() with
        {
            TunnelGatewayEndpoints =
            [
                .. NetworkPolicy().TunnelGatewayEndpoints,
                secondary,
            ],
        };
        var invalidFailoverPlan = primaryPlan with
        {
            GatewayEndpoint = secondary,
            ExpectedGatewayIdentity = secondary.GatewayId,
        };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(invalidFailoverPlan)),
            new RecordingDns(events));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            coordinator.ConnectAsync(policy, invalidFailoverPlan));

        Assert.Empty(events);
    }

    [Fact]
    public async Task Connect_RejectsSelectedEndpointOutsideAppliedPolicy()
    {
        var events = new List<string>();
        var unapprovedEndpoint = new TunnelGatewayEndpoint(
            "gateway-unapproved",
            "192.0.2.99",
            500,
            TunnelTransportProtocol.Ikev2);
        var plan = new TunnelConnectionPlan(
            new BoundTunnelAssertion(
                Guid.Parse("fa4b58fc-a248-41f8-8db5-ae3230b31581"),
                ApplicationId,
                unapprovedEndpoint.GatewayId,
                ClientNonce,
                DeviceId,
                CertificateThumbprint,
                new byte[] { 4, 5, 6 }),
            unapprovedEndpoint,
            "deployment-approved-profile-v1",
            unapprovedEndpoint.GatewayId);
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(plan)),
            new RecordingDns(events));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Empty(events);
    }

    [Fact]
    public async Task Connect_RejectsMalformedAssertionBindingBeforeWfp()
    {
        var events = new List<string>();
        var validPlan = ConnectionPlan();
        var invalidNonce = validPlan with
        {
            TunnelAssertion = new BoundTunnelAssertion(
                validPlan.TunnelInstanceId,
                ApplicationId,
                validPlan.GatewayEndpoint.GatewayId,
                "not-a-canonical-nonce",
                DeviceId,
                CertificateThumbprint,
                new byte[] { 1, 2, 3 }),
        };
        var invalidThumbprint = validPlan with
        {
            TunnelAssertion = new BoundTunnelAssertion(
                validPlan.TunnelInstanceId,
                ApplicationId,
                validPlan.GatewayEndpoint.GatewayId,
                ClientNonce,
                DeviceId,
                "not-a-sha256-thumbprint",
                new byte[] { 1, 2, 3 }),
        };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(validPlan)),
            new RecordingDns(events));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), invalidNonce));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), invalidThumbprint));

        Assert.Empty(events);
        Assert.DoesNotContain(
            ClientNonce,
            validPlan.TunnelAssertion.ToString(),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Connect_RejectsSignedProtectedInfrastructureDriftBeforeWfp()
    {
        var events = new List<string>();
        var validPlan = ConnectionPlan();
        var mismatchedPlan = validPlan with
        {
            TunnelAssertion = new BoundTunnelAssertion(
                validPlan.TunnelInstanceId,
                ApplicationId,
                validPlan.GatewayEndpoint.GatewayId,
                ClientNonce,
                DeviceId,
                CertificateThumbprint,
                validPlan.TunnelAssertion.Value,
                ["10.99.0.0/24"],
                ["10.99.0.53"]),
        };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(validPlan)),
            new RecordingDns(events));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), mismatchedPlan));

        Assert.Empty(events);
    }

    [Fact]
    public async Task Connect_RejectsOversizedAssertionBeforeWfp()
    {
        var events = new List<string>();
        var validPlan = ConnectionPlan();
        var oversizedAssertion = validPlan with
        {
            TunnelAssertion = new BoundTunnelAssertion(
                validPlan.TunnelInstanceId,
                ApplicationId,
                validPlan.GatewayEndpoint.GatewayId,
                ClientNonce,
                DeviceId,
                CertificateThumbprint,
                new byte[32 * 1024 + 1]),
        };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(validPlan)),
            new RecordingDns(events));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), oversizedAssertion));

        Assert.Empty(events);
        Assert.Equal(ClientConnectionState.DisconnectedProtected, coordinator.State);
    }

    [Fact]
    public async Task Connect_AcceptsRealisticDualSignatureAssertionWireLength()
    {
        var events = new List<string>();
        var validPlan = ConnectionPlan();
        var plan = validPlan with
        {
            TunnelAssertion = new BoundTunnelAssertion(
                validPlan.TunnelInstanceId,
                ApplicationId,
                validPlan.GatewayEndpoint.GatewayId,
                ClientNonce,
                DeviceId,
                CertificateThumbprint,
                new byte[10_000],
                validPlan.TunnelAssertion.ProtectedNetworks,
                validPlan.TunnelAssertion.ProtectedDnsServers),
        };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(plan)),
            new RecordingDns(events));
        await coordinator.ConnectAsync(NetworkPolicy(), plan);
        Assert.Equal(ClientConnectionState.Connected, coordinator.State);
    }

    [Fact]
    public async Task Connect_NegotiatedEndpointMismatchTearsDownProtected()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        var wrongEndpoint = new TunnelGatewayEndpoint(
            "gateway-primary",
            "192.0.2.26",
            500,
            TunnelTransportProtocol.Ikev2);
        var evidence = Evidence(plan) with { GatewayEndpoint = wrongEndpoint };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, evidence),
            new RecordingDns(events));

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Equal(
            [
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:connect",
                "dns:disable",
                "tunnel:disconnect",
            ],
            events);
        Assert.Equal(ClientConnectionState.FaultedProtected, coordinator.State);
    }

    [Fact]
    public async Task Connect_RejectsUnknownAdditionalKeyExchange()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        var evidence = Evidence(plan) with
        {
            PrimaryKeyExchange = "X25519",
            AdditionalKeyExchange = "unknown-additional-exchange",
            TrafficCipher = "AES-256-GCM",
            ApprovedProposalMatched = true,
            DowngradeRejectionRecorded = true,
        };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, evidence),
            new RecordingDns(events));

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Equal(ClientConnectionState.FaultedProtected, coordinator.State);
        Assert.DoesNotContain("dns:enable", events);
        Assert.Contains("tunnel:disconnect", events);
    }

    [Fact]
    public async Task Disconnect_DoesNotRemoveFailClosedWfpPolicy()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, Evidence(plan)),
            new RecordingDns(events));
        await coordinator.ConnectAsync(NetworkPolicy(), plan);
        events.Clear();

        await coordinator.DisconnectAsync();

        Assert.Equal(
            [
                "dns:disable",
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:disconnect",
            ],
            events);
        Assert.Equal(ClientConnectionState.DisconnectedProtected, coordinator.State);
    }

    [Fact]
    public async Task Connect_RejectsMissingTunnelInterfaceEvidenceBeforeDnsAndRestoresBasePolicy()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        var evidence = Evidence(plan) with { InterfaceIndex = 0 };
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events),
            new RecordingTunnel(events, evidence),
            new RecordingDns(events));

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Equal(
            [
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:connect",
                "dns:disable",
                "tunnel:disconnect",
            ],
            events);
        Assert.Equal(ClientConnectionState.FaultedProtected, coordinator.State);
    }

    [Fact]
    public async Task Connect_UnverifiedTunnelInterfacePolicyRestoresBaseBeforeTunnelTeardown()
    {
        var events = new List<string>();
        var plan = ConnectionPlan();
        await using var coordinator = new TunnelCoordinator(
            new RecordingWfp(events, connectedVerified: false),
            new RecordingTunnel(events, Evidence(plan)),
            new RecordingDns(events));

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.ConnectAsync(NetworkPolicy(), plan));

        Assert.Equal(
            [
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:connect",
                "wfp:apply:42",
                "wfp:inspect:42:inactive",
                "dns:disable",
                "wfp:apply:0",
                "wfp:inspect:0:active",
                "tunnel:disconnect",
            ],
            events);
        Assert.Equal(ClientConnectionState.FaultedProtected, coordinator.State);
    }

    private static FailClosedNetworkPolicy NetworkPolicy() =>
        NetworkPolicyTestFixtures.Create(policyGeneration: 7);

    private static TunnelConnectionPlan ConnectionPlan() =>
        new(
            new BoundTunnelAssertion(
                Guid.Parse("4682ac10-5c66-47aa-936d-c2813ae60f09"),
                ApplicationId,
                "gateway-primary",
                ClientNonce,
                DeviceId,
                CertificateThumbprint,
                new byte[] { 1, 2, 3 },
                NetworkPolicy().ProtectedNetworks,
                NetworkPolicy().ProtectedDnsServers),
            NetworkPolicy().TunnelGatewayEndpoints[0],
            "deployment-approved-profile-v1",
            "gateway-primary");

    private static NegotiatedTunnelEvidence Evidence(TunnelConnectionPlan plan) =>
        new(
            plan.TunnelInstanceId,
            plan.ApplicationId,
            plan.GatewayEndpoint,
            plan.ApprovedSecurityProfileId,
            plan.ExpectedGatewayIdentity,
            42);

    private sealed class RecordingWfp(
        List<string> events,
        bool verified = true,
        bool connectedVerified = true) :
        IWfpController
    {
        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add($"wfp:apply:{policy.TunnelInterfaceIndex}");
            return Task.CompletedTask;
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            var policyVerified = policy.TunnelInterfaceIndex == 0
                ? verified
                : connectedVerified;
            events.Add(
                $"wfp:inspect:{policy.TunnelInterfaceIndex}:" +
                (policyVerified ? "active" : "inactive"));
            return Task.FromResult(
                new WfpProtectionHealth(
                    policyVerified,
                    policy.PolicyGeneration,
                    policyVerified ? [policy.PolicyGeneration] : [],
                    policyVerified ? "ok" : "wfp_policy_inventory_mismatch"));
        }
    }

    private sealed class RecordingTunnel(
        List<string> events,
        NegotiatedTunnelEvidence evidence,
        bool failConnect = false) : ITunnelDriver
    {
        public Task<NegotiatedTunnelEvidence> ConnectAsync(
            TunnelConnectionPlan plan,
            CancellationToken cancellationToken)
        {
            events.Add("tunnel:connect");
            return failConnect
                ? Task.FromException<NegotiatedTunnelEvidence>(
                    new IOException("test-only driver failure"))
                : Task.FromResult(evidence);
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            events.Add("tunnel:disconnect");
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingDns(List<string> events) : IProtectedDnsController
    {
        public Task EnableAsync(CancellationToken cancellationToken)
        {
            events.Add("dns:enable");
            return Task.CompletedTask;
        }

        public Task DisableAsync(CancellationToken cancellationToken)
        {
            events.Add("dns:disable");
            return Task.CompletedTask;
        }
    }
}
