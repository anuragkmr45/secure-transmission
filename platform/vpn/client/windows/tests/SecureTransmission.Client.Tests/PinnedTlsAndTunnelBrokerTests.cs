using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Tests;

public sealed class PinnedTlsAndTunnelBrokerTests : IDisposable
{
    private static readonly Guid DeviceId =
        Guid.Parse("e9d42715-e009-4bd8-af8d-21839f301857");
    private static readonly Guid ApplicationId =
        Guid.Parse("77777777-7777-4777-8777-777777777777");
    private static readonly Guid TunnelInstanceId =
        Guid.Parse("f194dd8a-339d-4973-86af-a97864a1a3f8");
    private static readonly Guid AssertionId =
        Guid.Parse("480148d5-007a-4b07-ae20-a9b4d3366684");
    private const string GatewayId = "gateway-primary";
    private const string CertificateThumbprint =
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    private static readonly string MachineKeyName =
        $"SecureTransmission.Device.{DeviceId:N}.A1B2C3D4E5F60708";
    private static readonly string TestIkeIdentity =
        $"st-{DeviceId:N}-{new string('a', 26)}";
    private const string SessionCookie =
        "st_session_0123456789ABCDEF0123456789abcDEF01234567890";
    private const string CsrfToken =
        "0123456789ABCDEF0123456789abcDEF01234567890";
    private static readonly string[] ProtectedNetworks = ["10.80.0.0/24"];
    private static readonly string[] ProtectedDnsServers = ["10.80.0.53"];
    private static readonly byte[] OversizedBody = new byte[1025];
    private static readonly string[] AuthenticationMethods = ["pwd", "totp"];
    private static readonly string[] EndpointSecurityProfiles =
    [
        "ikev2-classical-p384-aes256gcm-sha384-v1",
        "ikev2-hybrid-mlkem768-aes256gcm-sha384-v1",
    ];
    private readonly TestCertificateChain _certificates =
        TestCertificateChain.Create("broker.example.test");

    [Fact]
    public async Task PinnedTlsPolicy_AcceptsOnlyExactPinnedNameAndRoot()
    {
        await using var revocationServer = new LocalCertificateRevocationListServer();
        using var certificates = TestCertificateChain.Create(
            "broker.example.test",
            revocationServer.Uri);
        revocationServer.SetResponse(certificates.CertificateRevocationList!);
        var policy = certificates.CreatePolicy(X509RevocationMode.Online);
        using var validRequest =
            new HttpRequestMessage(HttpMethod.Get, "https://broker.example.test/api/v1/");
        using var wrongHostRequest =
            new HttpRequestMessage(HttpMethod.Get, "https://other.example.test/api/v1/");

        Assert.True(policy.ValidateServerCertificate(
            validRequest,
            certificates.Leaf,
            suppliedChain: null,
            SslPolicyErrors.None));
        Assert.False(policy.ValidateServerCertificate(
            wrongHostRequest,
            certificates.Leaf,
            suppliedChain: null,
            SslPolicyErrors.None));
        Assert.False(policy.ValidateServerCertificate(
            validRequest,
            certificates.Leaf,
            suppliedChain: null,
            SslPolicyErrors.RemoteCertificateNameMismatch));
    }

    [Fact]
    public void PinnedTlsPolicy_AcceptsLocalPinnedRootWithoutRevocationEndpointWhenNoCheck()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var policy = certificates.CreatePolicy(X509RevocationMode.NoCheck);
        using var validRequest =
            new HttpRequestMessage(HttpMethod.Get, "https://broker.example.test/api/v1/");

        Assert.True(policy.ValidateServerCertificate(
            validRequest,
            certificates.Leaf,
            suppliedChain: null,
            SslPolicyErrors.None));
    }

    [Fact]
    public void PinnedHttpHandler_DisablesAmbientNetworkFeaturesUsesTls13OnlyAndKeyHandleCertificate()
    {
        using var handler = PinnedHttpClientFactory.CreateHandler(
            _certificates.CreatePolicy(),
            _certificates.Leaf);

        Assert.False(handler.AllowAutoRedirect);
        Assert.Equal(DecompressionMethods.None, handler.AutomaticDecompression);
        Assert.True(handler.CheckCertificateRevocationList);
        Assert.Equal(ClientCertificateOption.Manual, handler.ClientCertificateOptions);
        Assert.False(handler.UseCookies);
        Assert.False(handler.UseDefaultCredentials);
        Assert.False(handler.UseProxy);
        Assert.False(handler.PreAuthenticate);
        Assert.Equal(SslProtocols.Tls13, handler.SslProtocols);
        Assert.Equal(4, handler.MaxConnectionsPerServer);
        Assert.Same(
            _certificates.Leaf,
            Assert.Single(handler.ClientCertificates.Cast<X509Certificate2>()));
    }

    [Fact]
    public void PinnedHttpHandler_DisablesRevocationOnlyForExplicitNoCheckPolicy()
    {
        using var strictHandler = PinnedHttpClientFactory.CreateHandler(
            _certificates.CreatePolicy(X509RevocationMode.Offline));
        using var localHandler = PinnedHttpClientFactory.CreateHandler(
            _certificates.CreatePolicy(X509RevocationMode.NoCheck));

        Assert.True(strictHandler.CheckCertificateRevocationList);
        Assert.False(localHandler.CheckCertificateRevocationList);
    }

    [Fact]
    public void PinnedHttpClient_RequiresExactHttp2WithoutProtocolFallback()
    {
        using var client = PinnedHttpClientFactory.CreateClient(
            _certificates.CreatePolicy(),
            _certificates.Leaf);
        using var request =
            new HttpRequestMessage(HttpMethod.Get, "https://broker.example.test/api/v1/");

        PinnedHttpClientFactory.RequireExactHttp2(request);

        Assert.Equal(HttpVersion.Version20, client.DefaultRequestVersion);
        Assert.Equal(HttpVersionPolicy.RequestVersionExact, client.DefaultVersionPolicy);
        Assert.Equal(Timeout.InfiniteTimeSpan, client.Timeout);
        AssertPinnedHttp2(request);
    }

    [Fact]
    public async Task Broker_IssuesCurrentServerRequestAndReturnsOneUseBoundSecret()
    {
        var nonce = TunnelClientNonce.Create();
        var request = new TunnelAssertionRequest(
            ApplicationId,
            TunnelInstanceId,
            nonce,
            GatewayId);
        using var transport = Transport(async (httpRequest, cancellationToken) =>
        {
            Assert.Equal(HttpMethod.Post, httpRequest.Method);
            AssertPinnedHttp2(httpRequest);
            Assert.Equal(
                new Uri("https://broker.example.test/api/v1/tunnel/assertions"),
                httpRequest.RequestUri);
            Assert.Null(httpRequest.Headers.Authorization);
            AssertHeader(httpRequest, "Cookie", $"st_session={SessionCookie}");
            AssertHeader(httpRequest, "X-CSRF-Token", CsrfToken);
            AssertHeader(httpRequest, "Origin", "https://broker.example.test");

            var body = await httpRequest.Content!
                .ReadAsByteArrayAsync(cancellationToken)
                .ConfigureAwait(true);
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            Assert.Equal(ApplicationId, root.GetProperty("application_id").GetGuid());
            Assert.Equal(TunnelInstanceId, root.GetProperty("tunnel_instance_id").GetGuid());
            Assert.Equal(nonce.Value, root.GetProperty("client_nonce").GetString());
            Assert.Equal(GatewayId, root.GetProperty("gateway_id").GetString());
            Assert.Equal(
                [
                    "application_id",
                    "client_nonce",
                    "gateway_id",
                    "tunnel_instance_id",
                ],
                root.EnumerateObject()
                    .Select(property => property.Name)
                    .Order(StringComparer.Ordinal)
                    .ToArray());
            return JsonResponse();
        });
        using var client = Client(transport);
        var session = Session();

        using var assertion = await client.IssueAssertionAsync(
            request,
            session,
            CancellationToken.None);

        Assert.Equal(AssertionId, assertion.AssertionId);
        Assert.Equal(DeviceId, assertion.DeviceId);
        Assert.Equal(ApplicationId, assertion.ApplicationId);
        Assert.Equal(TunnelInstanceId, assertion.TunnelInstanceId);
        Assert.Same(nonce, assertion.ClientNonce);
        Assert.Equal(GatewayId, assertion.GatewayId);
        Assert.Equal(CertificateThumbprint, assertion.CertificateThumbprintSha256);
        Assert.Equal(37, assertion.PolicyGeneration);
        Assert.Equal(ProtectedNetworks, assertion.ProtectedNetworks);
        Assert.Equal(ProtectedDnsServers, assertion.ProtectedDnsServers);
        Assert.DoesNotContain(new string('A', 128), assertion.ToString(), StringComparison.Ordinal);

        using var redemption = assertion.ConsumeOnce();
        Assert.Equal(new string('A', 128), Encoding.ASCII.GetString(redemption.Assertion.Span));
        Assert.Equal(ApplicationId, redemption.ApplicationId);
        Assert.Equal(TunnelInstanceId, redemption.TunnelInstanceId);
        Assert.Same(nonce, redemption.ClientNonce);
        Assert.Equal(DeviceId, redemption.DeviceId);
        Assert.Equal(GatewayId, redemption.GatewayId);
        Assert.Equal(CertificateThumbprint, redemption.CertificateThumbprintSha256);
        Assert.Equal(ProtectedNetworks, redemption.ProtectedNetworks);
        Assert.Equal(ProtectedDnsServers, redemption.ProtectedDnsServers);
        var driverBinding = redemption.BindForTunnelDriver();
        Assert.Equal(ApplicationId, driverBinding.ApplicationId);
        Assert.Equal(TunnelInstanceId, driverBinding.TunnelInstanceId);
        Assert.Equal(GatewayId, driverBinding.GatewayId);
        Assert.Equal(nonce.Value, driverBinding.ClientNonce);
        Assert.Equal(DeviceId, driverBinding.DeviceId);
        Assert.Equal(
            CertificateThumbprint,
            driverBinding.CertificateThumbprintSha256);
        Assert.Equal(ProtectedNetworks, driverBinding.ProtectedNetworks);
        Assert.Equal(ProtectedDnsServers, driverBinding.ProtectedDnsServers);
        Assert.Equal(
            new string('A', 128),
            Encoding.ASCII.GetString(driverBinding.Value.Span));
        Assert.Throws<SecurityException>(() => redemption.BindForTunnelDriver());
        Assert.DoesNotContain(
            nonce.Value,
            redemption.ToString(),
            StringComparison.Ordinal);
        Assert.Throws<SecurityException>(() => assertion.ConsumeOnce());
    }

    [Theory]
    [InlineData("ga")]
    [InlineData("gateway primary")]
    [InlineData("gateway/primary")]
    [InlineData("-gateway-primary")]
    public void TunnelAssertionRequest_RejectsInvalidGatewayId(string gatewayId)
    {
        var request = new TunnelAssertionRequest(
            ApplicationId,
            TunnelInstanceId,
            TunnelClientNonce.Create(),
            gatewayId);

        Assert.Throws<ArgumentException>(request.Validate);
    }

    [Fact]
    public void TunnelAssertionRequest_RequiresApplicationBinding()
    {
        var request = new TunnelAssertionRequest(
            Guid.Empty,
            TunnelInstanceId,
            TunnelClientNonce.Create(),
            GatewayId);

        Assert.Throws<ArgumentException>(request.Validate);
    }

    [Fact]
    public async Task Broker_DiscoversFreshDeviceBoundHealthOrderedEndpoints()
    {
        using var transport = Transport((httpRequest, _) =>
        {
            Assert.Equal(HttpMethod.Get, httpRequest.Method);
            AssertPinnedHttp2(httpRequest);
            Assert.Equal(
                new Uri("https://broker.example.test/api/v1/tunnel/endpoints"),
                httpRequest.RequestUri);
            Assert.Null(httpRequest.Content);
            Assert.Null(httpRequest.Headers.Authorization);
            AssertHeader(httpRequest, "Cookie", $"st_session={SessionCookie}");
            AssertHeader(httpRequest, "Origin", "https://broker.example.test");
            Assert.False(httpRequest.Headers.Contains("X-CSRF-Token"));
            return Task.FromResult(EndpointDiscoveryResponse());
        });
        using var client = Client(transport);

        var discovery = await client.DiscoverEndpointsAsync(
            Session(),
            CancellationToken.None);

        Assert.Equal(DeviceId, discovery.DeviceId);
        Assert.Equal(SecurityProtocolTestFixtures.Now, discovery.GeneratedAt);
        var endpoint = Assert.Single(discovery.Items);
        Assert.Equal(
            new TunnelGatewayEndpoint(
                GatewayId,
                "192.0.2.25",
                500,
                TunnelTransportProtocol.Ikev2),
            endpoint.Endpoint);
        Assert.Equal((ushort?)4500, endpoint.NatTraversalPort);
        Assert.Equal(EndpointSecurityProfiles, endpoint.SecurityProfiles);
        Assert.Equal(10, endpoint.ActiveSessions);
        Assert.Equal(100, endpoint.MaximumSessions);
        Assert.Equal(37, endpoint.PolicyGeneration);
    }

    [Fact]
    public async Task Broker_RejectsStaleOrWrongDeviceEndpointDiscovery()
    {
        using var staleTransport = Transport(
            (_, _) => Task.FromResult(
                EndpointDiscoveryResponse(
                    generatedAt:
                        SecurityProtocolTestFixtures.Now.AddSeconds(-31))));
        using var staleClient = Client(staleTransport);
        using var wrongDeviceTransport = Transport(
            (_, _) => Task.FromResult(
                EndpointDiscoveryResponse(
                    deviceId:
                        Guid.Parse("57594090-f12d-4abf-aaf1-415f64ea29ef"))));
        using var wrongDeviceClient = Client(wrongDeviceTransport);

        var stale = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => staleClient.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));
        var wrongDevice = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => wrongDeviceClient.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_endpoint_discovery_stale", stale.SafeCode);
        Assert.Equal(
            "tunnel_endpoint_discovery_binding_invalid",
            wrongDevice.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsUnknownEndpointDiscoveryMember()
    {
        var json =
            $"{{\"generated_at\":\"{CanonicalUtc(SecurityProtocolTestFixtures.Now)}\"," +
            $"\"device_id\":\"{DeviceId}\",\"items\":[{{" +
            "\"gateway_id\":\"gateway-primary\",\"protocol\":\"ikev2\"," +
            "\"host\":\"192.0.2.25\",\"port\":500,\"nat_traversal_port\":4500," +
            "\"security_profiles\":[\"ikev2-classical-p384-aes256gcm-sha384-v1\"]," +
            "\"active_sessions\":10," +
            "\"maximum_sessions\":100,\"policy_generation\":37," +
            $"\"lease_expires_at\":\"{CanonicalUtc(SecurityProtocolTestFixtures.Now.AddSeconds(15))}\"," +
            "\"unexpected\":true}]}";
        using var transport = Transport(
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    json,
                    Encoding.UTF8,
                    "application/json"),
            }));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal(
            "tunnel_endpoint_discovery_json_invalid",
            exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsNoncanonicalEndpointDiscoveryTimestamps()
    {
        using var generatedAtTransport = Transport(
            (_, _) => Task.FromResult(
                EndpointDiscoveryResponse(
                    generatedAtText: $"{SecurityProtocolTestFixtures.Now:O}")));
        using var generatedAtClient = Client(generatedAtTransport);
        using var leaseTransport = Transport(
            (_, _) => Task.FromResult(
                EndpointDiscoveryResponse(
                    leaseExpiresAtText:
                        $"{SecurityProtocolTestFixtures.Now.AddSeconds(15):O}")));
        using var leaseClient = Client(leaseTransport);

        var generatedAtException = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => generatedAtClient.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));
        var leaseException = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => leaseClient.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal(
            "tunnel_endpoint_discovery_binding_invalid",
            generatedAtException.SafeCode);
        Assert.Equal(
            "tunnel_endpoint_discovery_item_invalid",
            leaseException.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsNoncanonicalEndpointDiscoveryDeviceId()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(
                EndpointDiscoveryResponse(
                    deviceIdText: DeviceId.ToString("N"))));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal(
            "tunnel_endpoint_discovery_binding_invalid",
            exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsInvalidEndpointDiscoveryGatewayId()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(
                EndpointDiscoveryResponse(gatewayId: "gateway primary")));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal(
            "tunnel_endpoint_discovery_item_invalid",
            exception.SafeCode);
    }

    [Theory]
    [InlineData("gateway.example.test")]
    [InlineData("127.0.0.1")]
    [InlineData("192.000.002.025")]
    public async Task Broker_RejectsInvalidEndpointDiscoveryHost(string host)
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(EndpointDiscoveryResponse(host: host)));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal(
            "tunnel_endpoint_discovery_item_invalid",
            exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsUnsafeEndpointDiscoveryPolicyGeneration()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(
                EndpointDiscoveryResponse(
                    policyGeneration: 9_007_199_254_740_992)));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal(
            "tunnel_endpoint_discovery_item_invalid",
            exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsUnexpectedEndpointDiscoveryContentType()
    {
        var response = EndpointDiscoveryResponse();
        response.Content.Headers.ContentType = new("application/problem+json");
        using var transport = Transport((_, _) => Task.FromResult(response));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.DiscoverEndpointsAsync(
                Session(),
                CancellationToken.None));

        Assert.Equal(
            "tunnel_endpoint_discovery_content_type",
            exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsResponseBoundToDifferentDevice()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(JsonResponse(
                deviceId: Guid.Parse("8aaed908-c131-4e95-a966-7cfdfae7b3e9"))));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_binding_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task Broker_AcceptsV2WireLengthAboveLegacyFourKiBLimit()
    {
        var token = $"stv2.{new string('A', 10_000)}";
        using var transport = Transport(
            (_, _) => Task.FromResult(JsonResponse(assertion: token)));
        using var client = Client(transport, maximumResponseBytes: 64 * 1024);
        using var issued = await client.IssueAssertionAsync(
            Request(), Session(), CancellationToken.None);
        using var redemption = issued.ConsumeOnce();
        Assert.Equal(token, Encoding.ASCII.GetString(redemption.Assertion.Span));
    }

    [Fact]
    public async Task Broker_RejectsAssertionAboveCompleteThirtyTwoKiBWireLimit()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(JsonResponse(assertion: new string('A', 32 * 1024 + 1))));
        using var client = Client(transport, maximumResponseBytes: 64 * 1024);
        await Assert.ThrowsAsync<TunnelBrokerException>(() => client.IssueAssertionAsync(
            Request(), Session(), CancellationToken.None));
    }

    [Fact]
    public async Task Broker_RejectsResponseBoundToDifferentApplication()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(JsonResponse(
                applicationId:
                    Guid.Parse("88888888-8888-4888-8888-888888888888"))));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_binding_invalid", exception.SafeCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Broker_RejectsNoncanonicalAssertionIdentifiers(
        bool mutateAssertionId)
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(
                JsonResponse(
                    assertionIdText: mutateAssertionId
                        ? $"{{{AssertionId:D}}}"
                        : null,
                    deviceIdText: mutateAssertionId
                        ? null
                        : DeviceId.ToString("N"))));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_binding_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsUnsafeAssertionPolicyGeneration()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(
                JsonResponse(policyGeneration: 9_007_199_254_740_992)));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_binding_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsNoncanonicalProtectedNetworkAndResolverBindings()
    {
        using var wrongNetworkTransport = Transport(
            (_, _) => Task.FromResult(JsonResponse(
                protectedNetworks: ["10.80.0.1/24"])));
        using var wrongNetworkClient = Client(wrongNetworkTransport);
        using var wrongResolverTransport = Transport(
            (_, _) => Task.FromResult(JsonResponse(
                protectedDnsServers: ["10.080.000.053"])));
        using var wrongResolverClient = Client(wrongResolverTransport);

        var wrongNetwork = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => wrongNetworkClient.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));
        var wrongResolver = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => wrongResolverClient.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_binding_invalid", wrongNetwork.SafeCode);
        Assert.Equal("tunnel_broker_response_binding_invalid", wrongResolver.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsResponseBoundToDifferentGateway()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(JsonResponse(gatewayId: "gateway-other")));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_binding_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsUnknownAssertionResponseMember()
    {
        var json = JsonSerializer.Serialize(new
        {
            assertion = new string('A', 128),
            assertion_id = AssertionId.ToString("D"),
            expires_at = CanonicalUtc(SecurityProtocolTestFixtures.Now.AddSeconds(90)),
            gateway_id = GatewayId,
            device_id = DeviceId.ToString("D"),
            application_id = ApplicationId,
            policy_generation = 37,
            protected_networks = ProtectedNetworks,
            protected_dns_servers = ProtectedDnsServers,
            unexpected = true,
        });
        using var transport = Transport(
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            }));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_json_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsUnexpectedAssertionResponseContentType()
    {
        var response = JsonResponse();
        response.Content.Headers.ContentType = new("application/problem+json");
        using var transport = Transport((_, _) => Task.FromResult(response));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_content_type", exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsNoncanonicalAssertionExpiryTimestamp()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(
                JsonResponse(
                    expiresAt:
                        $"{SecurityProtocolTestFixtures.Now.AddSeconds(90):O}")));
        using var client = Client(transport);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_binding_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task Broker_RejectsOversizedResponseBeforeParsing()
    {
        using var transport = Transport(
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(OversizedBody)
                {
                    Headers =
                    {
                        ContentType = new("application/json"),
                    },
                },
            }));
        using var client = Client(transport, maximumResponseBytes: 1024);

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => client.IssueAssertionAsync(
                Request(),
                Session(),
                CancellationToken.None));

        Assert.Equal("tunnel_broker_response_too_large", exception.SafeCode);
    }

    [Fact]
    public void Broker_RejectsUnprovenMutualTlsTransport()
    {
        using var transport = new RecordingMutualTlsTransport(
            new ProvenMachineCertificate(Guid.Empty, CertificateThumbprint),
            (_, _) => Task.FromResult(JsonResponse()));

        Assert.Throws<SecurityException>(() => Client(transport));
    }

    [Fact]
    public async Task MissingOidcSessionBridgeAndCertificateSelectorFailClosed()
    {
        var oidcSession = new ValidatedOidcSession(
            SecurityProtocolTestFixtures.Subject,
            1,
            SecurityProtocolTestFixtures.Now,
            SecurityProtocolTestFixtures.Now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            ["totp"],
            new OidcAccessToken("redacted-test-token"),
            new OidcIdToken("redacted-test-id-token"));
        var bridge = new UnavailableOidcBrokerSessionBridge();
        var certificateSource = new UnavailableMachineTunnelCertificateSource();

        await Assert.ThrowsAsync<SecurityException>(
            () => bridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        await Assert.ThrowsAsync<SecurityException>(
            () => certificateSource.SelectAsync(
                DeviceId,
                CancellationToken.None));
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_RejectsExpiredOidcSessionBeforeTokenPost()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var sendCount = 0;
        using var bridge = new OidcBrokerSessionBridge(
            DeviceId,
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test/api/v1/"),
                _certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                Transport((_, _) =>
                {
                    sendCount++;
                    return Task.FromResult(OidcSessionBridgeResponse(now));
                })),
            timeProvider: new FixedTimeProvider(now));
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now.AddMinutes(-5),
            now,
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));

        await Assert.ThrowsAsync<SecurityException>(
            () => bridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));

        Assert.Equal(0, sendCount);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_ExchangesTokensForBoundSessionCookie()
    {
        const string accessToken = "access-token-redacted-test-value";
        const string idToken = "id-token-redacted-test-value";
        var now = SecurityProtocolTestFixtures.Now;
        Uri? observedRequestUri = null;
        string? observedRequestBody = null;
        using var bridge = new OidcBrokerSessionBridge(
            DeviceId,
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test/api/v1/"),
                _certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                Transport(async (request, cancellationToken) =>
                {
                    observedRequestUri = request.RequestUri;
                    observedRequestBody = await request.Content!
                        .ReadAsStringAsync(cancellationToken)
                        .ConfigureAwait(false);
                    var response = OidcSessionBridgeResponse(now);
                    AddSessionCookie(response);
                    return response;
                })),
            timeProvider: new FixedTimeProvider(now));
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken(accessToken),
            new OidcIdToken(idToken));

        var session = await bridge.CreateCurrentServerSessionAsync(
            oidcSession,
            CancellationToken.None);

        Assert.Equal(SessionCookie, session.SessionCookie);
        Assert.Equal(CsrfToken, session.CsrfToken);
        Assert.Equal(new Uri("https://broker.example.test/"), session.Origin);
        Assert.Equal(
            new Uri("https://broker.example.test/api/v1/auth/oidc/session"),
            observedRequestUri);
        Assert.Contains(accessToken, observedRequestBody, StringComparison.Ordinal);
        Assert.Contains(idToken, observedRequestBody, StringComparison.Ordinal);
        Assert.DoesNotContain(accessToken, oidcSession.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(idToken, oidcSession.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_CachesOneDeviceBoundExchangeAcrossConcurrentConsumers()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var transportCreated = 0;
        var sendCount = 0;
        var requestStarted = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseResponse = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        using var bridge = new OidcBrokerSessionBridge(
            DeviceId,
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test:9444/api/v1/"),
                _certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            _ =>
            {
                transportCreated++;
                return Task.FromResult<IMutualTlsHttpTransport>(
                    Transport(async (_, cancellationToken) =>
                    {
                        sendCount++;
                        requestStarted.TrySetResult();
                        await releaseResponse.Task.WaitAsync(cancellationToken)
                            .ConfigureAwait(false);
                        var response = OidcSessionBridgeResponse(now);
                        AddSessionCookie(response);
                        return response;
                    }));
            },
            new FixedTimeProvider(now));
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));

        var catalogSession = bridge.CreateCurrentServerSessionAsync(
            oidcSession,
            CancellationToken.None);
        await requestStarted.Task.ConfigureAwait(true);
        var tunnelSession = bridge.CreateCurrentServerSessionAsync(
            oidcSession,
            CancellationToken.None);
        releaseResponse.TrySetResult();

        var sessions = await Task.WhenAll(catalogSession, tunnelSession)
            .ConfigureAwait(true);
        var repeated = await bridge.CreateCurrentServerSessionAsync(
            oidcSession,
            CancellationToken.None);

        Assert.Equal(1, transportCreated);
        Assert.Equal(1, sendCount);
        Assert.Same(sessions[0], sessions[1]);
        Assert.Same(sessions[0], repeated);

        bridge.Invalidate(oidcSession);
        await Assert.ThrowsAsync<SecurityException>(
            () => bridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        Assert.Equal(1, sendCount);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_EvictsFailedExchangeThenCachesSingleSuccessfulRetry()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var sendCount = 0;
        using var bridge = new OidcBrokerSessionBridge(
            DeviceId,
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test:9444/api/v1/"),
                _certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                Transport((_, _) =>
                {
                    sendCount++;
                    if (sendCount == 1)
                    {
                        return Task.FromException<HttpResponseMessage>(
                            new HttpRequestException(
                                "transient broker connection failure"));
                    }

                    var response = OidcSessionBridgeResponse(now);
                    AddSessionCookie(response);
                    return Task.FromResult(response);
                })),
            new FixedTimeProvider(now));
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));

        await Assert.ThrowsAsync<TunnelBrokerException>(
            () => bridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        var retried = await bridge.CreateCurrentServerSessionAsync(
            oidcSession,
            CancellationToken.None);
        var repeated = await bridge.CreateCurrentServerSessionAsync(
            oidcSession,
            CancellationToken.None);

        Assert.Equal(2, sendCount);
        Assert.Same(retried, repeated);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_RejectsTransportBoundToAnotherDeviceBeforePost()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var sendCount = 0;
        using var bridge = new OidcBrokerSessionBridge(
            DeviceId,
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test:9444/api/v1/"),
                _certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                new RecordingMutualTlsTransport(
                    new ProvenMachineCertificate(
                        Guid.Parse("67ae30c6-cd1d-4a75-a13b-70927244ce97"),
                        CertificateThumbprint),
                    (_, _) =>
                    {
                        sendCount++;
                        return Task.FromResult(OidcSessionBridgeResponse(now));
                    })),
            new FixedTimeProvider(now));
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));

        await Assert.ThrowsAsync<SecurityException>(
            () => bridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));

        Assert.Equal(0, sendCount);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_RejectsUnboundOrInsecureSessionExchangeResponse()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));
        using var wrongIdentityBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(
                    now,
                    identityId: Guid.Parse("d188fb89-64d8-485b-8edb-f1ef6a0c3947"));
                AddSessionCookie(response);
                return response;
            });
        using var overlongSessionBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(
                    now,
                    expiresAt: CanonicalUtc(now.AddMinutes(6)));
                AddSessionCookie(response);
                return response;
            });
        using var insecureCookieBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(now);
                response.Headers.Add(
                    "Set-Cookie",
                    $"st_session={SessionCookie}; Path=/api/v1; HttpOnly; SameSite=Strict");
                return response;
            });

        var wrongIdentity = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => wrongIdentityBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        var overlongSession = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => overlongSessionBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        var insecureCookie = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => insecureCookieBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));

        Assert.Equal(
            "oidc_session_bridge_response_binding_invalid",
            wrongIdentity.SafeCode);
        Assert.Equal(
            "oidc_session_bridge_response_binding_invalid",
            overlongSession.SafeCode);
        Assert.Equal("oidc_session_bridge_cookie_invalid", insecureCookie.SafeCode);
    }

    [Theory]
    [InlineData("Path=/; HttpOnly; Secure; SameSite=Strict")]
    [InlineData("Path=/api/v1; HttpOnly; Secure; SameSite=Lax")]
    [InlineData("Path=/api/v1; Domain=example.test; HttpOnly; Secure; SameSite=Strict")]
    [InlineData("Path=/api/v1; HttpOnly; Secure; SameSite=Strict; Domain=broker.example.test")]
    public async Task OidcBrokerSessionBridge_RejectsSessionCookieScopeDowngrade(
        string cookieAttributes)
    {
        var now = SecurityProtocolTestFixtures.Now;
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));
        using var bridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(now);
                response.Headers.Add(
                    "Set-Cookie",
                    $"st_session={SessionCookie}; {cookieAttributes}");
                return response;
            });

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => bridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));

        Assert.Equal("oidc_session_bridge_cookie_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_RejectsUnexpectedResponseContentType()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));
        using var bridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(now);
                response.Content.Headers.ContentType = new("application/problem+json");
                AddSessionCookie(response);
                return response;
            });

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => bridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));

        Assert.Equal("oidc_session_bridge_content_type", exception.SafeCode);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_RejectsNoncanonicalSessionExchangeIdentifiers()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));
        using var noncanonicalIdentityBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(
                    now,
                    identityIdText: $"{{{DeviceId:D}}}");
                AddSessionCookie(response);
                return response;
            });
        using var noncanonicalAdminDeviceBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(
                    now,
                    adminDeviceId: DeviceId.ToString("N"));
                AddSessionCookie(response);
                return response;
            });

        var noncanonicalIdentity = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => noncanonicalIdentityBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        var noncanonicalAdminDevice = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => noncanonicalAdminDeviceBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));

        Assert.Equal(
            "oidc_session_bridge_response_binding_invalid",
            noncanonicalIdentity.SafeCode);
        Assert.Equal(
            "oidc_session_bridge_response_binding_invalid",
            noncanonicalAdminDevice.SafeCode);
    }

    [Fact]
    public async Task OidcBrokerSessionBridge_RejectsSessionExchangeTimestampDrift()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var oidcSession = new ValidatedOidcSession(
            DeviceId,
            1,
            now,
            now.AddMinutes(5),
            "urn:secure-transmission:acr:mfa",
            AuthenticationMethods,
            new OidcAccessToken("access-token-redacted-test-value"),
            new OidcIdToken("id-token-redacted-test-value"));
        using var staleAuthenticatedAtBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(
                    now,
                    authenticatedAt: CanonicalUtc(now.AddMinutes(-10)));
                AddSessionCookie(response);
                return response;
            });
        using var shiftedMfaBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(
                    now,
                    mfaAuthenticatedAt: CanonicalUtc(now.AddSeconds(-10)));
                AddSessionCookie(response);
                return response;
            });
        using var futureMfaBridge = OidcSessionBridge(
            () =>
            {
                var response = OidcSessionBridgeResponse(
                    now,
                    mfaAuthenticatedAt:
                        CanonicalUtc(now.AddMinutes(1)));
                AddSessionCookie(response);
                return response;
            });

        var staleAuthenticatedAt = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => staleAuthenticatedAtBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        var shiftedMfa = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => shiftedMfaBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));
        var futureMfa = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => futureMfaBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                CancellationToken.None));

        Assert.Equal(
            "oidc_session_bridge_response_binding_invalid",
            staleAuthenticatedAt.SafeCode);
        Assert.Equal(
            "oidc_session_bridge_response_binding_invalid",
            shiftedMfa.SafeCode);
        Assert.Equal(
            "oidc_session_bridge_response_binding_invalid",
            futureMfa.SafeCode);
    }

    [Fact]
    public void MachineCertificateValidation_RejectsUnattestedSelectionBeforeUse()
    {
        using var binding = new MachineTunnelCertificateBinding(
            DeviceId,
            new X509Certificate2(_certificates.Leaf),
            new DeviceKeyDescriptor(
                "test-key",
                DeviceKeyRequirements.TpmProvider,
                DeviceKeyRequirements.Algorithm,
                IsMachineKey: true,
                IsHardwareBacked: true,
                IsExportable: false),
            enrollmentAttestationVerified: false);

        Assert.Throws<SecurityException>(
            () => MachineTunnelCertificateValidator.Validate(
                binding,
                SecurityProtocolTestFixtures.Now));
    }

    [Fact]
    public async Task LocalMachineCertificateSource_AcceptsExplicitDemoHardwareKeyAssuranceWithoutClaimingAttestation()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var expectedThumbprint =
            certificates.Leaf.GetCertHashString(HashAlgorithmName.SHA256);
        var source = new LocalMachineTunnelCertificateSource(
            new MachineTunnelCertificateSelectorConfiguration(
                StoreName.My,
                StoreLocation.LocalMachine,
                expectedThumbprint,
                MachineKeyName,
                EnrollmentAttestationVerified: false,
                MachineCertificateAssuranceMode.DemoLocalCaHardwareKey,
                TestIkeIdentity),
            (_, _) => [new X509Certificate2(certificates.Leaf)]);

        using var selected = await source.SelectAsync(
            DeviceId,
            CancellationToken.None);

        Assert.False(selected.EnrollmentAttestationVerified);
        Assert.Equal(
            MachineCertificateAssuranceMode.DemoLocalCaHardwareKey,
            selected.AssuranceMode);
    }

    [Fact]
    public void MachineCertificateSelector_RejectsUnattestedDefaultProfile()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");

        Assert.Throws<SecurityException>(() =>
            new LocalMachineTunnelCertificateSource(
                new MachineTunnelCertificateSelectorConfiguration(
                    StoreName.My,
                    StoreLocation.LocalMachine,
                    certificates.Leaf.GetCertHashString(
                        HashAlgorithmName.SHA256),
                    MachineKeyName,
                    EnrollmentAttestationVerified: false,
                    IkeIdentity: TestIkeIdentity),
                (_, _) => [new X509Certificate2(certificates.Leaf)]));
    }

    [Fact]
    public async Task LocalMachineTunnelCertificateSource_SelectsExactCommissionedCertificate()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var expectedThumbprint =
            certificates.Leaf.GetCertHashString(HashAlgorithmName.SHA256);
        using var unrelated = new X509Certificate2(certificates.Root);
        var source = new LocalMachineTunnelCertificateSource(
            new MachineTunnelCertificateSelectorConfiguration(
                StoreName.My,
                StoreLocation.LocalMachine,
                expectedThumbprint,
                MachineKeyName,
                EnrollmentAttestationVerified: true,
                IkeIdentity: TestIkeIdentity),
            (_, _) =>
            [
                new X509Certificate2(unrelated),
                new X509Certificate2(certificates.Leaf),
            ]);

        using var selected = await source.SelectAsync(
            DeviceId,
            CancellationToken.None);

        Assert.Equal(DeviceId, selected.DeviceId);
        Assert.True(selected.EnrollmentAttestationVerified);
        Assert.Equal(
            expectedThumbprint,
            selected.Certificate.GetCertHashString(HashAlgorithmName.SHA256));
        Assert.Equal(MachineKeyName, selected.KeyDescriptor.KeyName);
        Assert.Equal(
            DeviceKeyRequirements.TpmProvider,
            selected.KeyDescriptor.Provider);
    }

    [Fact]
    public async Task LocalMachineTunnelCertificateSource_RejectsMissingOrAmbiguousCertificate()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var expectedThumbprint =
            certificates.Leaf.GetCertHashString(HashAlgorithmName.SHA256);
        var missing = new LocalMachineTunnelCertificateSource(
            new MachineTunnelCertificateSelectorConfiguration(
                StoreName.My,
                StoreLocation.LocalMachine,
                expectedThumbprint,
                MachineKeyName,
                EnrollmentAttestationVerified: true,
                IkeIdentity: TestIkeIdentity),
            (_, _) => [new X509Certificate2(certificates.Root)]);
        var ambiguous = new LocalMachineTunnelCertificateSource(
            new MachineTunnelCertificateSelectorConfiguration(
                StoreName.My,
                StoreLocation.LocalMachine,
                expectedThumbprint,
                MachineKeyName,
                EnrollmentAttestationVerified: true,
                IkeIdentity: TestIkeIdentity),
            (_, _) =>
            [
                new X509Certificate2(certificates.Leaf),
                new X509Certificate2(certificates.Leaf),
            ]);

        await Assert.ThrowsAsync<SecurityException>(
            () => missing.SelectAsync(DeviceId, CancellationToken.None));
        await Assert.ThrowsAsync<SecurityException>(
            () => ambiguous.SelectAsync(DeviceId, CancellationToken.None));
    }

    [Fact]
    public async Task LocalMachineTunnelCertificateSource_RejectsKeyNameBoundToAnotherDevice()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var expectedThumbprint =
            certificates.Leaf.GetCertHashString(HashAlgorithmName.SHA256);
        var source = new LocalMachineTunnelCertificateSource(
            new MachineTunnelCertificateSelectorConfiguration(
                StoreName.My,
                StoreLocation.LocalMachine,
                expectedThumbprint,
                "SecureTransmission.Device.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.A1B2C3D4E5F60708",
                EnrollmentAttestationVerified: true,
                IkeIdentity:
                    $"st-{new string('a', 32)}-{new string('a', 26)}"),
            (_, _) => [new X509Certificate2(certificates.Leaf)]);

        await Assert.ThrowsAsync<SecurityException>(
            () => source.SelectAsync(DeviceId, CancellationToken.None));
    }

    [Fact]
    public void BrokerSessionCredential_RequiresExactCurrentServerTokenShapes()
    {
        var origin = new Uri("https://broker.example.test/");

        Assert.Throws<ArgumentException>(
            () => new BrokerSessionCredential(
                "not-a-current-server-cookie",
                CsrfToken,
                origin));
        Assert.Throws<ArgumentException>(
            () => new BrokerSessionCredential(
                SessionCookie,
                "short-csrf",
                origin));
        Assert.Throws<ArgumentException>(
            () => new BrokerSessionCredential(
                SessionCookie,
                CsrfToken,
                new Uri("https://other.example.test/path")));
    }

    public void Dispose()
    {
        _certificates.Dispose();
        GC.SuppressFinalize(this);
    }

    private TunnelBrokerClient Client(
        RecordingMutualTlsTransport transport,
        int maximumResponseBytes = 8 * 1024) =>
        new(
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test/api/v1/"),
                _certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                maximumResponseBytes),
            transport,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

    private static RecordingMutualTlsTransport Transport(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> callback) =>
        new(
            new ProvenMachineCertificate(DeviceId, CertificateThumbprint),
            callback);

    private static TunnelAssertionRequest Request() =>
        new(
            ApplicationId,
            TunnelInstanceId,
            TunnelClientNonce.Create(),
            GatewayId);

    private static BrokerSessionCredential Session() =>
        new(
            SessionCookie,
            CsrfToken,
            new Uri("https://broker.example.test/"));

    private static HttpResponseMessage JsonResponse(
        Guid? deviceId = null,
        Guid? applicationId = null,
        string gatewayId = GatewayId,
        string? expiresAt = null,
        string? assertionIdText = null,
        string? deviceIdText = null,
        long policyGeneration = 37,
        string[]? protectedNetworks = null,
        string[]? protectedDnsServers = null,
        string? assertion = null)
    {
        var json = JsonSerializer.Serialize(new
        {
            assertion = assertion ?? new string('A', 128),
            assertion_id = assertionIdText ?? AssertionId.ToString("D"),
            expires_at = expiresAt ??
                CanonicalUtc(SecurityProtocolTestFixtures.Now.AddSeconds(90)),
            gateway_id = gatewayId,
            device_id = deviceIdText ?? (deviceId ?? DeviceId).ToString("D"),
            application_id = applicationId ?? ApplicationId,
            policy_generation = policyGeneration,
            protected_networks = protectedNetworks ?? ProtectedNetworks,
            protected_dns_servers = protectedDnsServers ?? ProtectedDnsServers,
        });
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
    }

    private static HttpResponseMessage OidcSessionResponse(object payload)
    {
        var json = JsonSerializer.Serialize(payload);
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
    }

    private OidcBrokerSessionBridge OidcSessionBridge(
        Func<HttpResponseMessage> responseFactory)
    {
        return new OidcBrokerSessionBridge(
            DeviceId,
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test/api/v1/"),
                _certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                Transport((_, _) => Task.FromResult(responseFactory()))),
            timeProvider: new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
    }

    private static HttpResponseMessage OidcSessionBridgeResponse(
        DateTimeOffset now,
        Guid? identityId = null,
        string? identityIdText = null,
        string[]? authenticationMethods = null,
        string? authenticatedAt = null,
        string? mfaAuthenticatedAt = null,
        string? expiresAt = null,
        string? adminDeviceId = null)
    {
        var json = JsonSerializer.Serialize(new
        {
            auth_type = "session",
            identity = new
            {
                id = identityIdText ?? (identityId ?? DeviceId).ToString("D"),
                username = "vpn.user",
                display_name = (string?)null,
                kind = "user",
                status = "active",
                groups = Array.Empty<string>(),
                roles = Array.Empty<string>(),
            },
            roles = Array.Empty<string>(),
            authentication_methods =
                authenticationMethods ?? AuthenticationMethods,
            authenticated_at = authenticatedAt ?? CanonicalUtc(now),
            mfa_authenticated_at = mfaAuthenticatedAt ?? CanonicalUtc(now),
            admin_device_id = adminDeviceId,
            csrf_token = CsrfToken,
            expires_at = expiresAt ?? CanonicalUtc(now.AddMinutes(5)),
        });
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
    }

    private static void AddSessionCookie(HttpResponseMessage response) =>
        response.Headers.Add(
            "Set-Cookie",
            $"st_session={SessionCookie}; Path=/api/v1; HttpOnly; Secure; SameSite=Strict");

    private static HttpResponseMessage EndpointDiscoveryResponse(
        Guid? deviceId = null,
        string? deviceIdText = null,
        string gatewayId = GatewayId,
        string host = "192.0.2.25",
        long policyGeneration = 37,
        DateTimeOffset? generatedAt = null,
        string? generatedAtText = null,
        string? leaseExpiresAtText = null)
    {
        var json = JsonSerializer.Serialize(new
        {
            generated_at = generatedAtText ??
                CanonicalUtc(generatedAt ?? SecurityProtocolTestFixtures.Now),
            device_id = deviceIdText ?? (deviceId ?? DeviceId).ToString("D"),
            items = new[]
            {
                new
                {
                    gateway_id = gatewayId,
                    protocol = "ikev2",
                    host,
                    port = 500,
                    nat_traversal_port = 4500,
                    security_profiles = EndpointSecurityProfiles,
                    active_sessions = 10,
                    maximum_sessions = 100,
                    policy_generation = policyGeneration,
                    lease_expires_at = leaseExpiresAtText ??
                        CanonicalUtc(SecurityProtocolTestFixtures.Now.AddSeconds(15)),
                },
            },
        });
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
    }

    private static string CanonicalUtc(DateTimeOffset value) =>
        value
            .ToUniversalTime()
            .ToString(
                "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                CultureInfo.InvariantCulture);

    private static void AssertHeader(
        HttpRequestMessage request,
        string name,
        string expected)
    {
        Assert.True(request.Headers.TryGetValues(name, out var values));
        Assert.Equal(expected, Assert.Single(values));
    }

    private static void AssertPinnedHttp2(HttpRequestMessage request)
    {
        Assert.Equal(HttpVersion.Version20, request.Version);
        Assert.Equal(HttpVersionPolicy.RequestVersionExact, request.VersionPolicy);
    }
}

internal sealed class RecordingMutualTlsTransport(
    ProvenMachineCertificate binding,
    Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> callback)
    : IMutualTlsHttpTransport
{
    public ProvenMachineCertificate Binding { get; } = binding;

    public Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken) =>
        callback(request, cancellationToken);

    public void Dispose()
    {
    }
}

internal sealed class LocalCertificateRevocationListServer : IAsyncDisposable
{
    private const int MaximumRequestBytes = 8 * 1024;
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _shutdown = new();
    private readonly TaskCompletionSource<byte[]> _response =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Task _runTask;

    public LocalCertificateRevocationListServer()
    {
        _listener.Start();
        var endpoint = (IPEndPoint)_listener.LocalEndpoint;
        Uri = new Uri($"http://127.0.0.1:{endpoint.Port}/test.crl");
        _runTask = RunAsync();
    }

    public Uri Uri { get; }

    public void SetResponse(byte[] response) =>
        _response.SetResult(response);

    public async ValueTask DisposeAsync()
    {
        await _shutdown.CancelAsync().ConfigureAwait(true);
        _listener.Stop();
        try
        {
            await _runTask.ConfigureAwait(true);
        }
        catch (OperationCanceledException)
        {
        }

        _shutdown.Dispose();
        GC.SuppressFinalize(this);
    }

    private async Task RunAsync()
    {
        while (!_shutdown.IsCancellationRequested)
        {
            using var client = await _listener
                .AcceptTcpClientAsync(_shutdown.Token)
                .ConfigureAwait(false);
            await RespondAsync(client, _shutdown.Token).ConfigureAwait(false);
        }
    }

    private async Task RespondAsync(
        TcpClient client,
        CancellationToken cancellationToken)
    {
        await using var stream = client.GetStream();
        var request = new byte[MaximumRequestBytes];
        var used = 0;
        while (used < request.Length)
        {
            var read = await stream.ReadAsync(
                request.AsMemory(used),
                cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return;
            }

            used += read;
            if (ContainsHeaderTerminator(request.AsSpan(0, used)))
            {
                break;
            }
        }

        var body = await _response.Task
            .WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        var headers = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: application/pkix-crl\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n\r\n");
        await stream.WriteAsync(headers, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(body, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static bool ContainsHeaderTerminator(ReadOnlySpan<byte> request)
    {
        for (var index = 3; index < request.Length; index++)
        {
            if (request[index - 3] == '\r' &&
                request[index - 2] == '\n' &&
                request[index - 1] == '\r' &&
                request[index] == '\n')
            {
                return true;
            }
        }

        return false;
    }
}
