using System.Net;
using System.Globalization;
using System.Text;
using System.Text.Json;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Service;

namespace SecureTransmission.Client.Tests;

public sealed class DeviceControlPlaneTests
{
    private static readonly Guid DeviceId =
        Guid.Parse("195e2c78-002e-4c6b-9883-71f9e9289700");
    private static readonly Uri AccessPortalUri =
        new("https://access.example.test/access/?prompt=login");

    [Fact]
    public async Task CreateAsync_PostsOverBoundTransportAndReturnsAccessFirstContinuation()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var configuration = Configuration(certificates);
        var observed = 0;
        var client = new MutualTlsDeviceControlPlaneClient(
            configuration,
            AccessPortalUri,
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                new RecordingMutualTlsTransport(
                    new ProvenMachineCertificate(DeviceId, new string('A', 64)),
                    (request, _) =>
                    {
                        observed++;
                        Assert.Equal(HttpMethod.Post, request.Method);
                        Assert.Equal(configuration.PortalLaunchEndpoint, request.RequestUri);
                        Assert.Equal(HttpVersion.Version20, request.Version);
                        Assert.Equal(HttpVersionPolicy.RequestVersionExact, request.VersionPolicy);
                        Assert.False(request.Headers.Contains("Authorization"));
                        Assert.False(request.Headers.Contains("Cookie"));
                        return Task.FromResult(JsonResponse(ValidResponse()));
                    })),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        var authorizationUri = AuthorizationUri();
        var portalUri = await client.CreatePortalLaunchAsync(
            authorizationUri,
            CancellationToken.None);

        Assert.Equal(1, observed);
        Assert.Equal("https", portalUri.Scheme);
        Assert.Equal("access.example.test", portalUri.Host);
        Assert.Equal("/access/", portalUri.AbsolutePath);
        Assert.Equal(
            "#portal_launch_token=st_portal_" + new string('A', 43),
            portalUri.Fragment);
        var continuation = Assert.Single(ParseQuery(portalUri.Query));
        Assert.Equal("continue", continuation.Key);
        var decoded = Encoding.UTF8.GetString(
            StrictJson.Base64UrlDecode(
                continuation.Value,
                3072,
                "test continuation"));
        Assert.Equal(authorizationUri.PathAndQuery, decoded);
        Assert.DoesNotContain("prompt=", decoded, StringComparison.Ordinal);
        Assert.DoesNotContain("st_reauth=", decoded, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateAsync_WithoutContinuationReturnsFreshDevicePortalOnly()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var client = Client(
            certificates,
            _ => Task.FromResult(JsonResponse(ValidResponse())));

        var portalUri = await client.CreatePortalLaunchAsync(
            null,
            CancellationToken.None);

        Assert.Equal(string.Empty, portalUri.Query);
        Assert.StartsWith(
            "#portal_launch_token=st_portal_",
            portalUri.Fragment,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task SignOutAsync_PostsBearerOnlyThroughDeviceBoundBrokerTransport()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var configuration = Configuration(certificates);
        var accessToken = "st_oidc_" + new string('T', 64);
        var transportCreated = 0;
        var client = new MutualTlsDeviceControlPlaneClient(
            configuration,
            AccessPortalUri,
            _ =>
            {
                transportCreated++;
                return Task.FromResult<IMutualTlsHttpTransport>(
                    new RecordingMutualTlsTransport(
                        new ProvenMachineCertificate(
                            DeviceId,
                            new string('A', 64)),
                        (request, _) =>
                        {
                            Assert.Equal(HttpMethod.Post, request.Method);
                            Assert.Equal(
                                configuration.SessionSignOutEndpoint,
                                request.RequestUri);
                            Assert.Equal("broker.example.test", request.RequestUri?.Host);
                            Assert.Equal(HttpVersion.Version20, request.Version);
                            Assert.Equal(
                                HttpVersionPolicy.RequestVersionExact,
                                request.VersionPolicy);
                            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
                            Assert.Equal(
                                accessToken,
                                request.Headers.Authorization?.Parameter);
                            Assert.Null(request.Content);
                            return Task.FromResult(
                                new HttpResponseMessage(HttpStatusCode.NoContent));
                        }));
            },
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        await client.SignOutAsync(
            new OidcAccessToken(accessToken),
            CancellationToken.None);

        Assert.Equal(1, transportCreated);
    }

    [Fact]
    public async Task SignOutAsync_RejectsMalformedBearerBeforeCreatingTransport()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var transportCreated = false;
        var client = new MutualTlsDeviceControlPlaneClient(
            Configuration(certificates),
            AccessPortalUri,
            _ =>
            {
                transportCreated = true;
                throw new InvalidOperationException("transport must not run");
            },
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        var exception = await Assert.ThrowsAsync<DeviceControlPlaneException>(
            () => client.SignOutAsync(
                new OidcAccessToken("short-token"),
                CancellationToken.None));

        Assert.Equal("session_signout_token_invalid", exception.SafeCode);
        Assert.False(transportCreated);
    }

    [Fact]
    public async Task RevocationQueue_RetriesTransientFailureAndClearsOnlyAfterConfirmation()
    {
        var controlPlane = new SequencedDeviceControlPlaneClient
        {
            FailuresRemaining = 2,
        };
        using var queue = new BoundedBrokerSessionRevocationQueue(
            controlPlane,
            TimeProvider.System,
            [TimeSpan.Zero, TimeSpan.Zero]);
        const string stateKey = "S-1-5-21-test|7|00000000:00000001";
        var accessToken = new OidcAccessToken(
            "st_oidc_" + new string('R', 64));
        queue.Enqueue(stateKey, accessToken);

        var result = await queue.TryConfirmAsync(
            stateKey,
            CancellationToken.None);

        Assert.True(result.HadPendingCredential);
        Assert.True(result.ServerSessionRevoked);
        Assert.Equal("session_signout_confirmed", result.CompletionCode);
        Assert.Equal(3, controlPlane.SignOutCount);
        Assert.All(
            controlPlane.ObservedTokens,
            observed => Assert.Same(accessToken, observed));
        Assert.False(queue.HasPending(stateKey));
    }

    [Fact]
    public async Task RevocationQueue_RetainsCredentialAfterBoundedFailureAndNeverInfersRevocationFromAbsence()
    {
        var controlPlane = new SequencedDeviceControlPlaneClient
        {
            FailuresRemaining = 2,
        };
        var store = new InMemoryPendingBrokerSessionRevocationStore();
        const string stateKey = "S-1-5-21-test|8|00000000:00000002";
        var accessToken = new OidcAccessToken(
            "st_oidc_" + new string('Q', 64));
        using (var firstProcess = new BoundedBrokerSessionRevocationQueue(
                   controlPlane,
                   TimeProvider.System,
                   [TimeSpan.Zero],
                   store))
        {
            firstProcess.Enqueue(stateKey, accessToken);
            var failed = await firstProcess.TryConfirmAsync(
                stateKey,
                CancellationToken.None);

            Assert.True(failed.HadPendingCredential);
            Assert.False(failed.ServerSessionRevoked);
            Assert.Equal(
                "session_signout_transport_failed",
                failed.CompletionCode);
            Assert.True(firstProcess.HasPending(stateKey));
        }

        controlPlane.FailuresRemaining = 0;
        using (var restartedProcess = new BoundedBrokerSessionRevocationQueue(
                   controlPlane,
                   TimeProvider.System,
                   [TimeSpan.Zero],
                   store))
        {
            var confirmed = await restartedProcess.TryConfirmAsync(
                stateKey,
                CancellationToken.None);
            var absent = await restartedProcess.TryConfirmAsync(
                stateKey,
                CancellationToken.None);

            Assert.True(confirmed.ServerSessionRevoked);
            Assert.False(restartedProcess.HasPending(stateKey));
            Assert.False(absent.HadPendingCredential);
            Assert.False(absent.ServerSessionRevoked);
            Assert.Equal(
                "server_session_revocation_unknown",
                absent.CompletionCode);
        }
    }

    [Fact]
    public void LocalMachineDataProtection_RoundTripsQueuedCredentialMaterial()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var plaintext = Encoding.UTF8.GetBytes(
            "st_oidc_" + new string('D', 64));
        var protectedBytes = LocalMachineDataProtection.Protect(plaintext);
        var recovered = LocalMachineDataProtection.Unprotect(protectedBytes);
        try
        {
            Assert.NotEqual(plaintext, protectedBytes);
            Assert.Equal(plaintext, recovered);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(
                plaintext);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(
                protectedBytes);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(
                recovered);
        }
    }

    [Theory]
    [InlineData(
        "{\"portal_uri\":\"/access/#portal_launch_token=st_portal_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"expires_at\":\"2026-07-23T12:05:00.000Z\",\"extra\":true}",
        "portal_launch_response_members")]
    [InlineData(
        "{\"portal_uri\":\"https://evil.example/access/#portal_launch_token=st_portal_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"expires_at\":\"2026-07-23T12:05:00.000Z\"}",
        "portal_launch_uri_invalid")]
    [InlineData(
        "{\"portal_uri\":\"/access/#portal_launch_token=st_portal_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"expires_at\":\"2026-07-23T11:59:59.000Z\"}",
        "portal_launch_expiry_rejected")]
    public void ParseResponseForTest_RejectsUntrustedShape(
        string response,
        string expectedSafeCode)
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var client = Client(
            certificates,
            _ => throw new InvalidOperationException("transport must not run"));

        var exception = Assert.Throws<DeviceControlPlaneException>(
            () => client.ParseResponseForTest(Encoding.UTF8.GetBytes(response)));

        Assert.Equal(expectedSafeCode, exception.SafeCode);
    }

    [Fact]
    public async Task CreateAsync_RejectsPromptOrClientSynthesizedReauthentication()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var transportCreated = false;
        var client = new MutualTlsDeviceControlPlaneClient(
            Configuration(certificates),
            AccessPortalUri,
            _ =>
            {
                transportCreated = true;
                throw new InvalidOperationException("transport must not run");
            },
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        var authorizationUri = new Uri(
            AuthorizationUri().AbsoluteUri + "&prompt=login&st_reauth=1");

        var exception = await Assert.ThrowsAsync<DeviceControlPlaneException>(
            () => client.CreatePortalLaunchAsync(
                authorizationUri,
                CancellationToken.None));

        Assert.Equal("portal_launch_continuation_invalid", exception.SafeCode);
        Assert.False(transportCreated);
    }

    [Fact]
    public async Task CreateAsync_RejectsNonJsonResponse()
    {
        using var certificates = TestCertificateChain.Create("broker.example.test");
        var client = Client(
            certificates,
            _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("not-json", Encoding.UTF8, "text/plain"),
            }));

        var exception = await Assert.ThrowsAsync<DeviceControlPlaneException>(
            () => client.CreatePortalLaunchAsync(
                AuthorizationUri(),
                CancellationToken.None));

        Assert.Equal("portal_launch_content_type", exception.SafeCode);
    }

    private static MutualTlsDeviceControlPlaneClient Client(
        TestCertificateChain certificates,
        Func<HttpRequestMessage, Task<HttpResponseMessage>> response) =>
        new(
            Configuration(certificates),
            AccessPortalUri,
            _ => Task.FromResult<IMutualTlsHttpTransport>(
                new RecordingMutualTlsTransport(
                    new ProvenMachineCertificate(DeviceId, new string('A', 64)),
                    (request, _) => response(request))),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

    private static TunnelBrokerConfiguration Configuration(
        TestCertificateChain certificates) =>
        new(
            new Uri("https://broker.example.test/api/v1/"),
            certificates.CreatePolicy(),
            TimeSpan.FromSeconds(5),
            32 * 1024);

    private static Uri AuthorizationUri() =>
        new(
            "https://access.example.test/api/v1/oidc/authorize" +
            "?response_type=code" +
            "&response_mode=query" +
            "&client_id=secure-transmission-windows" +
            "&redirect_uri=http%3A%2F%2F127.0.0.1%3A48731%2Fcallback" +
            "&scope=openid%20profile" +
            "&state=" + new string('S', 43) +
            "&nonce=" + new string('N', 43) +
            "&code_challenge=" + new string('C', 43) +
            "&code_challenge_method=S256");

    private static string ValidResponse() =>
        JsonSerializer.Serialize(new
        {
            portal_uri =
                "/access/#portal_launch_token=st_portal_" + new string('A', 43),
            expires_at = SecurityProtocolTestFixtures.Now
                .AddMinutes(5)
                .ToString(
                    "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                    CultureInfo.InvariantCulture),
        });

    private static HttpResponseMessage JsonResponse(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private static Dictionary<string, string> ParseQuery(string query) =>
        query.TrimStart('?')
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(pair => pair.Split('=', 2))
            .ToDictionary(
                pair => Uri.UnescapeDataString(pair[0]),
                pair => Uri.UnescapeDataString(pair[1]),
                StringComparer.Ordinal);

    private sealed class SequencedDeviceControlPlaneClient :
        IDeviceControlPlaneClient
    {
        public int FailuresRemaining { get; set; }

        public int SignOutCount { get; private set; }

        public List<OidcAccessToken> ObservedTokens { get; } = [];

        public Task<Uri> CreatePortalLaunchAsync(
            Uri? authorizationContinuation,
            CancellationToken cancellationToken) =>
            Task.FromResult(AccessPortalUri);

        public Task SignOutAsync(
            OidcAccessToken accessToken,
            CancellationToken cancellationToken)
        {
            SignOutCount++;
            ObservedTokens.Add(accessToken);
            if (FailuresRemaining > 0)
            {
                FailuresRemaining--;
                throw new DeviceControlPlaneException(
                    "session_signout_transport_failed",
                    "transient test failure");
            }

            return Task.CompletedTask;
        }
    }
}
