using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Service;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Tests;

public sealed class GenericPreEnrollmentTests
{
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web)
        {
            Converters =
            {
                new JsonStringEnumConverter(
                    JsonNamingPolicy.CamelCase,
                    allowIntegerValues: false),
            },
        };
    private static readonly Guid DeviceId =
        Guid.Parse("feaf9858-a97c-491a-be32-3ff4ac292f8c");
    private const string ActivationCode =
        "st_activate_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const long IssuedAtUnixSeconds = 1_785_780_000;
    private const long ExpiresAtUnixSeconds = 1_785_780_060;

    [Fact]
    public void WfpCompiler_PreEnrollmentHasNoTunnelPermitSurface()
    {
        var rules = WfpKillSwitchRuleCompiler.CompilePreEnrollment(Policy());

        Assert.Contains(rules, rule =>
            rule.RuleId == "pre-enrollment-block-all-v4" &&
            rule.Action == WfpRuleAction.Block);
        Assert.Contains(rules, rule =>
            rule.RuleId.Contains("permit-control-enrollment", StringComparison.Ordinal));
        Assert.DoesNotContain(rules, rule =>
            rule.RuleId.Contains("gateway", StringComparison.OrdinalIgnoreCase) ||
            rule.RuleId.Contains("tunnel-interface", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(
            Policy().ApplicationPaths,
            application =>
                application.Role == KillSwitchApplicationRole.TunnelTransport);
    }

    [Fact]
    public void WfpCompiler_PreEnrollmentRejectsTunnelCapableApplicationRole()
    {
        var policy = Policy() with
        {
            ApplicationPaths =
            [
                .. Policy().ApplicationPaths,
                new KillSwitchApplicationPath(
                    KillSwitchApplicationRole.TunnelTransport,
                    @"C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe"),
            ],
        };

        Assert.Throws<ArgumentException>(() =>
            WfpKillSwitchRuleCompiler.CompilePreEnrollment(policy));
    }

    [Fact]
    public void ActivationParser_ExtractsCanonicalDeviceIdWithoutRetainingSecret()
    {
        var authorization =
            $"stb1.{DeviceId:D}.1785780000.1785780060.{new string('a', 22)}.{new string('b', 43)}";

        Assert.Equal(
            DeviceId,
            GenericBootstrapAuthorizationParser.ParseDeviceId(authorization));
        Assert.Throws<ServiceConfigurationException>(() =>
            GenericBootstrapAuthorizationParser.ParseDeviceId(
                authorization + "\nreplayed"));
    }

    [Fact]
    public void DeviceActivationParser_AcceptsOnlyCanonicalUserFacingCode()
    {
        Assert.Equal(
            ActivationCode,
            GenericDeviceActivationCodeParser.Parse(ActivationCode));

        foreach (var rejected in new[]
        {
            BootstrapAuthorization(),
            $"ST_activate_{new string('a', 43)}",
            $"st_activate_{new string('a', 42)}",
            $"st_activate_{new string('a', 44)}",
            $"st_activate_{new string('a', 42)}=",
            ActivationCode + "\n",
        })
        {
            var exception = Assert.Throws<ServiceConfigurationException>(() =>
                GenericDeviceActivationCodeParser.Parse(rejected));
            Assert.Equal("generic_activation_invalid", exception.SafeCode);
        }
    }

    [Fact]
    public async Task CommissioningExchange_PostsActivationToPinnedApiAndReturnsInternalBearer()
    {
        using var certificates =
            TestCertificateChain.Create("secure-transmission.local");
        var policy = certificates.CreatePolicy(X509RevocationMode.NoCheck);
        using var httpClient = new HttpClient(
            new DelegateHttpMessageHandler(async (request, cancellationToken) =>
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                Assert.Equal(
                    new Uri(
                        "https://secure-transmission.local:8443/api/v1/access/client-commissioning"),
                    request.RequestUri);
                Assert.Equal(HttpVersion.Version20, request.Version);
                Assert.Equal(
                    HttpVersionPolicy.RequestVersionExact,
                    request.VersionPolicy);
                Assert.Null(request.Headers.Authorization);
                Assert.True(request.Headers.CacheControl?.NoStore);
                Assert.Equal(
                    "application/json",
                    request.Content?.Headers.ContentType?.MediaType);
                using var body = JsonDocument.Parse(
                    await request.Content!.ReadAsStreamAsync(cancellationToken));
                var property = Assert.Single(
                    body.RootElement.EnumerateObject());
                Assert.Equal("activation_code", property.Name);
                Assert.Equal(ActivationCode, property.Value.GetString());
                return JsonResponse(ValidCommissioningResponse());
            }));
        var client = new GenericClientCommissioningExchangeClient(
            httpClient,
            new Uri("https://secure-transmission.local:8443/api/v1/"),
            policy);

        var result = await client.ExchangeAsync(
            ActivationCode,
            CancellationToken.None);

        Assert.Equal(DeviceId, result.DeviceId);
        Assert.Equal(
            BootstrapAuthorization(),
            result.CommissioningAuthorization.Value);
        Assert.Equal(
            DateTimeOffset.FromUnixTimeSeconds(ExpiresAtUnixSeconds),
            result.ExpiresAt);
        Assert.Equal(
            "BootstrapAuthorization { <redacted> }",
            result.CommissioningAuthorization.ToString());
    }

    [Fact]
    public async Task CommissioningExchange_RejectsOversizedAndNonSuccessResponses()
    {
        using var certificates =
            TestCertificateChain.Create("secure-transmission.local");
        var policy = certificates.CreatePolicy(X509RevocationMode.NoCheck);
        using var oversizedHttp = new HttpClient(
            new DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(JsonResponse(new string('x', 4097)))));
        var oversizedClient = new GenericClientCommissioningExchangeClient(
            oversizedHttp,
            new Uri("https://secure-transmission.local:8443/api/v1/"),
            policy);

        var oversized = await Assert.ThrowsAsync<ServiceConfigurationException>(
            () => oversizedClient.ExchangeAsync(
                ActivationCode,
                CancellationToken.None));
        Assert.Equal(
            "generic_client_commissioning_response_too_large",
            oversized.SafeCode);

        using var deniedHttp = new HttpClient(
            new DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden)
                {
                    Content = new StringContent(
                        "server-secret-must-not-be-surfaced",
                        Encoding.UTF8,
                        "application/json"),
                })));
        var deniedClient = new GenericClientCommissioningExchangeClient(
            deniedHttp,
            new Uri("https://secure-transmission.local:8443/api/v1/"),
            policy);

        var denied = await Assert.ThrowsAsync<ServiceConfigurationException>(
            () => deniedClient.ExchangeAsync(
                ActivationCode,
                CancellationToken.None));
        Assert.Equal("generic_client_commissioning_http_403", denied.SafeCode);
        Assert.DoesNotContain(
            "server-secret",
            denied.ToString(),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task CommissioningExchange_RejectsNonCanonicalEnvelopesAndBearerMetadata()
    {
        var expiresAt = ServerTimestamp(ExpiresAtUnixSeconds);
        var invalidResponses = new[]
        {
            ValidCommissioningResponse(extraMember: true),
            "{\"kind\":\"secure-transmission.windows-client.one-time-commissioning.v1\",\"commissioning_authorization\":\"" +
                BootstrapAuthorization() +
                "\",\"commissioning_authorization\":\"" +
                BootstrapAuthorization() +
                "\",\"expires_at\":\"" + expiresAt + "\"}",
            JsonSerializer.Serialize(new
            {
                kind = "secure-transmission.windows-client.one-time-commissioning.v2",
                commissioning_authorization = BootstrapAuthorization(),
                expires_at = expiresAt,
            }),
            JsonSerializer.Serialize(new
            {
                kind = "secure-transmission.windows-client.one-time-commissioning.v1",
                commissioning_authorization = "stb1.invalid",
                expires_at = expiresAt,
            }),
            JsonSerializer.Serialize(new
            {
                kind = "secure-transmission.windows-client.one-time-commissioning.v1",
                commissioning_authorization = BootstrapAuthorization(),
                expires_at = ServerTimestamp(ExpiresAtUnixSeconds + 1),
            }),
            JsonSerializer.Serialize(new
            {
                kind = "secure-transmission.windows-client.one-time-commissioning.v1",
                expires_at = expiresAt,
            }),
        };

        using var certificates =
            TestCertificateChain.Create("secure-transmission.local");
        var policy = certificates.CreatePolicy(X509RevocationMode.NoCheck);
        foreach (var response in invalidResponses)
        {
            using var httpClient = new HttpClient(
                new DelegateHttpMessageHandler((_, _) =>
                    Task.FromResult(JsonResponse(response))));
            var client = new GenericClientCommissioningExchangeClient(
                httpClient,
                new Uri("https://secure-transmission.local:8443/api/v1/"),
                policy);

            var exception =
                await Assert.ThrowsAsync<ServiceConfigurationException>(() =>
                    client.ExchangeAsync(
                        ActivationCode,
                        CancellationToken.None));
            Assert.Equal(
                "generic_client_commissioning_response_invalid",
                exception.SafeCode);
        }
    }

    [Fact]
    public void CommissionedComposerRejectsUnverifiedAttestationAndDeviceMaterialInTemplate()
    {
        using var clean = JsonDocument.Parse("{\"schemaVersion\":1}");
        using var embedded = JsonDocument.Parse(
            "{\"schemaVersion\":1,\"deviceId\":\"00000000-0000-0000-0000-000000000000\"}");
        var enrollment = new DeviceEnrollmentOutcome(
            new InstalledDeviceCertificate(
                new string('A', 64),
                DateTimeOffset.UtcNow.AddDays(1),
                $"SecureTransmission.Device.{DeviceId:N}.AAAAAAAAAAAAAAAA"),
            EnrollmentAttestationVerified: false);

        var unverified = Assert.Throws<ServiceConfigurationException>(() =>
            GenericCommissionedConfigurationComposer.Compose(
                clean.RootElement,
                DeviceId,
                "S-1-5-21-111111111-222222222-333333333-1001",
                1,
                enrollment));
        var embeddedMaterial = Assert.Throws<ServiceConfigurationException>(() =>
            GenericCommissionedConfigurationComposer.ValidateTemplate(
                embedded.RootElement));

        Assert.Equal(
            "generic_commissioning_assurance_not_satisfied",
            unverified.SafeCode);
        Assert.Equal(
            "generic_commissioned_template_contains_device_material",
            embeddedMaterial.SafeCode);
    }

    [Theory]
    [InlineData("raVerified")]
    [InlineData("demoLocalCaHardwareKey")]
    public void ConfigurationValidationAndLoaderAcceptCanonicalCommissioningIdentity(
        string assuranceModeName)
    {
        var assuranceMode = Enum.Parse<MachineCertificateAssuranceMode>(
            assuranceModeName,
            ignoreCase: true);
        using var certificate =
            TestCertificateChain.Create("idp.example.test");
        var configuration = Configuration(certificate, assuranceMode);

        configuration.Validate();

        var path = Path.Combine(
            Path.GetTempPath(),
            $"secure-transmission-pre-enrollment-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllBytes(
                path,
                JsonSerializer.SerializeToUtf8Bytes(
                    configuration,
                    SerializerOptions));

            var loaded = GenericPreEnrollmentConfigurationLoader.Load(path);

            Assert.Equal(assuranceMode, loaded.CommissioningAssuranceMode);
            Assert.Equal(
                assuranceMode == MachineCertificateAssuranceMode.RaVerified
                    ? "ra-verifier-2026"
                    : null,
                loaded.ExpectedRaVerifierKeyId);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static GenericPreEnrollmentConfiguration Configuration(
        TestCertificateChain certificate,
        MachineCertificateAssuranceMode assuranceMode)
    {
        var commissioned =
            ClientServiceConfigurationTests.Configuration(certificate);
        var template = JsonNode.Parse(
            ClientServiceConfigurationTests.Encode(commissioned))!
            .AsObject();
        template.Remove("deviceId");
        template.Remove("interactiveSessions");
        template.Remove("machineCertificate");
        using var templateDocument = JsonDocument.Parse(
            template.ToJsonString());
        var anchor = Convert.ToBase64String(certificate.Root.RawData);
        var policy = Policy();
        return new GenericPreEnrollmentConfiguration(
            1,
            GenericPreEnrollmentConfiguration.ExpectedKind,
            new Uri("https://secure-transmission.local:8443/api/v1/"),
            "secure-transmission.local",
            [anchor],
            [anchor],
            new GenericPreEnrollmentNetworkPolicyConfiguration(
                policy.PolicyGeneration,
                policy.ControlEndpoints
                    .Select(endpoint =>
                        new GenericPreEnrollmentControlEndpoint(
                            endpoint.Role.ToString(),
                            endpoint.Address,
                            endpoint.Port))
                    .ToArray(),
                policy.BootstrapDnsEndpoints
                    .Select(endpoint => endpoint.Address)
                    .ToArray(),
                policy.ApplicationPaths
                    .Select(application =>
                        new GenericPreEnrollmentApplicationPath(
                            application.Role.ToString(),
                            application.ExecutablePath))
                    .ToArray()),
            templateDocument.RootElement.Clone(),
            assuranceMode,
            assuranceMode == MachineCertificateAssuranceMode.RaVerified
                ? "ra-verifier-2026"
                : null);
    }

    private static PreEnrollmentNetworkPolicy Policy() =>
        new(
            1,
            [
                new ControlEndpoint(
                    ControlEndpointRole.PolicyControlPlane,
                    "192.168.50.10",
                    8443),
                new ControlEndpoint(
                    ControlEndpointRole.OidcInteractiveBrowser,
                    "192.168.50.10",
                    8443),
                new ControlEndpoint(
                    ControlEndpointRole.DeviceEnrollment,
                    "192.168.50.10",
                    8443),
                new ControlEndpoint(
                    ControlEndpointRole.CertificateTrust,
                    "192.168.50.10",
                    8443),
            ],
            [new BootstrapDnsEndpoint("1.1.1.1")],
            [
                new KillSwitchApplicationPath(
                    KillSwitchApplicationRole.ClientService,
                    @"C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe"),
                new KillSwitchApplicationPath(
                    KillSwitchApplicationRole.OidcInteractiveBrowser,
                    @"C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Ui.exe"),
            ]);

    private static string BootstrapAuthorization(
        long issuedAtUnixSeconds = IssuedAtUnixSeconds,
        long expiresAtUnixSeconds = ExpiresAtUnixSeconds) =>
        $"stb1.{DeviceId:D}.{issuedAtUnixSeconds}.{expiresAtUnixSeconds}.{new string('a', 22)}.{new string('b', 43)}";

    private static string ValidCommissioningResponse(bool extraMember = false)
    {
        var payload = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["kind"] =
                "secure-transmission.windows-client.one-time-commissioning.v1",
            ["commissioning_authorization"] = BootstrapAuthorization(),
            ["expires_at"] = ServerTimestamp(ExpiresAtUnixSeconds),
        };
        if (extraMember)
        {
            payload["unexpected"] = true;
        }

        return JsonSerializer.Serialize(payload);
    }

    private static string ServerTimestamp(long unixTimeSeconds) =>
        DateTimeOffset
            .FromUnixTimeSeconds(unixTimeSeconds)
            .UtcDateTime
            .ToString(
                "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                CultureInfo.InvariantCulture);

    private static HttpResponseMessage JsonResponse(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(
                json,
                Encoding.UTF8,
                "application/json"),
        };
}
