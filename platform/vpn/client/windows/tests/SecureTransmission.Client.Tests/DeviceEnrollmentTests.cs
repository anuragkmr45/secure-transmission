using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Enrollment;
using SecureTransmission.Client.Security;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace SecureTransmission.Client.Tests;

public sealed class DeviceEnrollmentTests
{
    private static readonly Guid DeviceId = Guid.Parse("13070a39-d996-43b5-b71e-6f969bcdb02c");
    private static readonly string IkeIdentity =
        $"st-{DeviceId:N}-{new string('a', 26)}";

    [Fact]
    public void DeviceIkeIdentity_MatchesServerAndGatewayCanonicalVector()
    {
        var identity = DeviceIkeIdentity.FromSerial(
            Guid.Parse("33333333-3333-4333-8333-333333333333"),
            "00112233445566778899aabbccddeeff");

        Assert.Equal(
            "st-33333333333343338333333333333333-aaisem2ekvthpcezvk54zxpo74",
            identity);
    }

    [Fact]
    public async Task Enroll_UsesNonExportableTpmKeyAndPublicCertificateChain()
    {
        var keyStore = new FakeKeyStore(ValidKey());
        var client = new FakeEnrollmentClient();
        var chainValidator = new FakeChainValidator();
        var coordinator = new DeviceEnrollmentCoordinator(
            keyStore,
            new FakeAttestationProvider(hasEvidence: true),
            client,
            chainValidator,
            "test-ra-key");

        var installed = await coordinator.EnrollAsync(
            new DeviceCertificateRequest(DeviceId, "pc-023.campus.example", true),
            new BootstrapAuthorization("short-lived-one-use-token"));

        Assert.Equal("AABBCC", installed.Thumbprint);
        Assert.True(client.Called);
        Assert.NotNull(client.Submission?.Attestation);
        Assert.Equal(DeviceId, client.Submission?.DeviceId);
        Assert.True(chainValidator.Called);
        Assert.True(keyStore.Installed);
        Assert.False(keyStore.Deleted);
    }

    [Fact]
    public async Task Enroll_RejectsExportableKeyAndDeletesIt()
    {
        var keyStore = new FakeKeyStore(ValidKey() with { IsExportable = true });
        var client = new FakeEnrollmentClient();
        var coordinator = new DeviceEnrollmentCoordinator(
            keyStore,
            new FakeAttestationProvider(hasEvidence: true),
            client,
            new FakeChainValidator(),
            "test-ra-key");

        await Assert.ThrowsAsync<SecurityInvariantException>(() => coordinator.EnrollAsync(
            new DeviceCertificateRequest(DeviceId, "pc-023.campus.example", true),
            new BootstrapAuthorization("short-lived-one-use-token")));

        Assert.True(keyStore.Deleted);
        Assert.False(client.Called);
        Assert.False(keyStore.Installed);
    }

    [Fact]
    public async Task Enroll_FailsClosedWhenRequiredAttestationIsUnavailable()
    {
        var keyStore = new FakeKeyStore(ValidKey());
        var client = new FakeEnrollmentClient();
        var coordinator = new DeviceEnrollmentCoordinator(
            keyStore,
            new FakeAttestationProvider(hasEvidence: false),
            client,
            new FakeChainValidator(),
            "test-ra-key");

        await Assert.ThrowsAsync<SecurityInvariantException>(() => coordinator.EnrollAsync(
            new DeviceCertificateRequest(DeviceId, "pc-023.campus.example", true),
            new BootstrapAuthorization("short-lived-one-use-token")));

        Assert.True(keyStore.Deleted);
        Assert.False(client.Called);
    }

    [Fact]
    public async Task Enroll_FailsClosedWhenServerOmitsAttestationVerificationReceipt()
    {
        var keyStore = new FakeKeyStore(ValidKey());
        var coordinator = new DeviceEnrollmentCoordinator(
            keyStore,
            new FakeAttestationProvider(hasEvidence: true),
            new FakeEnrollmentClient(includeReceipt: false),
            new FakeChainValidator(),
            "test-ra-key");

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.EnrollWithVerificationAsync(
                new DeviceCertificateRequest(
                    DeviceId,
                    "pc-023.campus.example",
                    RequireTpmAttestation: true),
                new BootstrapAuthorization("short-lived-one-use-token")));

        Assert.True(keyStore.Deleted);
        Assert.False(keyStore.Installed);
    }

    [Fact]
    public async Task Enroll_FailsClosedWhenReceiptUsesUnpinnedRaVerifierKey()
    {
        var keyStore = new FakeKeyStore(ValidKey());
        var coordinator = new DeviceEnrollmentCoordinator(
            keyStore,
            new FakeAttestationProvider(hasEvidence: true),
            new FakeEnrollmentClient(receiptKeyId: "different-ra-key"),
            new FakeChainValidator(),
            "test-ra-key");

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.EnrollWithVerificationAsync(
                new DeviceCertificateRequest(
                    DeviceId,
                    "pc-023.campus.example",
                    RequireTpmAttestation: true),
                new BootstrapAuthorization("short-lived-one-use-token")));

        Assert.True(keyStore.Deleted);
        Assert.False(keyStore.Installed);
    }

    [Fact]
    public async Task Enroll_FailsBeforeKeyCreationWhenRaVerifierKeyIsNotPinned()
    {
        var keyStore = new FakeKeyStore(ValidKey());
        var coordinator = new DeviceEnrollmentCoordinator(
            keyStore,
            new FakeAttestationProvider(hasEvidence: true),
            new FakeEnrollmentClient(),
            new FakeChainValidator(),
            expectedAttestationKeyId: null);

        await Assert.ThrowsAsync<SecurityInvariantException>(() =>
            coordinator.EnrollWithVerificationAsync(
                new DeviceCertificateRequest(
                    DeviceId,
                    "pc-023.campus.example",
                    RequireTpmAttestation: true),
                new BootstrapAuthorization("short-lived-one-use-token")));

        Assert.False(keyStore.Created);
        Assert.False(keyStore.Installed);
    }

    [Fact]
    public async Task Enroll_DeletesKeyWhenReturnedChainFailsCommissionedValidation()
    {
        var keyStore = new FakeKeyStore(ValidKey());
        var client = new FakeEnrollmentClient();
        var coordinator = new DeviceEnrollmentCoordinator(
            keyStore,
            new FakeAttestationProvider(hasEvidence: true),
            client,
            new FakeChainValidator(reject: true),
            "test-ra-key");

        await Assert.ThrowsAsync<SecurityInvariantException>(() => coordinator.EnrollAsync(
            new DeviceCertificateRequest(DeviceId, "pc-023.campus.example", true),
            new BootstrapAuthorization("short-lived-one-use-token")));

        Assert.True(keyStore.Deleted);
        Assert.False(keyStore.Installed);
    }

    [Fact]
    public async Task IssuedChainValidator_AcceptsOnlyCommissionedRootAndDeviceSan()
    {
        await using var revocationServer = new LocalCertificateRevocationListServer();
        using var valid = DeviceCertificateFixture.Create(
            DeviceId,
            "pc-023.campus.example",
            revocationServer.Uri);
        revocationServer.SetResponse(valid.CertificateRevocationList);
        using var wrongRoot = DeviceCertificateFixture.Create(
            DeviceId,
            "pc-023.campus.example",
            revocationServer.Uri);
        using var wrongDevice = DeviceCertificateFixture.Create(
            Guid.Parse("88d70b25-a172-491d-a403-89a0cba00912"),
            "pc-023.campus.example",
            revocationServer.Uri);
        var validator = new IssuedDeviceCertificateChainValidator(
            [valid.Root.RawDataMemory],
            X509RevocationMode.Online);
        var wrongRootValidator = new IssuedDeviceCertificateChainValidator(
            [wrongRoot.Root.RawDataMemory],
            X509RevocationMode.Online);
        var request = new DeviceCertificateRequest(
            DeviceId,
            "pc-023.campus.example",
            RequireTpmAttestation: true);

        validator.Validate(request, valid.IssuedChain());

        Assert.Throws<SecurityInvariantException>(
            () => wrongRootValidator.Validate(request, valid.IssuedChain()));
        Assert.Throws<SecurityInvariantException>(
            () => validator.Validate(request, wrongDevice.IssuedChain()));
    }

    [Fact]
    public void IssuedChainValidator_AcceptsLocalPinnedChainWithoutRevocationEndpointWhenNoCheck()
    {
        using var local = DeviceCertificateFixture.Create(
            DeviceId,
            "pc-023.campus.example");
        var validator = new IssuedDeviceCertificateChainValidator(
            [local.Root.RawDataMemory],
            X509RevocationMode.NoCheck);
        var request = new DeviceCertificateRequest(
            DeviceId,
            "pc-023.campus.example",
            RequireTpmAttestation: false);

        validator.Validate(request, local.IssuedChain());
    }

    [Fact]
    public void TpmKeyStore_InstallLeafValidatorRequiresEndEntityDigitalSignatureAndDeviceSan()
    {
        using var deviceKey = RSA.Create(2048);
        var request = new DeviceCertificateRequest(
            DeviceId,
            "pc-023.campus.example",
            RequireTpmAttestation: true);
        using var valid = CreateInstallLeaf(
            deviceKey,
            DeviceId,
            "pc-023.campus.example");
        using var caLeaf = CreateInstallLeaf(
            deviceKey,
            DeviceId,
            "pc-023.campus.example",
            isCertificateAuthority: true);
        using var missingDigitalSignature = CreateInstallLeaf(
            deviceKey,
            DeviceId,
            "pc-023.campus.example",
            includeDigitalSignature: false);
        using var wrongDeviceSan = CreateInstallLeaf(
            deviceKey,
            Guid.Parse("88d70b25-a172-491d-a403-89a0cba00912"),
            "pc-023.campus.example");

        CngTpmDeviceKeyStore.ValidateIssuedLeafForInstallation(
            request,
            valid,
            deviceKey);

        Assert.Throws<SecurityInvariantException>(
            () => CngTpmDeviceKeyStore.ValidateIssuedLeafForInstallation(
                request,
                caLeaf,
                deviceKey));
        Assert.Throws<SecurityInvariantException>(
            () => CngTpmDeviceKeyStore.ValidateIssuedLeafForInstallation(
                request,
                missingDigitalSignature,
                deviceKey));
        Assert.Throws<SecurityInvariantException>(
            () => CngTpmDeviceKeyStore.ValidateIssuedLeafForInstallation(
                request,
                wrongDeviceSan,
                deviceKey));
    }

    [Fact]
    public void BootstrapAuthorization_DoesNotLeakInStringRepresentation()
    {
        var authorization = new BootstrapAuthorization("secret-bootstrap-value");

        Assert.DoesNotContain("secret-bootstrap-value", authorization.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task HttpLifecycleClient_EnrollsWithBootstrapBearerAndStrictPublicCertificatePayload()
    {
        using var certificates = TestCertificateChain.Create("enroll.example.test");
        using var http = new HttpClient(new DelegateHttpMessageHandler(async (request, cancellationToken) =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            AssertPinnedHttp2(request);
            Assert.Equal(
                new Uri("https://enroll.example.test/api/v1/device-certificates/enroll"),
                request.RequestUri);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal("one-use-bootstrap", request.Headers.Authorization?.Parameter);
            Assert.Equal("application/json", request.Content?.Headers.ContentType?.MediaType);

            var body = await request.Content!
                .ReadAsByteArrayAsync(cancellationToken)
                .ConfigureAwait(true);
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            Assert.Equal(DeviceId, root.GetProperty("device_id").GetGuid());
            Assert.Equal(Base64Url([0x30, 0x01, 0x00]), root.GetProperty("csr_der").GetString());
            var attestation = root.GetProperty("attestation");
            Assert.Equal("windows-tpm-aik-v1", attestation.GetProperty("format").GetString());
            Assert.Equal(Base64Url([1, 2, 3]), attestation.GetProperty("statement").GetString());
            Assert.Equal("aik", attestation.GetProperty("metadata").GetProperty("kind").GetString());
            Assert.Equal(
                ["attestation", "csr_der", "device_id"],
                root.EnumerateObject()
                    .Select(property => property.Name)
                    .Order(StringComparer.Ordinal)
                    .ToArray());
            return CertificateResponse();
        }))
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var client = new HttpDeviceCertificateLifecycleClient(
            http,
            LifecycleConfiguration(certificates));

        var issued = await client.EnrollAsync(
            new EnrollmentSubmission(
                DeviceId,
                new byte[] { 0x30, 0x01, 0x00 },
                new TpmAttestationEvidence(
                    "windows-tpm-aik-v1",
                    new byte[] { 1, 2, 3 },
                    new Dictionary<string, string>
                    {
                        ["kind"] = "aik",
                    }),
                new BootstrapAuthorization("one-use-bootstrap")),
            CancellationToken.None);

        Assert.Equal([0x30, 0x02, 0x01], issued.LeafCertificateDer.ToArray());
        Assert.Equal(
            [0x30, 0x02, 0x02],
            Assert.Single(issued.IssuerCertificatesDer).ToArray());
        Assert.Equal(IkeIdentity, issued.IkeIdentity);
    }

    [Fact]
    public async Task HttpLifecycleClient_RenewsAndRevokesOverDeviceBoundBrokerTransport()
    {
        using var certificates = TestCertificateChain.Create("enroll.example.test");
        var requests = new List<HttpRequestMessage>();
        using var client = MutualTlsLifecycleClient(
            certificates,
            async (request, cancellationToken) =>
        {
            AssertPinnedHttp2(request);
            requests.Add(request);
            var body = await request.Content!
                .ReadAsStringAsync(cancellationToken)
                .ConfigureAwait(true);
            Assert.DoesNotContain("bootstrap", body, StringComparison.OrdinalIgnoreCase);
            Assert.Null(request.Headers.Authorization);

            if (request.RequestUri?.AbsolutePath.EndsWith("/renew", StringComparison.Ordinal) == true)
            {
                using var document = JsonDocument.Parse(body);
                Assert.Equal(
                    Thumbprint(),
                    document.RootElement.GetProperty(
                        "current_certificate_thumbprint_sha256").GetString());
                return CertificateResponse();
            }

            Assert.Equal(
                new Uri("https://enroll.example.test:9444/api/v1/device-certificates/revoke"),
                request.RequestUri);
            return new HttpResponseMessage(HttpStatusCode.NoContent)
            {
                Content = new ByteArrayContent([]),
            };
        });

        var renewed = await client.RenewAsync(
            new RenewalSubmission(
                DeviceId,
                Thumbprint(),
                new byte[] { 0x30, 0x01, 0x00 },
                Attestation: null),
            CancellationToken.None);
        await client.RevokeAsync(
            new DeviceCertificateRevocationRequest(
                DeviceId,
                Thumbprint(),
                "device-retired"),
            CancellationToken.None);

        Assert.Equal([0x30, 0x02, 0x01], renewed.LeafCertificateDer.ToArray());
        Assert.Equal(IkeIdentity, renewed.IkeIdentity);
        Assert.Collection(
            requests,
            request => Assert.Equal(
                new Uri("https://enroll.example.test:9444/api/v1/device-certificates/renew"),
                request.RequestUri),
            request => Assert.Equal(
                new Uri("https://enroll.example.test:9444/api/v1/device-certificates/revoke"),
                request.RequestUri));
    }

    [Fact]
    public async Task HttpLifecycleClient_ParsesStrictAttestationVerificationReceipt()
    {
        using var certificates = TestCertificateChain.Create("enroll.example.test");
        using var http = new HttpClient(new DelegateHttpMessageHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    JsonSerializer.Serialize(new
                    {
                        leaf_certificate_der = Base64Url([0x30, 0x02, 0x01]),
                        issuer_certificates_der = Array.Empty<string>(),
                        ike_identity = IkeIdentity,
                        attestation_verification = new
                        {
                            kind = "secure-transmission.device-enrollment-attestation-verification.v1",
                            verified = true,
                            verifier = "ra-signed-verdict-v1",
                            key_id = "ra-attestation-2026",
                            device_id = DeviceId,
                            csr_sha256 = new string('a', 64),
                            public_key_spki_sha256 = new string('b', 64),
                        },
                    }),
                    Encoding.UTF8,
                    "application/json"),
            })))
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var client = new HttpDeviceCertificateLifecycleClient(
            http,
            LifecycleConfiguration(certificates));

        var issued = await client.EnrollAsync(
            EnrollmentSubmission(),
            CancellationToken.None);

        var receipt = Assert.IsType<EnrollmentAttestationVerification>(
            issued.AttestationVerification);
        Assert.True(receipt.Verified);
        Assert.Equal(DeviceId, receipt.DeviceId);
        Assert.Equal("ra-attestation-2026", receipt.KeyId);
    }

    [Fact]
    public async Task HttpLifecycleClient_RejectsUnexpectedMembersAndRevocationBodies()
    {
        using var certificates = TestCertificateChain.Create("enroll.example.test");
        using var badJsonHttp = new HttpClient(new DelegateHttpMessageHandler((_, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    "{\"leaf_certificate_der\":\"MAIB\",\"issuer_certificates_der\":[],\"unexpected\":true}",
                    Encoding.UTF8,
                    "application/json"),
            };
            return Task.FromResult(response);
        }))
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var badJsonClient = new HttpDeviceCertificateLifecycleClient(
            badJsonHttp,
            LifecycleConfiguration(certificates));
        using var bodyClient = MutualTlsLifecycleClient(
            certificates,
            (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent)
            {
                Content = new StringContent("not-empty"),
            }));

        var malformed = await Assert.ThrowsAsync<DeviceCertificateLifecycleException>(
            () => badJsonClient.EnrollAsync(
                EnrollmentSubmission(),
                CancellationToken.None));
        var body = await Assert.ThrowsAsync<DeviceCertificateLifecycleException>(
            () => bodyClient.RevokeAsync(
                new DeviceCertificateRevocationRequest(
                    DeviceId,
                    Thumbprint(),
                    "key-compromised"),
                CancellationToken.None));

        Assert.Equal(
            "device_certificate_lifecycle_json_unexpected_member",
            malformed.SafeCode);
        Assert.Equal(
            "device_certificate_revocation_body_unexpected",
            body.SafeCode);
    }

    [Fact]
    public async Task HttpLifecycleClient_RejectsMissingOrWrongDeviceIkeIdentity()
    {
        using var certificates = TestCertificateChain.Create("enroll.example.test");
        foreach (var payload in new object[]
        {
            new
            {
                leaf_certificate_der = Base64Url([0x30, 0x02, 0x01]),
                issuer_certificates_der = Array.Empty<string>(),
            },
            new
            {
                leaf_certificate_der = Base64Url([0x30, 0x02, 0x01]),
                issuer_certificates_der = Array.Empty<string>(),
                ike_identity =
                    $"st-{Guid.Parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"):N}-{new string('a', 26)}",
            },
        })
        {
            using var http = new HttpClient(
                new DelegateHttpMessageHandler((_, _) =>
                    Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(
                            JsonSerializer.Serialize(payload),
                            Encoding.UTF8,
                            "application/json"),
                    })))
            {
                Timeout = Timeout.InfiniteTimeSpan,
            };
            using var client = new HttpDeviceCertificateLifecycleClient(
                http,
                LifecycleConfiguration(certificates));

            await Assert.ThrowsAsync<DeviceCertificateLifecycleException>(() =>
                client.EnrollAsync(
                    EnrollmentSubmission(),
                    CancellationToken.None));
        }
    }

    [Fact]
    public async Task HttpLifecycleClient_RejectsInvalidOrDuplicateIssuerCertificateMaterial()
    {
        var leaf = Base64Url([0x30, 0x02, 0x01]);
        var issuer = Base64Url([0x30, 0x02, 0x02]);
        var cases = new[]
        {
            JsonSerializer.Serialize(new
            {
                leaf_certificate_der = leaf,
                issuer_certificates_der = new object[] { 42 },
                ike_identity = IkeIdentity,
            }),
            JsonSerializer.Serialize(new
            {
                leaf_certificate_der = leaf,
                issuer_certificates_der = new[] { issuer, issuer },
                ike_identity = IkeIdentity,
            }),
            JsonSerializer.Serialize(new
            {
                leaf_certificate_der = leaf,
                issuer_certificates_der = new[] { leaf },
                ike_identity = IkeIdentity,
            }),
        };

        using var certificates = TestCertificateChain.Create("enroll.example.test");
        foreach (var json in cases)
        {
            using var http = new HttpClient(new DelegateHttpMessageHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json"),
                })))
            {
                Timeout = Timeout.InfiniteTimeSpan,
            };
            using var client = new HttpDeviceCertificateLifecycleClient(
                http,
                LifecycleConfiguration(certificates));

            var exception = await Assert.ThrowsAsync<DeviceCertificateLifecycleException>(
                () => client.EnrollAsync(
                    EnrollmentSubmission(),
                    CancellationToken.None));

            Assert.Equal(
                "device_certificate_enrollment_json_invalid",
                exception.SafeCode);
        }
    }

    private static DeviceKeyDescriptor ValidKey() =>
        new(
            "SecureTransmission.Device.test",
            DeviceKeyRequirements.TpmProvider,
            DeviceKeyRequirements.Algorithm,
            IsMachineKey: true,
            IsHardwareBacked: true,
            IsExportable: false);

    private static EnrollmentSubmission EnrollmentSubmission() =>
        new(
            DeviceId,
            new byte[] { 0x30, 0x01, 0x00 },
            Attestation: null,
            new BootstrapAuthorization("one-use-bootstrap"));

    private static DeviceCertificateLifecycleClientConfiguration LifecycleConfiguration(
        TestCertificateChain certificates,
        Uri? apiBaseUri = null) =>
        new(
            apiBaseUri ?? new Uri("https://enroll.example.test/api/v1/"),
            certificates.CreatePolicy(),
            TimeSpan.FromSeconds(5),
            8 * 1024);

    private static HttpDeviceCertificateLifecycleClient MutualTlsLifecycleClient(
        TestCertificateChain certificates,
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>
            callback)
    {
        var enrollmentHttp = new HttpClient(
            new DelegateHttpMessageHandler((_, _) =>
                throw new InvalidOperationException(
                    "The public enrollment transport must not handle post-enrollment requests.")))
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        return new HttpDeviceCertificateLifecycleClient(
            enrollmentHttp,
            LifecycleConfiguration(certificates),
            LifecycleConfiguration(
                certificates,
                new Uri("https://enroll.example.test:9444/api/v1/")),
            (deviceId, _) =>
            {
                Assert.Equal(DeviceId, deviceId);
                return Task.FromResult<IMutualTlsHttpTransport>(
                    new RecordingMutualTlsTransport(
                        new ProvenMachineCertificate(DeviceId, Thumbprint()),
                        callback));
            },
            ownsHttpClient: true);
    }

    private static HttpResponseMessage CertificateResponse() =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(
                JsonSerializer.Serialize(
                    new
                    {
                        leaf_certificate_der = Base64Url([0x30, 0x02, 0x01]),
                        issuer_certificates_der = new[]
                        {
                            Base64Url([0x30, 0x02, 0x02]),
                        },
                        ike_identity = IkeIdentity,
                    }),
                Encoding.UTF8,
                "application/json"),
        };

    private static string Thumbprint() => new('A', 64);

    private static void AssertPinnedHttp2(HttpRequestMessage request)
    {
        Assert.Equal(HttpVersion.Version20, request.Version);
        Assert.Equal(HttpVersionPolicy.RequestVersionExact, request.VersionPolicy);
    }

    private static X509Certificate2 CreateInstallLeaf(
        RSA deviceKey,
        Guid deviceId,
        string dnsName,
        bool isCertificateAuthority = false,
        bool includeDigitalSignature = true)
    {
        var now = DateTimeOffset.UtcNow;
        var request = new CertificateRequest(
            $"CN={deviceId:D}",
            deviceKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                isCertificateAuthority,
                false,
                0,
                critical: true));
        if (includeDigitalSignature)
        {
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature,
                    critical: true));
        }

        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection
                {
                    new("1.3.6.1.5.5.7.3.2", "Client Authentication"),
                },
                critical: true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        san.AddUri(new Uri($"urn:secure-transmission:device:{deviceId:D}"));
        request.CertificateExtensions.Add(san.Build(critical: false));
        return request.CreateSelfSigned(
            now.AddMinutes(-5),
            now.AddDays(7));
    }

    private static string Base64Url(ReadOnlySpan<byte> value) =>
        Convert.ToBase64String(value)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private sealed class FakeKeyStore(DeviceKeyDescriptor key) : IDeviceKeyStore
    {
        public bool Created { get; private set; }

        public bool Installed { get; private set; }

        public bool Deleted { get; private set; }

        public Task<DeviceKeyDescriptor> CreateAsync(
            DeviceKeyCreationRequest request,
            CancellationToken cancellationToken)
        {
            Created = true;
            return Task.FromResult(key);
        }

        public Task<ReadOnlyMemory<byte>> CreateCertificateSigningRequestAsync(
            DeviceKeyDescriptor descriptor,
            DeviceCertificateRequest request,
            CancellationToken cancellationToken) =>
            Task.FromResult<ReadOnlyMemory<byte>>(new byte[] { 0x30, 0x01, 0x00 });

        public Task<InstalledDeviceCertificate> InstallIssuedCertificateAsync(
            DeviceKeyDescriptor descriptor,
            DeviceCertificateRequest request,
            IssuedCertificateChain certificateChain,
            CancellationToken cancellationToken)
        {
            Installed = true;
            return Task.FromResult(
                new InstalledDeviceCertificate("AABBCC", DateTimeOffset.UtcNow.AddDays(30)));
        }

        public Task DeleteAsync(
            DeviceKeyDescriptor descriptor,
            CancellationToken cancellationToken)
        {
            Deleted = true;
            return Task.CompletedTask;
        }
    }

    private sealed class FakeAttestationProvider(bool hasEvidence) : ITpmAttestationProvider
    {
        public Task<TpmAttestationEvidence?> CreateEvidenceAsync(
            DeviceKeyDescriptor key,
            CancellationToken cancellationToken) =>
            Task.FromResult(
                hasEvidence
                    ? new TpmAttestationEvidence(
                        "test-only",
                        new byte[] { 1, 2, 3 },
                        new Dictionary<string, string>())
                    : null);
    }

    private sealed class FakeEnrollmentClient(
        bool includeReceipt = true,
        string receiptKeyId = "test-ra-key") :
        IDeviceEnrollmentClient
    {
        public bool Called { get; private set; }

        public EnrollmentSubmission? Submission { get; private set; }

        public Task<IssuedCertificateChain> EnrollAsync(
            EnrollmentSubmission submission,
            CancellationToken cancellationToken)
        {
            Called = true;
            Submission = submission;
            using var key = RSA.Create(2048);
            var request = new CertificateRequest(
                "CN=test-device",
                key,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddMinutes(-1),
                DateTimeOffset.UtcNow.AddDays(1));
            var verification = includeReceipt
                ? new EnrollmentAttestationVerification(
                    "secure-transmission.device-enrollment-attestation-verification.v1",
                    Verified: true,
                    "ra-signed-verdict-v1",
                    receiptKeyId,
                    submission.DeviceId,
                    Convert.ToHexString(SHA256.HashData(
                            submission.CertificateSigningRequest.Span))
                        .ToLowerInvariant(),
                    Convert.ToHexString(SHA256.HashData(
                            certificate.PublicKey.ExportSubjectPublicKeyInfo()))
                        .ToLowerInvariant())
                : null;
            return Task.FromResult(
                new IssuedCertificateChain(
                    certificate.RawData,
                    Array.Empty<ReadOnlyMemory<byte>>(),
                    verification));
        }
    }

    private sealed class FakeChainValidator(bool reject = false) :
        IIssuedDeviceCertificateChainValidator
    {
        public bool Called { get; private set; }

        public void Validate(
            DeviceCertificateRequest request,
            IssuedCertificateChain certificateChain)
        {
            Called = true;
            if (reject)
            {
                throw new SecurityInvariantException(
                    "The issued chain was rejected by test policy.");
            }
        }
    }

    private sealed class DeviceCertificateFixture : IDisposable
    {
        private readonly RSA _rootKey;
        private readonly RSA _leafKey;
        private readonly byte[]? _certificateRevocationList;

        private DeviceCertificateFixture(
            RSA rootKey,
            RSA leafKey,
            X509Certificate2 root,
            X509Certificate2 leaf,
            byte[]? certificateRevocationList)
        {
            _rootKey = rootKey;
            _leafKey = leafKey;
            Root = root;
            Leaf = leaf;
            _certificateRevocationList = certificateRevocationList;
        }

        public X509Certificate2 Root { get; }

        private X509Certificate2 Leaf { get; }

        public byte[] CertificateRevocationList =>
            _certificateRevocationList ??
                throw new InvalidOperationException(
                    "This fixture was created without a certificate revocation list.");

        public static DeviceCertificateFixture Create(
            Guid deviceId,
            string dnsName,
            Uri? certificateRevocationListUri = null)
        {
            var now = DateTimeOffset.UtcNow;
            var rootKey = RSA.Create(2048);
            var rootRequest = new CertificateRequest(
                "CN=Secure Transmission Device Test Root",
                rootKey,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            rootRequest.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(true, false, 0, true));
            rootRequest.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                    true));
            rootRequest.CertificateExtensions.Add(
                new X509SubjectKeyIdentifierExtension(
                    rootRequest.PublicKey,
                    critical: false));
            var root = rootRequest.CreateSelfSigned(
                now.AddDays(-1),
                now.AddDays(30));

            var leafKey = RSA.Create(2048);
            var leafRequest = new CertificateRequest(
                $"CN={deviceId:D}",
                leafKey,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            leafRequest.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(false, false, 0, true));
            leafRequest.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature,
                    critical: true));
            leafRequest.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(
                    new OidCollection
                    {
                        new("1.3.6.1.5.5.7.3.2", "Client Authentication"),
                    },
                    critical: true));
            if (certificateRevocationListUri is not null)
            {
                leafRequest.CertificateExtensions.Add(
                    CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(
                        [certificateRevocationListUri.AbsoluteUri],
                        critical: false));
            }
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(dnsName);
            san.AddUri(new Uri($"urn:secure-transmission:device:{deviceId:D}"));
            leafRequest.CertificateExtensions.Add(san.Build(critical: false));
            var serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7f;
            var leaf = leafRequest.Create(
                root,
                now.AddMinutes(-5),
                now.AddDays(7),
                serial);
            byte[]? certificateRevocationList = null;
            if (certificateRevocationListUri is not null)
            {
                var builder = new CertificateRevocationListBuilder();
                certificateRevocationList = builder.Build(
                    root,
                    BigInteger.One,
                    now.AddDays(1),
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1,
                    now.AddMinutes(-1));
            }

            return new DeviceCertificateFixture(
                rootKey,
                leafKey,
                root,
                leaf,
                certificateRevocationList);
        }

        public IssuedCertificateChain IssuedChain() =>
            new(Leaf.RawDataMemory, [Root.RawDataMemory]);

        public void Dispose()
        {
            Leaf.Dispose();
            Root.Dispose();
            _leafKey.Dispose();
            _rootKey.Dispose();
        }
    }
}
