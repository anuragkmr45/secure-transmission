using System.Globalization;
using System.ComponentModel;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SecureTransmission.Client.Authentication;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Ipc;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Enrollment;
using SecureTransmission.Client.Platform.Windows.Firewall;
using SecureTransmission.Client.Platform.Windows.Ipc;
using SecureTransmission.Client.Service;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Tests;

public sealed class ClientServiceConfigurationTests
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

    [Fact]
    public void Parse_AcceptsCompleteStrictConfiguration()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);

        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        Assert.Equal(source.DeviceId, validated.Source.DeviceId);
        Assert.Equal(
            "gateway-primary",
            Assert.Single(
                validated.Source.NetworkPolicy.TunnelGatewayEndpoints).GatewayId);
        Assert.Equal(
            "idp.example.test",
            validated.OidcTlsPolicy.ExpectedServerName);
        Assert.Equal(
            "broker.example.test",
            validated.BrokerTlsPolicy.ExpectedServerName);
        Assert.Equal(
            "enroll.example.test",
            validated.CertificateLifecycleTlsPolicy.ExpectedServerName);
        Assert.Equal(
            source.NetworkPolicy.PolicyGeneration,
            validated.Source.NetworkPolicy.PolicyGeneration);
        Assert.Equal(2, validated.AuthorizedInteractiveSessions.Count);
        Assert.Equal(
            [2, 3],
            validated.AuthorizedInteractiveSessions
                .Select(session => session.ExpectedSessionId)
                .ToArray());
        Assert.NotNull(validated.MachineCertificateConfiguration);
        Assert.Equal(
            certificate.Leaf.GetCertHashString(HashAlgorithmName.SHA256),
            validated.MachineCertificateConfiguration
                .CertificateThumbprintSha256);
        Assert.Equal(20, validated.MaximumConsecutiveRejectedPeers);
        Assert.Equal(
            LocalIpcSessionDiscoveryMode.CommissionedStatic,
            validated.SessionDiscoveryMode);
    }

    [Fact]
    public void Parse_AcceptsExplicitNoCheckRevocationForLocalPinnedConfiguration()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        source = source with
        {
            OidcTls = source.OidcTls with
            {
                RevocationMode = X509RevocationMode.NoCheck,
            },
            BrokerTls = source.BrokerTls with
            {
                RevocationMode = X509RevocationMode.NoCheck,
            },
            CertificateLifecycle = source.CertificateLifecycle with
            {
                Tls = source.CertificateLifecycle.Tls with
                {
                    RevocationMode = X509RevocationMode.NoCheck,
                },
                IssuedCertificateRevocationMode = X509RevocationMode.NoCheck,
            },
        };

        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        Assert.Equal(X509RevocationMode.NoCheck, validated.OidcTlsPolicy.RevocationMode);
        Assert.Equal(X509RevocationMode.NoCheck, validated.BrokerTlsPolicy.RevocationMode);
        Assert.Equal(
            X509RevocationMode.NoCheck,
            validated.CertificateLifecycleTlsPolicy.RevocationMode);
    }

    [Fact]
    public void Parse_AcceptsOnlyExplicitDemoLocalCaHardwareKeyAssuranceWithoutAttestationClaim()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            MachineCertificate = Configuration(certificate).MachineCertificate with
            {
                EnrollmentAttestationVerified = false,
                AssuranceMode =
                    MachineCertificateAssuranceMode.DemoLocalCaHardwareKey,
            },
        };

        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));
        var machineCertificate = Assert.IsType<
            MachineTunnelCertificateSelectorConfiguration>(
                validated.MachineCertificateConfiguration);

        Assert.False(machineCertificate.EnrollmentAttestationVerified);
        Assert.Equal(
            MachineCertificateAssuranceMode.DemoLocalCaHardwareKey,
            machineCertificate.AssuranceMode);
    }

    [Fact]
    public void Parse_AcceptsStrictApplicationCatalogProjection()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            ApplicationCatalog =
            [
                new ClientApplicationCatalogEntry(
                    "77777777-7777-4777-8777-777777777777",
                    "Finance Portal",
                    new Uri("https://finance.campus.internal/"),
                    "finance.campus.internal",
                    42,
                    Available: true,
                    UnavailableReason: null,
                    "APP_FINANCE"),
            ],
        };

        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        var item = Assert.Single(validated.ApplicationCatalog);
        Assert.Equal(
            "77777777-7777-4777-8777-777777777777",
            item.ApplicationId);
        Assert.Equal("available", item.State);
    }

    [Fact]
    public void Parse_RejectsUnsafeApplicationCatalogProjection()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            ApplicationCatalog =
            [
                new ClientApplicationCatalogEntry(
                    "finance-portal",
                    "Finance Portal",
                    new Uri("https://evil.example.test/"),
                    "finance.campus.internal",
                    42,
                    Available: true,
                    UnavailableReason: null,
                    "APP_FINANCE"),
            ],
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(Encode(source)));

        Assert.Equal("application_catalog_invalid", exception.SafeCode);
    }

    [Fact]
    public void Parse_RejectsDuplicateAndUnknownProperties()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var json = Encoding.UTF8.GetString(Encode(Configuration(certificate)));
        var duplicate = json.Replace(
            "{\"schemaVersion\":1,",
            "{\"schemaVersion\":1,\"schemaVersion\":1,",
            StringComparison.Ordinal);
        var unknown = json.Replace(
            "{\"schemaVersion\":1,",
            "{\"unknown\":true,\"schemaVersion\":1,",
            StringComparison.Ordinal);

        var duplicateException = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encoding.UTF8.GetBytes(duplicate)));
        var unknownException = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encoding.UTF8.GetBytes(unknown)));

        Assert.Equal(
            "configuration_duplicate_property",
            duplicateException.SafeCode);
        Assert.Equal("configuration_invalid", unknownException.SafeCode);
    }

    [Theory]
    [InlineData(
        "{\"schemaVersion\":1,",
        "{\"pfxPassword\":\"never\",\"schemaVersion\":1,")]
    [InlineData(
        "\"machineCertificate\":{",
        "\"machineCertificate\":{\"privateKeyPem\":\"never\",")]
    [InlineData(
        "\"certificateLifecycle\":{",
        "\"certificateLifecycle\":{\"clientBundlePassword\":\"never\",")]
    [InlineData(
        "\"broker\":{",
        "\"broker\":{\"pkcs12Bundle\":\"never\",")]
    [InlineData(
        "\"localIpc\":{",
        "\"localIpc\":{\"qrngSeed\":\"demo-only-seed\",")]
    public void Parse_RejectsForbiddenSecretMaterialPropertyNames(
        string oldValue,
        string newValue)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var json = Encoding.UTF8.GetString(Encode(Configuration(certificate)))
            .Replace(oldValue, newValue, StringComparison.Ordinal);

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encoding.UTF8.GetBytes(json)));

        Assert.Equal(
            "configuration_forbidden_secret_material",
            exception.SafeCode);
    }

    [Theory]
    [InlineData(
        "\"expectedServerName\":\"idp.example.test\"",
        "\"expectedServerName\":\"-----BEGIN PRIVATE KEY-----\\nnever\\n-----END PRIVATE KEY-----\"")]
    [InlineData(
        "\"executablePath\":\"C:\\\\Program Files\\\\Secure Transmission\\\\SecureTransmission.IpsecClient.exe\"",
        "\"executablePath\":\"client bundle password supplied by administrator\"")]
    [InlineData(
        "\"expectedServerName\":\"broker.example.test\"",
        "\"expectedServerName\":\"dummyseed-from-qrng\"")]
    public void Parse_RejectsForbiddenSecretMaterialStringValues(
        string oldValue,
        string newValue)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var json = Encoding.UTF8.GetString(Encode(Configuration(certificate)))
            .Replace(oldValue, newValue, StringComparison.Ordinal);

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encoding.UTF8.GetBytes(json)));

        Assert.Equal(
            "configuration_forbidden_secret_material",
            exception.SafeCode);
    }

    [Fact]
    public void Parse_RejectsNumericEnumCoercion()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var json = Encoding.UTF8.GetString(Encode(Configuration(certificate)));
        var numericProtocol = json.Replace(
            "\"protocol\":\"ikev2\"",
            "\"protocol\":1",
            StringComparison.Ordinal);

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encoding.UTF8.GetBytes(numericProtocol)));

        Assert.Equal("configuration_invalid", exception.SafeCode);
    }

    [Fact]
    public void Parse_RejectsSecurityProfileAndExecutableInventoryMismatch()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var invalidProfile = source with
        {
            ApprovedSecurityProfileId = "invalid profile",
        };
        var invalidInventory = source with
        {
            ExecutableInventory =
            [
                .. source.ExecutableInventory.Skip(1),
                source.ExecutableInventory[0] with
                {
                    ExecutablePath =
                        @"C:\Program Files\Secure Transmission\not-commissioned.exe",
                },
            ],
        };

        var profileException = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(invalidProfile)));
        var inventoryException = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(invalidInventory)));
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));
        var executableException = Assert.Throws<ServiceConfigurationException>(
            () => validated.Source.ValidateRuntimeExecutablePath(
                @"C:\Windows\System32\not-the-service.exe"));

        Assert.Equal("configuration_invalid", profileException.SafeCode);
        Assert.Equal("network_policy_invalid", inventoryException.SafeCode);
        Assert.Equal(
            "service_executable_inventory_mismatch",
            executableException.SafeCode);
    }

    [Fact]
    public void Parse_RejectsACommissionedPolicyWithAStaleTunnelInterfaceIndex()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var exception = Assert.Throws<ServiceConfigurationException>(() =>
            ClientServiceConfigurationLoader.Parse(
                Encode(source with
                {
                    NetworkPolicy = source.NetworkPolicy with
                    {
                        TunnelInterfaceIndex = 42,
                    },
                })));

        Assert.Equal("network_policy_invalid", exception.SafeCode);
    }

    [Theory]
    [InlineData(@"SecureTransmission.VpnClient.Service.exe")]
    [InlineData(@"\\server\share\SecureTransmission.VpnClient.Service.exe")]
    [InlineData(@"\\?\C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe")]
    [InlineData(@"C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe:evil")]
    [InlineData(@"C:\Program Files\Secure Transmission\..\Secure Transmission\SecureTransmission.VpnClient.Service.exe")]
    [InlineData(@"C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.dll")]
    public void Parse_RejectsUnsafeExecutableInventoryPaths(string executablePath)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var invalidInventory = source.ExecutableInventory
            .Select((entry, index) =>
                index == 0
                    ? entry with { ExecutablePath = executablePath }
                    : entry)
            .ToArray();

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(source with { ExecutableInventory = invalidInventory })));

        Assert.Equal("network_policy_invalid", exception.SafeCode);
    }

    [Fact]
    public void Parse_RejectsIkev2IpsecExecutableOutsideTunnelTransportRole()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            Ikev2Ipsec = new Ikev2IpsecServiceConfiguration(
                @"C:\Tools\SecureTransmission.IpsecClient.exe",
                5,
                AdmissionServerTrustAnchorSha256:
                    TestAdmissionTrustAnchorSha256()),
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(Encode(source)));

        Assert.Equal("ikev2_ipsec_driver_invalid", exception.SafeCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("AAAAAAAA")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000")]
    public void Parse_RejectsMissingOrNonCanonicalAdmissionServerTrustAnchor(
        string trustAnchorSha256)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            Ikev2Ipsec = Configuration(certificate).Ikev2Ipsec with
            {
                AdmissionServerTrustAnchorSha256 = trustAnchorSha256,
            },
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(Encode(source)));

        Assert.Equal("ikev2_ipsec_driver_invalid", exception.SafeCode);
    }

    [Fact]
    public void RuntimeExecutableInventory_RequiresExactFileDigestsAndPublishers()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var validated = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));
        var matchingEvidence = new RecordingExecutableEvidenceProvider(
            validated.Source.ExecutableInventory.ToDictionary(
                entry => entry.ExecutablePath,
                entry => new ExecutableInventoryEvidence(
                    entry.Sha256,
                    entry.PublisherSha256Thumbprints[0]),
                StringComparer.OrdinalIgnoreCase));
        var mismatchedEvidence = new RecordingExecutableEvidenceProvider(
            validated.Source.ExecutableInventory.ToDictionary(
                entry => entry.ExecutablePath,
                entry => new ExecutableInventoryEvidence(
                    new string('a', 64),
                    entry.PublisherSha256Thumbprints[0]),
                StringComparer.OrdinalIgnoreCase));
        var unapprovedPublisherEvidence = new RecordingExecutableEvidenceProvider(
            validated.Source.ExecutableInventory.ToDictionary(
                entry => entry.ExecutablePath,
                entry => new ExecutableInventoryEvidence(
                    entry.Sha256,
                    new string('b', 64)),
                StringComparer.OrdinalIgnoreCase));

        validated.Source.ValidateRuntimeExecutableInventory(matchingEvidence);
        var healthyInspection =
            validated.Source.InspectRuntimeExecutableInventory(matchingEvidence);
        var failedInspection =
            validated.Source.InspectRuntimeExecutableInventory(
                unapprovedPublisherEvidence);
        var digestException = Assert.Throws<ServiceConfigurationException>(
            () => validated.Source.ValidateRuntimeExecutableInventory(
                mismatchedEvidence));
        var publisherException = Assert.Throws<ServiceConfigurationException>(
            () => validated.Source.ValidateRuntimeExecutableInventory(
                unapprovedPublisherEvidence));

        Assert.Equal(
            validated.Source.ExecutableInventory
                .Select(entry => entry.ExecutablePath)
                .Concat(
                    validated.Source.ExecutableInventory.Select(
                        entry => entry.ExecutablePath)),
            matchingEvidence.RequestedPaths);
        Assert.True(healthyInspection.IsValid);
        Assert.Equal("ok", healthyInspection.StatusCode);
        Assert.Equal(
            0,
            Program.ExecutableInventoryExitCodeForTest(healthyInspection));
        Assert.False(failedInspection.IsValid);
        Assert.Equal(
            "executable_inventory_publisher_mismatch",
            failedInspection.StatusCode);
        Assert.Equal(
            78,
            Program.ExecutableInventoryExitCodeForTest(failedInspection));
        Assert.Equal(
            "executable_inventory_digest_mismatch",
            digestException.SafeCode);
        Assert.Equal(
            "executable_inventory_publisher_mismatch",
            publisherException.SafeCode);
    }

    [Fact]
    public void InstallerManifest_AcceptsPackageEvidenceMatchingCommissionedClient()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));
        const string configurationPath =
            @"C:\ProgramData\Secure Transmission\client-service.json";

        var validation = InstallerManifestVerifier.ParseAndValidate(
            Encode(InstallerManifest(source, configurationPath)),
            validated,
            configurationPath);

        Assert.True(validation.IsValid);
        Assert.Equal("ok", validation.StatusCode);
        Assert.Empty(validation.Failures);
        Assert.Equal(0, Program.InstallerManifestExitCodeForTest(validation));
    }

    [Fact]
    public void InstallerManifest_RejectsExecutableInventoryMismatch()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));
        const string configurationPath =
            @"C:\ProgramData\Secure Transmission\client-service.json";
        var manifest = InstallerManifest(source, configurationPath) with
        {
            ExecutableInventory =
            [
                source.ExecutableInventory[0] with
                {
                    Sha256 = new string('a', 64),
                },
                .. source.ExecutableInventory.Skip(1),
            ],
        };

        var validation = InstallerManifestVerifier.ParseAndValidate(
            Encode(manifest),
            validated,
            configurationPath);

        Assert.False(validation.IsValid);
        Assert.Equal(
            "installer_manifest_executable_inventory_mismatch",
            validation.StatusCode);
        Assert.Equal(78, Program.InstallerManifestExitCodeForTest(validation));
    }

    [Fact]
    public void InstallerManifest_RejectsUnsafeUninstallLifecycle()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));
        const string configurationPath =
            @"C:\ProgramData\Secure Transmission\client-service.json";
        var manifest = InstallerManifest(source, configurationPath) with
        {
            Uninstall = InstallerManifest(source, configurationPath).Uninstall with
            {
                RevokesTunnelAndClosesIpcBeforeRemovingFilters = false,
            },
        };

        var validation = InstallerManifestVerifier.ParseAndValidate(
            Encode(manifest),
            validated,
            configurationPath);

        Assert.False(validation.IsValid);
        Assert.Equal(
            "installer_manifest_uninstall_lifecycle_unsafe",
            validation.StatusCode);
    }

    [Fact]
    public void WfpUninstallCleanupExitCode_RequiresSuccessfulCleanup()
    {
        Assert.Equal(
            0,
            Program.WfpUninstallCleanupExitCodeForTest(
                new WfpUninstallCleanupResult(
                    true,
                    DeletedFilterCount: 4,
                    ProviderRemoved: true,
                    SubLayerRemoved: true,
                    "ok")));
        Assert.Equal(
            78,
            Program.WfpUninstallCleanupExitCodeForTest(
                new WfpUninstallCleanupResult(
                    false,
                    DeletedFilterCount: 0,
                    ProviderRemoved: false,
                    SubLayerRemoved: false,
                    "wfp_uninstall_cleanup_failed")));
    }

    [Fact]
    public void UninstallKeyVerifier_MatchesServerVectorAndAcceptsRotatedVersion()
    {
        var manifest = FixedUninstallAuthorizationManifest(version: 7);

        Assert.True(
            UninstallAuthorizationWorkflow.VerifyKey(
                manifest,
                Encoding.ASCII.GetBytes("004219")));
        Assert.False(
            UninstallAuthorizationWorkflow.VerifyKey(
                manifest,
                Encoding.ASCII.GetBytes("004218")));
        Assert.False(
            UninstallAuthorizationWorkflow.VerifyKey(
                manifest,
                Encoding.ASCII.GetBytes("4219")));
    }

    [Fact]
    public void DeviceInstallBinding_RequiresHostnameMacAndIpv4OnSameAdapter()
    {
        var manifest = FixedDeviceBindingManifest();
        var valid = DeviceInstallationBindingVerifier.Verify(
            manifest,
            new DeviceNetworkIdentity(
                manifest.Hostname,
                [
                    new DeviceNetworkAdapterIdentity(
                        manifest.MacAddress,
                        [manifest.Ipv4Address]),
                ]));
        var wrongHost = DeviceInstallationBindingVerifier.Verify(
            manifest,
            new DeviceNetworkIdentity(
                "other-client.example.test",
                [
                    new DeviceNetworkAdapterIdentity(
                        manifest.MacAddress,
                        [manifest.Ipv4Address]),
                ]));
        var splitIdentity = DeviceInstallationBindingVerifier.Verify(
            manifest,
            new DeviceNetworkIdentity(
                manifest.Hostname,
                [
                    new DeviceNetworkAdapterIdentity(
                        manifest.MacAddress,
                        ["192.0.2.99"]),
                    new DeviceNetworkAdapterIdentity(
                        "02:00:00:00:00:99",
                        [manifest.Ipv4Address]),
                ]));

        Assert.True(valid.IsValid);
        Assert.Equal("ok", valid.StatusCode);
        Assert.False(wrongHost.IsValid);
        Assert.Equal("device_install_hostname_mismatch", wrongHost.StatusCode);
        Assert.False(splitIdentity.IsValid);
        Assert.Equal(
            "device_install_network_identity_mismatch",
            splitIdentity.StatusCode);

        var wrongPackage = DeviceInstallationBindingVerifier.RequirePackageDevice(
            valid,
            "22222222-2222-4222-8222-222222222222");
        var exactPackage = DeviceInstallationBindingVerifier.RequirePackageDevice(
            valid,
            manifest.DeviceId.ToString("D"));
        Assert.False(wrongPackage.IsValid);
        Assert.Equal(
            "device_install_package_identity_mismatch",
            wrongPackage.StatusCode);
        Assert.True(exactPackage.IsValid);
    }

    [Fact]
    public void OptionalDeviceBindingMonitorKeepsGenericPackageUnbound()
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            $"secure-transmission-unbound-{Guid.NewGuid():N}.json");
        var deviceId = Guid.Parse(
            "11111111-1111-4111-8111-111111111111");
        try
        {
            var monitor = new OptionalDeviceInstallationBindingMonitor(
                path,
                deviceId);
            File.WriteAllText(path, "{}");

            var inspection = monitor.Inspect();

            Assert.False(monitor.IsEnforced);
            Assert.True(inspection.IsValid);
            Assert.Equal(
                "device_install_binding_not_configured",
                inspection.StatusCode);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void OptionalDeviceBindingMonitorDoesNotTreatDeletionAsOptOut()
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            $"secure-transmission-bound-{Guid.NewGuid():N}.json");
        var deviceId = Guid.Parse(
            "11111111-1111-4111-8111-111111111111");
        try
        {
            File.WriteAllText(path, "{}");
            var monitor = new OptionalDeviceInstallationBindingMonitor(
                path,
                deviceId);
            File.Delete(path);

            var inspection = monitor.Inspect();

            Assert.True(monitor.IsEnforced);
            Assert.False(inspection.IsValid);
            Assert.Equal(
                "device_install_binding_manifest_invalid",
                inspection.StatusCode);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void CommissionedPackageFailsClosedWhenBindingWasDeletedBeforeRestart()
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            $"secure-transmission-missing-binding-{Guid.NewGuid():N}.json");
        var monitor = new OptionalDeviceInstallationBindingMonitor(
            path,
            Guid.Parse("11111111-1111-4111-8111-111111111111"),
            allowUnboundPackage: false);

        var inspection = monitor.Inspect();

        Assert.True(monitor.IsEnforced);
        Assert.False(inspection.IsValid);
        Assert.Equal(
            "device_install_binding_manifest_invalid",
            inspection.StatusCode);
        Assert.Equal(
            CommissionedNetworkAdapterStatus.BindingInvalid,
            monitor.InspectApprovedNetworkAdapter());
    }

    [Fact]
    public void UninstallAuthorization_LocksFiveFailuresResetsAndConsumesReceipt()
    {
        var root = CreateUninstallAuthorizationTestDirectory();
        try
        {
            var paths = WriteUninstallAuthorizationTestManifests(root);
            var started = new DateTimeOffset(
                2026,
                8,
                4,
                12,
                0,
                0,
                TimeSpan.Zero);
            UninstallAuthorizationResult? result = null;
            for (var attempt = 0; attempt < 5; attempt++)
            {
                var keyFile = WriteUninstallKeyInput(root, "000000");
                result = UninstallAuthorizationWorkflow.AuthorizeFromKeyFile(
                    keyFile,
                    paths.Authorization,
                    paths.Binding,
                    paths.State,
                    paths.Receipt,
                    paths.Audit,
                    started.AddSeconds(attempt));
                Assert.False(File.Exists(keyFile));
            }

            Assert.NotNull(result);
            Assert.False(result.IsAuthorized);
            Assert.Equal("uninstall_key_locked", result.StatusCode);

            var lockedKeyFile = WriteUninstallKeyInput(root, "004219");
            result = UninstallAuthorizationWorkflow.AuthorizeFromKeyFile(
                lockedKeyFile,
                paths.Authorization,
                paths.Binding,
                paths.State,
                paths.Receipt,
                paths.Audit,
                started.AddMinutes(1));
            Assert.False(result.IsAuthorized);
            Assert.Equal("uninstall_key_locked", result.StatusCode);
            Assert.False(File.Exists(lockedKeyFile));

            var resetKeyFile = WriteUninstallKeyInput(root, "004219");
            result = UninstallAuthorizationWorkflow.AuthorizeFromKeyFile(
                resetKeyFile,
                paths.Authorization,
                paths.Binding,
                paths.State,
                paths.Receipt,
                paths.Audit,
                started.AddMinutes(16));
            Assert.True(result.IsAuthorized);
            Assert.False(File.Exists(resetKeyFile));
            Assert.True(File.Exists(paths.Receipt));

            var receipt =
                UninstallAuthorizationWorkflow.ValidateCleanupReceipt(
                    paths.Authorization,
                    paths.Binding,
                    paths.Receipt,
                    paths.Audit,
                    started.AddMinutes(16).AddSeconds(1));
            Assert.True(receipt.IsAuthorized);
            UninstallAuthorizationWorkflow.CompleteCleanup(
                paths.Receipt,
                paths.Audit,
                receipt.DeviceId,
                succeeded: true,
                "ok");
            Assert.False(File.Exists(paths.Receipt));
            Assert.DoesNotContain(
                "004219",
                File.ReadAllText(paths.Audit));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void UninstallAuthorization_FailsWhenPlaintextInputCannotBeDeleted()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var root = CreateUninstallAuthorizationTestDirectory();
        try
        {
            var paths = WriteUninstallAuthorizationTestManifests(root);
            var keyFile = WriteUninstallKeyInput(root, "004219");
            using var lockStream = new FileStream(
                keyFile,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read);

            var failure = Assert.Throws<ServiceConfigurationException>(() =>
                UninstallAuthorizationWorkflow.AuthorizeFromKeyFile(
                    keyFile,
                    paths.Authorization,
                    paths.Binding,
                    paths.State,
                    paths.Receipt,
                    paths.Audit,
                    DateTimeOffset.UtcNow));

            Assert.Equal("uninstall_key_file_delete_failed", failure.SafeCode);
            Assert.False(File.Exists(paths.Receipt));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task UninstallNetworkCleanup_ResetsBothDnsFamiliesThenRemovesTunnel()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var configuration = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));
        var events = new List<string>();
        var cleanup = new UninstallNetworkStateCleanup(
            new OrderedUninstallNetshRunner(events),
            new OrderedUninstallTunnelCleanup(events));

        var result = await cleanup.RestoreAsync(
            configuration,
            CancellationToken.None);

        Assert.True(result.IsValid);
        Assert.True(result.DnsResetToDhcp);
        Assert.True(result.TunnelProfileRemoved);
        Assert.Equal(2, result.TerminatedTunnelProcessCount);
        Assert.Equal(
            [
                "dns:interface ipv4 set dnsservers name=SecureTransmission Tunnel source=dhcp",
                "dns:interface ipv6 set dnsservers name=SecureTransmission Tunnel source=dhcp",
                "tunnel:remove",
            ],
            events);
    }

    [Fact]
    public async Task UninstallNetworkCleanup_AttemptsTunnelWhenDnsResetFails()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var configuration = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));
        var events = new List<string>();
        var cleanup = new UninstallNetworkStateCleanup(
            new OrderedUninstallNetshRunner(events, fail: true),
            new OrderedUninstallTunnelCleanup(events));

        var result = await cleanup.RestoreAsync(
            configuration,
            CancellationToken.None);

        Assert.False(result.IsValid);
        Assert.False(result.DnsResetToDhcp);
        Assert.True(result.TunnelProfileRemoved);
        Assert.Equal("uninstall_dns_reset_failed", result.StatusCode);
        Assert.Contains(
            "dns:interface ipv4 set dnsservers name=SecureTransmission Tunnel source=dhcp",
            events);
        Assert.Contains(
            "dns:interface ipv6 set dnsservers name=SecureTransmission Tunnel source=dhcp",
            events);
        Assert.Contains("tunnel:remove", events);
        Assert.Equal(78, Program.UninstallCleanupExitCodeForTest(
            result,
            new WfpUninstallCleanupResult(
                true,
                4,
                true,
                true,
                "ok")));
        Assert.Equal(78, Program.UninstallCleanupExitCodeForTest(
            new UninstallNetworkStateCleanupResult(
                true,
                true,
                true,
                0,
                "ok"),
            new WfpUninstallCleanupResult(
                true,
                4,
                true,
                true,
                "ok"),
            new LocalDeviceSecurityStateCleanupResult(
                false,
                false,
                true,
                "uninstall_device_security_state_removal_failed")));
    }

    private static UninstallAuthorizationManifest
        FixedUninstallAuthorizationManifest(int version = 1) =>
        new(
            1,
            UninstallAuthorizationWorkflow.ExpectedManifestKind,
            Guid.Parse("11111111-1111-4111-8111-111111111111"),
            UninstallAuthorizationWorkflow.ExpectedFormat,
            UninstallAuthorizationWorkflow.RequiredIterations,
            "ABEiM0RVZneImaq7zN3u_w",
            "8t7jlojA9QkmoNp_wMee0S7IZx0USpSPWdW5pYup_o0",
            version);

    private static DeviceInstallationBindingManifest
        FixedDeviceBindingManifest()
    {
        var deviceId =
            Guid.Parse("11111111-1111-4111-8111-111111111111");
        const string hostname = "client.example.test";
        const string ipv4Address = "192.0.2.10";
        const string macAddress = "02:00:00:00:00:10";
        return new DeviceInstallationBindingManifest(
            1,
            DeviceInstallationBindingVerifier.ExpectedKind,
            deviceId,
            hostname,
            ipv4Address,
            macAddress,
            DeviceInstallationBindingVerifier.ComputeDigest(
                deviceId,
                hostname,
                ipv4Address,
                macAddress));
    }

    private static string CreateUninstallAuthorizationTestDirectory()
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            $"secure-transmission-uninstall-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(path, "Uninstall Input"));
        return path;
    }

    private static (
        string Authorization,
        string Binding,
        string State,
        string Receipt,
        string Audit) WriteUninstallAuthorizationTestManifests(string root)
    {
        var authorization = Path.Combine(root, "uninstall-authorization.json");
        var binding = Path.Combine(root, "device-install-binding.json");
        File.WriteAllBytes(
            authorization,
            JsonSerializer.SerializeToUtf8Bytes(
                FixedUninstallAuthorizationManifest(),
                SerializerOptions));
        File.WriteAllBytes(
            binding,
            JsonSerializer.SerializeToUtf8Bytes(
                FixedDeviceBindingManifest(),
                SerializerOptions));
        return (
            authorization,
            binding,
            Path.Combine(root, "uninstall-attempt-state.json"),
            Path.Combine(root, "uninstall-authorization-receipt.json"),
            Path.Combine(root, "uninstall-audit.jsonl"));
    }

    private static string WriteUninstallKeyInput(string root, string value)
    {
        var path = Path.Combine(
            root,
            "Uninstall Input",
            $"uninstall-key-{Guid.NewGuid():N}.input");
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes(value));
        return path;
    }

    private sealed class OrderedUninstallNetshRunner(
        List<string> events,
        bool fail = false) : INetshCommandRunner
    {
        public Task RunAsync(
            IReadOnlyList<string> arguments,
            CancellationToken cancellationToken)
        {
            events.Add($"dns:{string.Join(' ', arguments)}");
            return fail
                ? Task.FromException(
                    new SecurityException("test-only DNS reset failure"))
                : Task.CompletedTask;
        }
    }

    private sealed class OrderedUninstallTunnelCleanup(List<string> events) :
        IUninstallTunnelProfileCleanup
    {
        public Task<(bool Removed, int TerminatedProcessCount)> RemoveAsync(
            Ikev2IpsecDriverConfiguration configuration,
            CancellationToken cancellationToken)
        {
            events.Add("tunnel:remove");
            return Task.FromResult((true, 2));
        }
    }

    [Theory]
    [InlineData(
        "{\"schemaVersion\":1,",
        "{\"pfxPassword\":\"never\",\"schemaVersion\":1,")]
    [InlineData(
        "\"configurationFile\":{",
        "\"configurationFile\":{\"clientBundlePassword\":\"never\",")]
    [InlineData(
        "\"service\":{",
        "\"service\":{\"privateKeyPem\":\"never\",")]
    [InlineData(
        "\"update\":{",
        "\"update\":{\"pkcs12Bundle\":\"never\",")]
    [InlineData(
        "\"uninstall\":{",
        "\"uninstall\":{\"dummySeed\":\"never\",")]
    public void InstallerManifest_RejectsForbiddenSecretMaterialPropertyNames(
        string oldValue,
        string newValue)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));
        const string configurationPath =
            @"C:\ProgramData\Secure Transmission\client-service.json";
        var json = Encoding.UTF8.GetString(
                Encode(InstallerManifest(source, configurationPath)))
            .Replace(oldValue, newValue, StringComparison.Ordinal);

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => InstallerManifestVerifier.ParseAndValidate(
                Encoding.UTF8.GetBytes(json),
                validated,
                configurationPath));

        Assert.Equal(
            "installer_manifest_forbidden_secret_material",
            exception.SafeCode);
    }

    [Theory]
    [InlineData(
        "\"productVersion\":\"1.0.0-demo.1\"",
        "\"productVersion\":\"pfxpassword-supplied-by-administrator\"")]
    [InlineData(
        "\"productName\":\"Secure Transmission VPN Client\"",
        "\"productName\":\"-----BEGIN OPENVPN STATIC KEY V1-----\"")]
    [InlineData(
        "\"startType\":\"Automatic\"",
        "\"startType\":\"pkcs12bundle\"")]
    public void InstallerManifest_RejectsForbiddenSecretMaterialStringValues(
        string oldValue,
        string newValue)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));
        const string configurationPath =
            @"C:\ProgramData\Secure Transmission\client-service.json";
        var json = Encoding.UTF8.GetString(
                Encode(InstallerManifest(source, configurationPath)))
            .Replace(oldValue, newValue, StringComparison.Ordinal);

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => InstallerManifestVerifier.ParseAndValidate(
                Encoding.UTF8.GetBytes(json),
                validated,
                configurationPath));

        Assert.Equal(
            "installer_manifest_forbidden_secret_material",
            exception.SafeCode);
    }

    [Fact]
    public void Parse_RejectsNonCanonicalTrustAnchorEncoding()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var invalidTls = source.OidcTls with
        {
            TrustAnchorsBase64Der =
            [
                Convert.ToBase64String(certificate.Root.RawData) + Environment.NewLine,
            ],
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(source with { OidcTls = invalidTls })));

        Assert.Equal("tls_anchor_invalid", exception.SafeCode);
    }

    [Fact]
    public void Parse_RejectsUnsafeMachineCertificateSelector()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var unsafeSelector = source.MachineCertificate with
        {
            StoreLocation = System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser,
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(source with { MachineCertificate = unsafeSelector })));

        Assert.Equal("machine_certificate_selector_invalid", exception.SafeCode);
    }

    [Theory]
    [InlineData("SecureTransmission.Device.195e2c78-002e-4c6b-9883-71f9e9289700.A1B2C3D4E5F60708")]
    [InlineData("SecureTransmission.Device.195e2c78002e4c6b988371f9e9289700.a1b2c3d4e5f60708")]
    [InlineData("SecureTransmission.Device.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.A1B2C3D4E5F60708")]
    [InlineData("OtherProduct.Device.195e2c78002e4c6b988371f9e9289700.A1B2C3D4E5F60708")]
    public void Parse_RejectsMachineCertificateKeyNameNotBoundToDevice(
        string cngKeyName)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var unsafeSelector = source.MachineCertificate with
        {
            CngKeyName = cngKeyName,
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(source with { MachineCertificate = unsafeSelector })));

        Assert.Equal("machine_certificate_selector_invalid", exception.SafeCode);
    }

    [Fact]
    public void Parse_RejectsUnsafeCertificateLifecycleConfiguration()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var wrongHost = source.CertificateLifecycle with
        {
            ApiBaseUri = new Uri("https://other.example.test/api/v1/"),
        };
        var invalidAnchor = source.CertificateLifecycle with
        {
            IssuingTrustAnchorsBase64Der = ["not-base64"],
        };

        var endpointException = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(source with { CertificateLifecycle = wrongHost })));
        var anchorException = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(source with { CertificateLifecycle = invalidAnchor })));

        Assert.Equal("remote_policy_invalid", endpointException.SafeCode);
        Assert.Equal(
            "certificate_lifecycle_anchor_invalid",
            anchorException.SafeCode);
    }

    [Fact]
    public void Parse_RejectsDuplicateInteractiveSessionConfiguration()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var duplicateSessions = source with
        {
            InteractiveSessions =
            [
                source.InteractiveSessions[0],
                source.InteractiveSessions[0],
            ],
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(
                Encode(duplicateSessions)));

        Assert.Equal("interactive_session_invalid", exception.SafeCode);
    }

    [Theory]
    [InlineData("S-1-1-0")] // Everyone
    [InlineData("S-1-5-11")] // Authenticated Users
    [InlineData("S-1-5-18")] // LocalSystem
    [InlineData("S-1-5-19")] // LocalService
    [InlineData("S-1-5-20")] // NetworkService
    [InlineData("S-1-5-32-544")] // Builtin Administrators
    [InlineData("S-1-5-32-545")] // Builtin Users
    [InlineData("S-1-5-32-546")] // Builtin Guests
    public void Parse_RejectsBroadOrServiceInteractiveSessionSid(string unsafeSid)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            InteractiveSessions =
            [
                new InteractiveSessionConfiguration(
                    unsafeSid,
                    2),
            ],
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(Encode(source)));

        Assert.Equal("interactive_session_invalid", exception.SafeCode);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(101)]
    public void Parse_RejectsUnsafeLocalIpcPolicy(int maximumRejectedPeers)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            LocalIpc = new LocalIpcServiceConfiguration(maximumRejectedPeers),
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(Encode(source)));

        Assert.Equal("local_ipc_policy_invalid", exception.SafeCode);
    }

    [Fact]
    public void WfpSelfCheckExitCode_RequiresVerifiedActivePolicy()
    {
        Assert.Equal(
            0,
            Program.WfpHealthExitCodeForTest(
                new WfpProtectionHealth(true, 83, [83], "ok")));
        Assert.Equal(
            78,
            Program.WfpHealthExitCodeForTest(
                new WfpProtectionHealth(
                    false,
                    83,
                    [],
                    "wfp_policy_inventory_mismatch")));
    }

    [Fact]
    public void WfpEnumerationSelfCheckExitCode_RequiresEveryManagedLayer()
    {
        Assert.Equal(
            0,
            Program.WfpEnumerationExitCodeForTest(
                new WfpEnumerationPreflight(true, 4, 0, "ok")));
        Assert.Equal(
            78,
            Program.WfpEnumerationExitCodeForTest(
                new WfpEnumerationPreflight(
                    false,
                    0,
                    0,
                    "wfp_filter_enum_create_0x80320033")));
    }

    [Fact]
    public void WfpPolicyTransactionSelfCheckExitCode_RequiresVerifiedRollback()
    {
        Assert.Equal(
            0,
            Program.WfpPolicyTransactionExitCodeForTest(
                new WfpPolicyTransactionPreflight(
                    true,
                    42,
                    42,
                    true,
                    "ok")));
        Assert.Equal(
            78,
            Program.WfpPolicyTransactionExitCodeForTest(
                new WfpPolicyTransactionPreflight(
                    false,
                    42,
                    0,
                    true,
                    "wfp_policy_preflight_filter_add_0000_0x8032002E")));
        Assert.Equal(
            78,
            Program.WfpPolicyTransactionExitCodeForTest(
                new WfpPolicyTransactionPreflight(
                    false,
                    42,
                    42,
                    false,
                    "wfp_transaction_abort_0x8032000D")));
    }

    [Fact]
    public void LoadCommissionedFile_RejectsOrdinaryUserWritableFile()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var path = Path.Combine(
            Path.GetTempPath(),
            $"secure-transmission-config-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllBytes(path, Encode(Configuration(certificate)));

            var exception = Assert.Throws<ServiceConfigurationException>(
                () => ClientServiceConfigurationLoader.LoadCommissionedFile(path));

            Assert.Equal("configuration_acl_unsafe", exception.SafeCode);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(@"\\commissioning-server\share\client-service.json")]
    [InlineData(@"\\?\C:\ProgramData\SecureTransmission\client-service.json")]
    [InlineData(@"\\.\C:\ProgramData\SecureTransmission\client-service.json")]
    [InlineData(@"C:\ProgramData\SecureTransmission\client-service.json:alternate")]
    public void LoadCommissionedFile_RejectsRemoteDeviceAndAlternateStreamPaths(
        string path)
    {
        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.LoadCommissionedFile(path));

        Assert.Equal("configuration_path_invalid", exception.SafeCode);
    }

    [Fact]
    public void LoadCommissionedFile_RejectsAReparsePointAncestor()
    {
        var junction = Path.Combine(
            Path.GetPathRoot(Environment.SystemDirectory)!,
            "Users",
            "All Users");
        if (!Directory.Exists(junction) ||
            (File.GetAttributes(junction) & FileAttributes.ReparsePoint) == 0)
        {
            return;
        }

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.LoadCommissionedFile(
                Path.Combine(junction, "SecureTransmission", "client-service.json")));

        Assert.Equal("configuration_path_unsafe", exception.SafeCode);
    }

    [Fact]
    public async Task ConfigureServices_ResolvesCompleteFailClosedRuntimeGraph()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var validated = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));
        var services = new ServiceCollection();

        services.AddLogging();
        Program.ConfigureServices(services, validated);
        await using var provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            });

        var hostedServices = provider.GetServices<IHostedService>().ToArray();
        Assert.Collection(
            hostedServices,
            item => Assert.IsType<FailClosedClientHostedService>(item),
            item => Assert.IsType<DevicePostureHostedService>(item));
        var service = Assert.IsType<FailClosedClientHostedService>(
            hostedServices[0]);
        Assert.Equal(20, service.MaximumConsecutiveRejectedPeers);
        Assert.IsType<OidcBrokerSessionBridge>(
            provider.GetRequiredService<IOidcBrokerSessionBridge>());
        var sessionSource =
            Assert.IsType<CommissionedInteractiveSessionSource>(
                provider.GetRequiredService<IAuthorizedInteractiveSessionSource>());
        Assert.Equal(
            2,
            sessionSource.CurrentEndpoints().Count);
        Assert.IsType<LocalMachineTunnelCertificateSource>(
            provider.GetRequiredService<IMachineTunnelCertificateSource>());
        Assert.IsType<WindowsProtectedDnsController>(
            provider.GetRequiredService<IProtectedDnsController>());
        Assert.IsType<MutualTlsDevicePostureTransport>(
            provider.GetRequiredService<IDevicePostureTransport>());
        Assert.IsType<WindowsDevicePostureCollector>(
            provider.GetRequiredService<IDevicePostureCollector>());
        Assert.IsType<LocalMachineDevicePostureStateStore>(
            provider.GetRequiredService<IDevicePostureStateStore>());
        Assert.IsType<SystemNetworkAvailabilitySource>(
            provider.GetRequiredService<INetworkAvailabilitySource>());
        Assert.IsType<OptionalDeviceInstallationBindingMonitor>(
            provider.GetRequiredService<IDeviceInstallationBindingMonitor>());
        Assert.IsType<WindowsIkev2IpsecTunnelDriver>(
            provider.GetRequiredService<ITunnelDriver>());
        Assert.IsType<HttpDeviceCertificateLifecycleClient>(
            provider.GetRequiredService<IDeviceEnrollmentClient>());
        Assert.Same(
            provider.GetRequiredService<IDeviceEnrollmentClient>(),
            provider.GetRequiredService<IDeviceCertificateRenewalClient>());
        Assert.Same(
            provider.GetRequiredService<IDeviceEnrollmentClient>(),
            provider.GetRequiredService<IDeviceCertificateRevocationClient>());
        Assert.IsType<CngTpmDeviceKeyStore>(
            provider.GetRequiredService<IDeviceKeyStore>());
        Assert.IsType<UnavailableTpmAttestationProvider>(
            provider.GetRequiredService<ITpmAttestationProvider>());
        Assert.IsType<IssuedDeviceCertificateChainValidator>(
            provider.GetRequiredService<IIssuedDeviceCertificateChainValidator>());
        Assert.NotNull(provider.GetRequiredService<DeviceEnrollmentCoordinator>());
    }

    [Fact]
    public async Task ConfigureServices_DefersCommissionedConfigurationUntilHostStartResolution()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var validated = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));
        var factoryCalls = 0;
        var services = new ServiceCollection();
        services.AddLogging();

        Program.ConfigureServices(
            services,
            () =>
            {
                factoryCalls++;
                return validated;
            });
        await using var provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            });

        Assert.Equal(0, factoryCalls);
        Assert.Equal(2, provider.GetServices<IHostedService>().Count());
        Assert.Equal(1, factoryCalls);
    }

    [Fact]
    public void CommissionedInteractiveSessionSource_MapsAuthorizedSessionsToPipeEndpoints()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var validated = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));
        var source = new CommissionedInteractiveSessionSource(
            validated.AuthorizedInteractiveSessions);

        var endpoints = source.CurrentEndpoints();

        Assert.Equal(
            [
                "SecureTransmission.VpnClient.v1.2",
                "SecureTransmission.VpnClient.v1.3",
            ],
            endpoints.Select(endpoint => endpoint.PipeName).ToArray());
        Assert.Equal(
            [
                "S-1-5-21-111111111-222222222-333333333-1001",
                "S-1-5-21-111111111-222222222-333333333-1002",
            ],
            endpoints.Select(endpoint => endpoint.ExpectedUser.Value).ToArray());
    }

    [Fact]
    public void Parse_AcceptsWindowsWtsSessionDiscoveryMode()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            LocalIpc = new LocalIpcServiceConfiguration(20)
            {
                SessionDiscoveryMode =
                    LocalIpcSessionDiscoveryMode.WindowsWtsActiveSessions,
            },
        };

        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        Assert.Equal(
            LocalIpcSessionDiscoveryMode.WindowsWtsActiveSessions,
            validated.SessionDiscoveryMode);
    }

    [Fact]
    public void WtsAuthorizedInteractiveSessionSource_FiltersToAuthorizedActiveSessions()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var validated = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));
        var source = new WtsAuthorizedInteractiveSessionSource(
            validated.AuthorizedInteractiveSessions,
            new FixedWindowsSessionInventory(
                [
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-1001",
                        42,
                        true),
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-1001",
                        42,
                        true),
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-1002",
                        43,
                        false),
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-9999",
                        44,
                        true),
                ]));

        var endpoints = source.CurrentEndpoints();

        var endpoint = Assert.Single(endpoints);
        Assert.Equal("SecureTransmission.VpnClient.v1.42", endpoint.PipeName);
        Assert.Equal(42, endpoint.ExpectedSessionId);
        Assert.Equal(
            "S-1-5-21-111111111-222222222-333333333-1001",
            endpoint.ExpectedUser.Value);
    }

    [Fact]
    public void WtsSessionDiscoverySelfCheck_RequiresLiveModeAndAuthorizedEndpoint()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            LocalIpc = new LocalIpcServiceConfiguration(20)
            {
                SessionDiscoveryMode =
                    LocalIpcSessionDiscoveryMode.WindowsWtsActiveSessions,
            },
        };
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        var inspection = Program.InspectWtsSessionDiscoveryForTest(
            validated,
            new FixedWindowsSessionInventory(
                [
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-1001",
                        51,
                        true),
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-1002",
                        52,
                        false),
                ]));

        Assert.True(inspection.IsValid);
        Assert.Equal("ok", inspection.StatusCode);
        Assert.Equal(2, inspection.CommissionedUserCount);
        Assert.Equal(1, inspection.ActiveWindowsSessionCount);
        Assert.Equal(1, inspection.AuthorizedActiveEndpointCount);
        Assert.Equal(["SecureTransmission.VpnClient.v1.51"], inspection.AuthorizedPipeNames);
        Assert.Equal(0, Program.WtsSessionDiscoveryExitCodeForTest(inspection));
    }

    [Fact]
    public void WtsSessionDiscoverySelfCheck_FailsWhenModeIsStatic()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var validated = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));

        var inspection = Program.InspectWtsSessionDiscoveryForTest(
            validated,
            new FixedWindowsSessionInventory(
                [
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-1001",
                        51,
                        true),
                ]));

        Assert.False(inspection.IsValid);
        Assert.Equal("wts_session_discovery_mode_disabled", inspection.StatusCode);
        Assert.Equal(78, Program.WtsSessionDiscoveryExitCodeForTest(inspection));
    }

    [Fact]
    public void IpcReadinessSelfCheck_RequiresMatchingSuccessfulResponse()
    {
        var requestId = Guid.NewGuid();

        Assert.Equal(
            0,
            Program.IpcReadinessExitCodeForTest(
                new IpcResponse(1, requestId, true, "ok", null),
                requestId));
        Assert.Equal(
            78,
            Program.IpcReadinessExitCodeForTest(
                new IpcResponse(1, Guid.NewGuid(), true, "ok", null),
                requestId));
        Assert.Equal(
            78,
            Program.IpcReadinessExitCodeForTest(
                new IpcResponse(1, requestId, false, "internal_error", null),
                requestId));
    }

    [Fact]
    public void IpcReadinessSelfCheck_ClassifiesUnavailableEndpointEvidence()
    {
        Assert.Equal(
            "ipc_endpoint_timeout",
            Program.IpcReadinessFailureCodeForTest(
                new OperationCanceledException()));
        Assert.Equal(
            "ipc_server_not_trusted",
            Program.IpcReadinessFailureCodeForTest(
                new UnauthorizedAccessException()));
        Assert.Equal(
            "ipc_server_security_invalid",
            Program.IpcReadinessFailureCodeForTest(
                new SecurityException()));
        Assert.Equal(
            "ipc_client_win32_5",
            Program.IpcReadinessFailureCodeForTest(new Win32Exception(5)));
        Assert.Equal(
            "ipc_io_unavailable",
            Program.IpcReadinessFailureCodeForTest(new IOException()));
        Assert.Equal(
            "ipc_response_invalid",
            Program.IpcReadinessFailureCodeForTest(new JsonException()));
    }

    [Fact]
    public void WtsSessionDiscoverySelfCheck_FailsWithoutAuthorizedActiveSession()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate) with
        {
            LocalIpc = new LocalIpcServiceConfiguration(20)
            {
                SessionDiscoveryMode =
                    LocalIpcSessionDiscoveryMode.WindowsWtsActiveSessions,
            },
        };
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        var inspection = Program.InspectWtsSessionDiscoveryForTest(
            validated,
            new FixedWindowsSessionInventory(
                [
                    Snapshot(
                        "S-1-5-21-111111111-222222222-333333333-9999",
                        51,
                        true),
                ]));

        Assert.False(inspection.IsValid);
        Assert.Equal("wts_no_authorized_active_sessions", inspection.StatusCode);
        Assert.Equal(1, inspection.ActiveWindowsSessionCount);
        Assert.Equal(0, inspection.AuthorizedActiveEndpointCount);
        Assert.Equal(78, Program.WtsSessionDiscoveryExitCodeForTest(inspection));
    }

    [Fact]
    public void WtsInteractiveSessionInventory_ReportsAccessDeniedButIgnoresNoToken()
    {
        Assert.False(
            WtsInteractiveSessionInventory
                .IsIgnorableUserTokenQueryErrorForTest(5));
        Assert.True(
            WtsInteractiveSessionInventory
                .IsIgnorableUserTokenQueryErrorForTest(1008));
        Assert.False(
            WtsInteractiveSessionInventory
                .IsIgnorableUserTokenQueryErrorForTest(87));
    }

    [Fact]
    public void WtsInteractiveSessionInventory_ReadsUserSidFromTokenDirectly()
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);

        var observed = WtsInteractiveSessionInventory
            .ReadTokenUserSidForTest(identity.AccessToken);

        Assert.Equal(identity.User, observed);
    }

    [Fact]
    public void ServiceContextSelfCheck_AcceptsLocalSystemSessionZeroServiceImage()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        var inspection = Program.InspectServiceContextForTest(
            validated,
            new ServiceProcessContextSnapshot(
                IsWindows: true,
                Is64BitOperatingSystem: true,
                Is64BitProcess: true,
                new WfpIdentitySnapshot(
                    IsSystem: true,
                    IsElevatedAdministrator: true,
                    IsSessionZero: true),
                ServicePath(source)));

        Assert.True(inspection.IsValid);
        Assert.Equal("ok", inspection.StatusCode);
        Assert.True(inspection.MutationIdentityAccepted);
        Assert.True(inspection.ProcessPathMatchesCommissionedService);
        Assert.Equal(0, Program.ServiceContextExitCodeForTest(inspection));
    }

    [Fact]
    public void ServiceContextSelfCheck_RejectsInteractiveAdministrator()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        var inspection = Program.InspectServiceContextForTest(
            validated,
            new ServiceProcessContextSnapshot(
                IsWindows: true,
                Is64BitOperatingSystem: true,
                Is64BitProcess: true,
                new WfpIdentitySnapshot(
                    IsSystem: false,
                    IsElevatedAdministrator: true,
                    IsSessionZero: false),
                ServicePath(source)));

        Assert.False(inspection.IsValid);
        Assert.Equal(
            "service_context_not_localsystem",
            inspection.StatusCode);
        Assert.False(inspection.MutationIdentityAccepted);
        Assert.Equal(78, Program.ServiceContextExitCodeForTest(inspection));
    }

    [Fact]
    public void ServiceContextSelfCheck_PreservesProcessTokenCaptureFailure()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = Configuration(certificate);
        var validated = ClientServiceConfigurationLoader.Parse(Encode(source));

        var inspection = Program.InspectServiceContextForTest(
            validated,
            new ServiceProcessContextSnapshot(
                IsWindows: true,
                Is64BitOperatingSystem: true,
                Is64BitProcess: true,
                new WfpIdentitySnapshot(
                    IsSystem: false,
                    IsElevatedAdministrator: false,
                    IsSessionZero: true,
                    CaptureStatusCode:
                        "process_token_open_failed_win32_5"),
                ServicePath(source)));

        Assert.False(inspection.IsValid);
        Assert.Equal(
            "service_context_process_token_open_failed_win32_5",
            inspection.StatusCode);
        Assert.False(inspection.MutationIdentityAccepted);
    }

    [Fact]
    public void ServiceContextSelfCheck_RejectsUncommissionedExecutablePath()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var validated = ClientServiceConfigurationLoader.Parse(
            Encode(Configuration(certificate)));

        var inspection = Program.InspectServiceContextForTest(
            validated,
            new ServiceProcessContextSnapshot(
                IsWindows: true,
                Is64BitOperatingSystem: true,
                Is64BitProcess: true,
                new WfpIdentitySnapshot(
                    IsSystem: true,
                    IsElevatedAdministrator: true,
                    IsSessionZero: true),
                @"C:\Program Files\Secure Transmission\attacker.exe"));

        Assert.False(inspection.IsValid);
        Assert.Equal(
            "service_context_executable_mismatch",
            inspection.StatusCode);
        Assert.False(inspection.ProcessPathMatchesCommissionedService);
        Assert.Equal(78, Program.ServiceContextExitCodeForTest(inspection));
    }

    [Fact]
    public async Task TpmKeySelfCheck_ProvesTpmKeyLifecycleAndCleanup()
    {
        var deviceId = Guid.Parse("195e2c78-002e-4c6b-9883-71f9e9289700");
        var keyStore = new RecordingDeviceKeyStore();

        var inspection = await Program.InspectTpmKeyProofForTest(
            deviceId,
            keyStore,
            CancellationToken.None);

        Assert.True(inspection.IsValid);
        Assert.Equal("ok", inspection.StatusCode);
        Assert.Equal(DeviceKeyRequirements.TpmProvider, inspection.Provider);
        Assert.Equal(DeviceKeyRequirements.Algorithm, inspection.Algorithm);
        Assert.True(inspection.IsMachineKey);
        Assert.True(inspection.IsHardwareBacked);
        Assert.False(inspection.IsExportable);
        Assert.True(inspection.DescriptorAccepted);
        Assert.Equal(512, inspection.CertificateSigningRequestBytes);
        Assert.True(inspection.TemporaryKeyDeleteAttempted);
        Assert.True(inspection.TemporaryKeyDeleteSucceeded);
        Assert.True(keyStore.DeleteCalled);
    }

    [Fact]
    public async Task TpmKeySelfCheck_RejectsExportableKeyDescriptorAndCleansUp()
    {
        var keyStore = new RecordingDeviceKeyStore(
            descriptorFactory: deviceId =>
                new DeviceKeyDescriptor(
                    $"SecureTransmission.Device.{deviceId:N}",
                    DeviceKeyRequirements.TpmProvider,
                    DeviceKeyRequirements.Algorithm,
                    IsMachineKey: true,
                    IsHardwareBacked: true,
                    IsExportable: true));

        var inspection = await Program.InspectTpmKeyProofForTest(
            Guid.Parse("195e2c78-002e-4c6b-9883-71f9e9289700"),
            keyStore,
            CancellationToken.None);

        Assert.False(inspection.IsValid);
        Assert.Equal("tpm_key_descriptor_invalid", inspection.StatusCode);
        Assert.False(inspection.DescriptorAccepted);
        Assert.True(inspection.TemporaryKeyDeleteAttempted);
        Assert.True(inspection.TemporaryKeyDeleteSucceeded);
    }

    [Fact]
    public async Task TpmKeySelfCheck_FailsClosedWhenTemporaryKeyCleanupFails()
    {
        var keyStore = new RecordingDeviceKeyStore(deleteFails: true);

        var inspection = await Program.InspectTpmKeyProofForTest(
            Guid.Parse("195e2c78-002e-4c6b-9883-71f9e9289700"),
            keyStore,
            CancellationToken.None);

        Assert.False(inspection.IsValid);
        Assert.Equal("tpm_key_cleanup_failed", inspection.StatusCode);
        Assert.True(inspection.TemporaryKeyDeleteAttempted);
        Assert.False(inspection.TemporaryKeyDeleteSucceeded);
    }

    [Fact]
    public void LocalEnrollmentFailureCode_PreservesLifecycleAndTpmRootCause()
    {
        Assert.Equal(
            "device_certificate_enrollment_transport_failed",
            Program.LocalEnrollmentFailureCodeForTest(
                new DeviceCertificateLifecycleException(
                    "device_certificate_enrollment_transport_failed",
                    "The certificate lifecycle transport failed.")));
        Assert.Equal(
            "tpm_key_crypto_failed",
            Program.LocalEnrollmentFailureCodeForTest(
                new CryptographicException("TPM key creation failed.")));
    }

    [Fact]
    public async Task WindowsIkev2IpsecTunnelDriver_StartsExactGatewayTupleWithoutCommandLineSecret()
    {
        var plan = TestTunnelPlan();
        var runner = new RecordingIkev2IpsecRunner();
        var driver = new WindowsIkev2IpsecTunnelDriver(
            new Ikev2IpsecDriverConfiguration(
                plan.ApprovedSecurityProfileId,
                5)
            {
                AdmissionServerTrustAnchorSha256 =
                    TestAdmissionTrustAnchorSha256(),
            },
            runner,
            TestIkeIdentity());

        var evidence = await driver.ConnectAsync(plan, CancellationToken.None);
        await driver.DisconnectAsync(CancellationToken.None);

        Assert.Equal(plan.TunnelInstanceId, evidence.TunnelInstanceId);
        Assert.Equal(plan.GatewayEndpoint, evidence.GatewayEndpoint);
        Assert.Equal(42U, evidence.InterfaceIndex);
        Assert.Equal(
            @"C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe",
            runner.Requests[0].ExecutablePath);
        Assert.Equal("192.0.2.25", runner.Requests[0].RemoteAddress);
        Assert.Equal(500, runner.Requests[0].IkePort);
        Assert.Equal(4500, runner.Requests[0].NatTraversalPort);
        Assert.Equal(TestIkeIdentity(), runner.Requests[0].IkeIdentity);
        Assert.Equal(
            TestAdmissionTrustAnchorSha256(),
            runner.Requests[0].AdmissionServerTrustAnchorSha256);
        Assert.Equal([1, 2, 3], runner.Assertions[0]);
        Assert.DoesNotContain(
            Convert.ToBase64String([1, 2, 3]),
            string.Join(' ', runner.Requests.Select(request => request.ToString())),
            StringComparison.Ordinal);
        Assert.Equal(1, runner.StopCount);
    }

    [Fact]
    public async Task WindowsIkev2IpsecTunnelDriver_ReportsOnlyEstablishedUnexpectedExit()
    {
        var plan = TestTunnelPlan();
        var runner = new RecordingIkev2IpsecRunner();
        var driver = new WindowsIkev2IpsecTunnelDriver(
            new Ikev2IpsecDriverConfiguration(
                plan.ApprovedSecurityProfileId,
                5)
            {
                AdmissionServerTrustAnchorSha256 =
                    TestAdmissionTrustAnchorSha256(),
            },
            runner,
            TestIkeIdentity());
        var unexpectedExits = 0;
        driver.UnexpectedExit += () => unexpectedExits++;

        await driver.ConnectAsync(plan, CancellationToken.None);
        runner.RaiseUnexpectedExit();
        runner.RaiseUnexpectedExit();

        Assert.Equal(1, unexpectedExits);

        runner.RaiseUnexpectedExitOnStop = true;
        await driver.DisconnectAsync(CancellationToken.None);
        runner.RaiseUnexpectedExit();

        Assert.Equal(1, unexpectedExits);
        Assert.Equal(1, runner.StopCount);
    }

    [Fact]
    public async Task WindowsIkev2IpsecTunnelDriver_RejectsExitDuringActivation()
    {
        var plan = TestTunnelPlan();
        var runner = new RecordingIkev2IpsecRunner
        {
            RaiseUnexpectedExitOnStart = true,
        };
        var driver = new WindowsIkev2IpsecTunnelDriver(
            new Ikev2IpsecDriverConfiguration(
                plan.ApprovedSecurityProfileId,
                5)
            {
                AdmissionServerTrustAnchorSha256 =
                    TestAdmissionTrustAnchorSha256(),
            },
            runner,
            TestIkeIdentity());
        var unexpectedExits = 0;
        driver.UnexpectedExit += () => unexpectedExits++;

        await Assert.ThrowsAsync<SecurityException>(
            () => driver.ConnectAsync(plan, CancellationToken.None));

        Assert.Equal(0, unexpectedExits);
        Assert.Equal(1, runner.StopCount);
    }

    [Fact]
    public async Task WindowsIkev2IpsecTunnelDriver_RejectsMissingInterfaceEvidenceAndStops()
    {
        var plan = TestTunnelPlan();
        var runner = new RecordingIkev2IpsecRunner(
            request =>
                new Ikev2IpsecSessionEvidence(
                    request.TunnelInstanceId,
                    plan.GatewayEndpoint,
                    request.SecurityProfileId,
                    request.ExpectedGatewayIdentity,
                    InterfaceIndex: 0,
                    AuthenticatedClientIkeIdentity: request.IkeIdentity,
                    AuthenticatedClientCertificateSha256:
                        request.CertificateThumbprintSha256));
        var driver = new WindowsIkev2IpsecTunnelDriver(
            new Ikev2IpsecDriverConfiguration(
                plan.ApprovedSecurityProfileId,
                5)
            {
                AdmissionServerTrustAnchorSha256 =
                    TestAdmissionTrustAnchorSha256(),
            },
            runner,
            TestIkeIdentity());

        await Assert.ThrowsAsync<SecurityException>(() =>
            driver.ConnectAsync(plan, CancellationToken.None));

        Assert.Equal(1, runner.StopCount);
    }

    [Fact]
    public async Task WindowsIkev2IpsecTunnelDriver_RejectsMismatchedEvidenceAndStops()
    {
        var plan = TestTunnelPlan();
        var runner = new RecordingIkev2IpsecRunner(
            request =>
                new Ikev2IpsecSessionEvidence(
                    request.TunnelInstanceId,
                    plan.GatewayEndpoint with { Address = "192.0.2.99" },
                    request.SecurityProfileId,
                    request.ExpectedGatewayIdentity,
                    AuthenticatedClientIkeIdentity: request.IkeIdentity,
                    AuthenticatedClientCertificateSha256:
                        request.CertificateThumbprintSha256));
        var driver = new WindowsIkev2IpsecTunnelDriver(
            new Ikev2IpsecDriverConfiguration(
                plan.ApprovedSecurityProfileId,
                5)
            {
                AdmissionServerTrustAnchorSha256 =
                    TestAdmissionTrustAnchorSha256(),
            },
            runner,
            TestIkeIdentity());

        await Assert.ThrowsAsync<SecurityException>(() =>
            driver.ConnectAsync(plan, CancellationToken.None));

        Assert.Equal(1, runner.StopCount);
    }

    [Fact]
    public void Ikev2IpsecStartInfo_UsesCommissionedExecutableAndStdinAssertion()
    {
        var previousOpenSslConfiguration =
            Environment.GetEnvironmentVariable("OPENSSL_CONF");
        var previousHttpProxy =
            Environment.GetEnvironmentVariable("HTTP_PROXY");
        try
        {
            Environment.SetEnvironmentVariable(
                "OPENSSL_CONF",
                @"C:\Temp\rogue-openssl.cnf");
            Environment.SetEnvironmentVariable(
                "HTTP_PROXY",
                "http://127.0.0.1:8080");
            var request = new Ikev2IpsecConnectRequest(
                @"C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe",
                "192.0.2.25",
                500,
                4500,
                "ikev2-classical-p384-aes256gcm-sha384-v1",
                "gateway-primary",
                Guid.Parse("772c7e44-e236-47fd-98d6-105a016de14c"),
                TimeSpan.FromSeconds(5),
                AdmissionServerTrustAnchorSha256:
                    TestAdmissionTrustAnchorSha256(),
                IkeIdentity: TestIkeIdentity());

            var startInfo = Ikev2IpsecProcessRunner.BuildStartInfoForTest(request);

            Assert.False(startInfo.UseShellExecute);
            Assert.True(startInfo.RedirectStandardInput);
            Assert.True(startInfo.RedirectStandardOutput);
            Assert.Equal(
                @"C:\Program Files\Secure Transmission",
                startInfo.WorkingDirectory);
            Assert.Contains("--assertion-stdin", startInfo.ArgumentList);
            Assert.Contains("--evidence-json-stdout", startInfo.ArgumentList);
            Assert.Contains("--ike-identity", startInfo.ArgumentList);
            Assert.Contains(TestIkeIdentity(), startInfo.ArgumentList);
            Assert.Contains(
                "--admission-server-trust-anchor-sha256",
                startInfo.ArgumentList);
            Assert.Contains(
                TestAdmissionTrustAnchorSha256(),
                startInfo.ArgumentList);
            Assert.DoesNotContain(
                startInfo.Environment.Keys,
                key => string.Equals(
                    key,
                    "OPENSSL_CONF",
                    StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(
                startInfo.Environment.Keys,
                key => string.Equals(
                    key,
                    "HTTP_PROXY",
                    StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            Environment.SetEnvironmentVariable(
                "OPENSSL_CONF",
                previousOpenSslConfiguration);
            Environment.SetEnvironmentVariable(
                "HTTP_PROXY",
                previousHttpProxy);
        }
    }

    [Fact]
    public void Ikev2IpsecEvidenceParser_AcceptsExactClassicalEvidence()
    {
        var evidence = Ikev2IpsecProcessRunner.ParseEvidenceForTest(
            Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
            {
                tunnel_instance_id =
                    Guid.Parse("772c7e44-e236-47fd-98d6-105a016de14c"),
                gateway_id = "gateway-primary",
                address = "192.0.2.25",
                port = 500,
                protocol = "ikev2",
                security_profile_id =
                    "ikev2-classical-p384-aes256gcm-sha384-v1",
                authenticated_gateway_identity = "gateway-primary",
                authenticated_client_ike_identity = TestIkeIdentity(),
                authenticated_client_certificate_sha256 =
                    new string('A', 64),
                interface_index = 17,
                assigned_virtual_ip = "10.82.0.23",
                negotiated_proposal =
                    "IKE:AES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384;ESP:AES_GCM_16_256/ECP_384",
                pqc_profile = "classical",
            })));

        Assert.Equal(
            Guid.Parse("772c7e44-e236-47fd-98d6-105a016de14c"),
            evidence.TunnelInstanceId);
        Assert.Equal(
            TunnelTransportProtocol.Ikev2,
            evidence.GatewayEndpoint.Protocol);
        Assert.Equal(500, evidence.GatewayEndpoint.Port);
        Assert.Equal(
            "ikev2-classical-p384-aes256gcm-sha384-v1",
            evidence.SecurityProfileId);
    }


    [Fact]
    public async Task WindowsProtectedDnsController_AppliesAndClearsExactServers()
    {
        var runner = new RecordingNetshRunner();
        var controller = new WindowsProtectedDnsController(
            new WindowsProtectedDnsConfiguration(
                "SecureTransmission Tunnel",
                ["10.40.0.53", "10.40.0.54", "2001:db8:40::53"]),
            runner);

        await controller.EnableAsync(CancellationToken.None);
        await controller.DisableAsync(CancellationToken.None);

        Assert.Equal(
            [
                "interface ipv4 set dnsservers name=SecureTransmission Tunnel static 10.40.0.53 primary validate=no",
                "interface ipv4 add dnsservers name=SecureTransmission Tunnel 10.40.0.54 index=2 validate=no",
                "interface ipv6 set dnsservers name=SecureTransmission Tunnel static 2001:db8:40::53 primary validate=no",
                "interface ipv4 set dnsservers name=SecureTransmission Tunnel source=dhcp",
                "interface ipv6 set dnsservers name=SecureTransmission Tunnel source=dhcp",
            ],
            runner.Commands);
    }

    [Fact]
    public async Task WindowsProtectedDnsController_RollsBackPartialEnableFailure()
    {
        var runner = new RecordingNetshRunner(failCommandIndex: 1);
        var controller = new WindowsProtectedDnsController(
            new WindowsProtectedDnsConfiguration(
                "SecureTransmission Tunnel",
                ["10.40.0.53", "2001:db8:40::53"]),
            runner);

        await Assert.ThrowsAsync<SecurityException>(
            () => controller.EnableAsync(CancellationToken.None));

        Assert.Equal(
            [
                "interface ipv4 set dnsservers name=SecureTransmission Tunnel static 10.40.0.53 primary validate=no",
                "interface ipv6 set dnsservers name=SecureTransmission Tunnel static 2001:db8:40::53 primary validate=no",
                "interface ipv4 set dnsservers name=SecureTransmission Tunnel source=dhcp",
                "interface ipv6 set dnsservers name=SecureTransmission Tunnel source=dhcp",
            ],
            runner.Commands);
    }

    [Fact]
    public void Parse_RejectsTheLocalValidationIdentityBypass()
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = LocalValidationConfiguration(certificate);

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(Encode(source)));

        Assert.Equal("local_validation_disabled", exception.SafeCode);
    }

    [Theory]
    [InlineData("public_gateway")]
    [InlineData("attestation_claim")]
    [InlineData("pqc_claim")]
    [InlineData("expires_too_soon")]
    [InlineData("expires_too_late")]
    public void Parse_RejectsInvalidLocalClassicalValidation(
        string mutation)
    {
        using var certificate = TestCertificateChain.Create("idp.example.test");
        var source = LocalValidationConfiguration(certificate);
        source = mutation switch
        {
            "public_gateway" => source with
            {
                NetworkPolicy = source.NetworkPolicy with
                {
                    TunnelGatewayEndpoints =
                    [
                        new TunnelGatewayEndpoint(
                            "local-strongswan",
                            "203.0.113.9",
                            500,
                            TunnelTransportProtocol.Ikev2),
                    ],
                },
            },
            "attestation_claim" => source with
            {
                MachineCertificate = source.MachineCertificate with
                {
                    EnrollmentAttestationVerified = true,
                },
            },
            "pqc_claim" => source with
            {
                LocalClassicalValidation =
                    source.LocalClassicalValidation! with
                    {
                        SecurityLabel =
                            "LOCAL PQC IKEV2 VALIDATION",
                    },
            },
            "expires_too_soon" => source with
            {
                LocalClassicalValidation =
                    source.LocalClassicalValidation! with
                    {
                        ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(4),
                    },
            },
            "expires_too_late" => source with
            {
                LocalClassicalValidation =
                    source.LocalClassicalValidation! with
                    {
                        ExpiresAt = DateTimeOffset.UtcNow.AddDays(8),
                    },
            },
            _ => throw new InvalidOperationException(
                "Unknown local-validation test mutation."),
        };

        var exception = Assert.Throws<ServiceConfigurationException>(
            () => ClientServiceConfigurationLoader.Parse(Encode(source)));

        Assert.Equal(
            "local_classical_validation_invalid",
            exception.SafeCode);
    }

    internal static byte[] Encode(ClientServiceConfiguration configuration) =>
        JsonSerializer.SerializeToUtf8Bytes(configuration, SerializerOptions);

    private static byte[] Encode(WindowsInstallerEvidenceManifest manifest) =>
        JsonSerializer.SerializeToUtf8Bytes(manifest, SerializerOptions);

    internal static ClientServiceConfiguration Configuration(
        TestCertificateChain certificate)
    {
        var anchor = Convert.ToBase64String(certificate.Root.RawData);
        return new ClientServiceConfiguration(
            1,
            Guid.Parse("195e2c78-002e-4c6b-9883-71f9e9289700"),
            [
                new InteractiveSessionConfiguration(
                    "S-1-5-21-111111111-222222222-333333333-1001",
                    2),
                new InteractiveSessionConfiguration(
                    "S-1-5-21-111111111-222222222-333333333-1002",
                    3),
            ],
            NetworkPolicyTestFixtures.Create(policyGeneration: 83) with
            {
                ProtectedResolverEstablished = true,
                ProtectedDnsServers = ["10.40.0.53", "2001:db8:40::53"],
            },
            ExecutableInventory(NetworkPolicyTestFixtures.ApplicationPaths()),
            "ikev2-classical-p384-aes256gcm-sha384-v1",
            new PinnedTlsConfiguration(
                "idp.example.test",
                [anchor],
                System.Security.Cryptography.X509Certificates.X509RevocationMode.Offline),
            new OidcServiceConfiguration(
                new Uri("https://idp.example.test/realms/on-prem"),
                "secure-transmission-windows",
                "secure-transmission-tunnel-broker",
                new Uri("http://127.0.0.1:48731/callback"),
                ["openid", "profile"],
                ["urn:secure-transmission:acr:mfa"],
                ["totp", "webauthn"],
                "auth_epoch",
                300,
                30,
                300,
                28_800,
                5),
            new PinnedTlsConfiguration(
                "broker.example.test",
                [anchor],
                System.Security.Cryptography.X509Certificates.X509RevocationMode.Offline),
            new TunnelBrokerServiceConfiguration(
                new Uri("https://broker.example.test/api/v1/"),
                5,
                32 * 1024),
            new CertificateLifecycleServiceConfiguration(
                new Uri("https://enroll.example.test/api/v1/"),
                5,
                32 * 1024,
                new PinnedTlsConfiguration(
                    "enroll.example.test",
                    [anchor],
                    System.Security.Cryptography.X509Certificates.X509RevocationMode.Offline),
                [anchor],
                System.Security.Cryptography.X509Certificates.X509RevocationMode.Offline),
            new MachineCertificateServiceConfiguration(
                System.Security.Cryptography.X509Certificates.StoreName.My,
                System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine,
                certificate.Leaf.GetCertHashString(HashAlgorithmName.SHA256),
                "SecureTransmission.Device.195e2c78002e4c6b988371f9e9289700.A1B2C3D4E5F60708",
                EnrollmentAttestationVerified: true,
                IkeIdentity:
                    $"st-195e2c78002e4c6b988371f9e9289700-{new string('a', 26)}"),
            new ProtectedDnsServiceConfiguration(
                "SecureTransmission Tunnel"),
            new Ikev2IpsecServiceConfiguration(
                @"C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe",
                5,
                AdmissionServerTrustAnchorSha256:
                    TestAdmissionTrustAnchorSha256()),
            new LocalIpcServiceConfiguration(20));
    }

    private static ClientServiceConfiguration LocalValidationConfiguration(
        TestCertificateChain certificate)
    {
        var source = Configuration(certificate);
        return source with
        {
            NetworkPolicy = source.NetworkPolicy with
            {
                TunnelGatewayEndpoints =
                [
                    new TunnelGatewayEndpoint(
                        "local-strongswan",
                        "192.168.0.9",
                        500,
                        TunnelTransportProtocol.Ikev2),
                ],
                ProtectedNetworks = ["10.81.0.0/24"],
                ProtectedDnsServers = ["10.81.0.53"],
                ProtectedResolverEstablished = true,
            },
            MachineCertificate = source.MachineCertificate with
            {
                CertificateThumbprintSha256 = new string('A', 64),
                CngKeyName =
                    $"SecureTransmission.Device.{source.DeviceId:N}.A1B2C3D4E5F60708",
                EnrollmentAttestationVerified = false,
            },
            LocalClassicalValidation =
                new LocalClassicalValidationServiceConfiguration(
                    Enabled: true,
                    DateTimeOffset.UtcNow.AddDays(1),
                    "PQC-grade architecture"),
        };
    }

    private static WindowsInstallerEvidenceManifest InstallerManifest(
        ClientServiceConfiguration configuration,
        string configurationPath)
    {
        var servicePath = configuration.ExecutableInventory
            .Single(entry => entry.Role == KillSwitchApplicationRole.ClientService)
            .ExecutablePath;
        return new WindowsInstallerEvidenceManifest(
            1,
            InstallerManifestVerifier.ProductName,
            "1.0.0-demo.1",
            new string('c', 64),
            new string('d', 64),
            configuration.ExecutableInventory,
            new InstallerServiceEvidence(
                InstallerManifestVerifier.ProductName,
                "LocalSystem",
                "Automatic",
                servicePath,
                RunsInSessionZero: true,
                FailureActionsConfigured: true),
            new InstallerConfigurationFileEvidence(
                configurationPath,
                InheritanceDisabled: true,
                OwnerRestrictedToSystemOrAdministrators: true,
                MutatingAccessRestrictedToSystemAndAdministrators: true,
                RejectsReparsePointsAndAlternateStreams: true),
            new InstallerWfpEvidence(
                PersistentProviderAndSublayerCreatedBeforeIpcReadiness: true,
                ProviderAndSublayerAclProtected: true,
                FilterAclProtected: true,
                ReconcilesBeforeIpcReady: true,
                LeavesDefaultBlockDuringRepairAndFailedUpdate: true,
                RemovesManagedObjectsOnlyOnSignedElevatedUninstall: true),
            new InstallerUpdateEvidence(
                PackageSignatureRequired: true,
                ManifestSignatureRequired: true,
                RequiresAdminApproval: true,
                ReplacesExecutableInventoryAtomically: true,
                RollbackSupported: true,
                RollbackKeepsFailClosedUntilPreviousPolicyVerified: true),
            new InstallerUninstallEvidence(
                RequiresElevatedSignedUninstaller: true,
                RequiresPerDeviceSixDigitAdministratorKey: true,
                StoresOnlySaltedUninstallKeyVerifier: true,
                ValidatesKeyBeforeStoppingService: true,
                RateLimitsFailedKeyAttempts: true,
                RevokesTunnelAndClosesIpcBeforeRemovingFilters: true,
                ResetsIpv4AndIpv6DnsToDhcp: true,
                RemovesManagedIkev2ProfileAndProcesses: true,
                VerifiesNoManagedWfpObjectsRemain: true,
                RemovesCertificatesKeysAndConfigOnlyAfterTunnelStopped: true,
                LeavesAuditEvidence: true,
                FailsClosedOnPartialFailure: true));
    }

    private static ExecutableInventoryEntry[] ExecutableInventory(
        IReadOnlyList<KillSwitchApplicationPath> applicationPaths) =>
        applicationPaths
            .Select((path, index) => new ExecutableInventoryEntry(
                path.Role,
                path.ExecutablePath,
                $"{index + 1:x64}",
                [$"{index + 101:x64}"]))
            .ToArray();

    private sealed class RecordingExecutableEvidenceProvider(
        IReadOnlyDictionary<string, ExecutableInventoryEvidence> evidence) :
        IExecutableInventoryEvidenceProvider
    {
        public List<string> RequestedPaths { get; } = [];

        public string GetSha256(string executablePath)
        {
            RequestedPaths.Add(executablePath);
            return evidence[executablePath].Sha256;
        }

        public ExecutablePublisherEvidence GetPublisherEvidence(
            string executablePath) =>
            new(true, evidence[executablePath].PublisherSha256Thumbprint);
    }

    private sealed record ExecutableInventoryEvidence(
        string Sha256,
        string PublisherSha256Thumbprint);

    private sealed class RecordingNetshRunner(int? failCommandIndex = null) :
        INetshCommandRunner
    {
        public List<string> Commands { get; } = [];

        public Task RunAsync(
            IReadOnlyList<string> arguments,
            CancellationToken cancellationToken)
        {
            Commands.Add(string.Join(' ', arguments));
            if (failCommandIndex == Commands.Count - 1)
            {
                throw new SecurityException("test-only netsh failure");
            }

            return Task.CompletedTask;
        }
    }

    private static TunnelConnectionPlan TestTunnelPlan()
    {
        var policy = NetworkPolicyTestFixtures.Create();
        var endpoint = policy.TunnelGatewayEndpoints[0];
        return new TunnelConnectionPlan(
            new BoundTunnelAssertion(
                Guid.Parse("4b489118-f819-43d7-b9fa-8da08dbd83f6"),
                Guid.Parse("77777777-7777-4777-8777-777777777777"),
                endpoint.GatewayId,
                new string('A', 43),
                Guid.Parse("91d74e0e-c35e-430b-a27e-67d2fa5cc121"),
                new string('B', 64),
                new byte[] { 1, 2, 3 },
                ["10.40.0.0/16"],
                policy.ProtectedDnsServers),
            endpoint,
            "ikev2-classical-p384-aes256gcm-sha384-v1",
            endpoint.GatewayId);
    }

    private static string TestIkeIdentity() =>
        $"st-91d74e0ec35e430ba27e67d2fa5cc121-{new string('a', 26)}";

    private static string TestAdmissionTrustAnchorSha256() =>
        new('B', 64);

    private static WindowsInteractiveSessionSnapshot Snapshot(
        string userSid,
        int sessionId,
        bool isActive) =>
        new(
            new SecurityIdentifier(userSid),
            sessionId,
            isActive);

    private static string ServicePath(ClientServiceConfiguration configuration) =>
        configuration.NetworkPolicy.ApplicationPaths
            .Single(path => path.Role == KillSwitchApplicationRole.ClientService)
            .ExecutablePath;

    private sealed class RecordingIkev2IpsecRunner(
        Func<Ikev2IpsecConnectRequest, Ikev2IpsecSessionEvidence>? evidenceFactory = null) :
        IIkev2IpsecSessionRunner
    {
        public event Action? UnexpectedExit;

        public List<Ikev2IpsecConnectRequest> Requests { get; } = [];

        public List<byte[]> Assertions { get; } = [];

        public int StopCount { get; private set; }

        public bool RaiseUnexpectedExitOnStop { get; set; }

        public bool RaiseUnexpectedExitOnStart { get; set; }

        public void RaiseUnexpectedExit() => UnexpectedExit?.Invoke();

        public Task<Ikev2IpsecSessionEvidence> StartAsync(
            Ikev2IpsecConnectRequest request,
            ReadOnlyMemory<byte> tunnelAssertion,
            CancellationToken cancellationToken)
        {
            Requests.Add(request);
            Assertions.Add(tunnelAssertion.ToArray());
            if (RaiseUnexpectedExitOnStart)
            {
                UnexpectedExit?.Invoke();
            }
            var endpoint = new TunnelGatewayEndpoint(
                request.ExpectedGatewayIdentity,
                request.RemoteAddress,
                request.IkePort,
                TunnelTransportProtocol.Ikev2);
            return Task.FromResult(
                evidenceFactory?.Invoke(request) ??
                new Ikev2IpsecSessionEvidence(
                    request.TunnelInstanceId,
                    endpoint,
                    request.SecurityProfileId,
                    request.ExpectedGatewayIdentity,
                    AuthenticatedClientIkeIdentity: request.IkeIdentity,
                    AuthenticatedClientCertificateSha256:
                        request.CertificateThumbprintSha256));
        }

        public Task StopAsync(CancellationToken cancellationToken)
        {
            StopCount++;
            if (RaiseUnexpectedExitOnStop)
            {
                UnexpectedExit?.Invoke();
            }
            return Task.CompletedTask;
        }
    }


    private sealed class FixedWindowsSessionInventory(
        IReadOnlyList<WindowsInteractiveSessionSnapshot> snapshots) :
        IWindowsInteractiveSessionInventory
    {
        public IReadOnlyList<WindowsInteractiveSessionSnapshot> CurrentSessions() =>
            snapshots;
    }

    private sealed class RecordingDeviceKeyStore(
        Func<Guid, DeviceKeyDescriptor>? descriptorFactory = null,
        bool deleteFails = false) : IDeviceKeyStore
    {
        public bool DeleteCalled { get; private set; }

        public Task<DeviceKeyDescriptor> CreateAsync(
            DeviceKeyCreationRequest request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(
                descriptorFactory?.Invoke(request.DeviceId) ??
                new DeviceKeyDescriptor(
                    $"SecureTransmission.Device.{request.DeviceId:N}",
                    DeviceKeyRequirements.TpmProvider,
                    DeviceKeyRequirements.Algorithm,
                    IsMachineKey: true,
                    IsHardwareBacked: true,
                    IsExportable: false));
        }

        public Task<ReadOnlyMemory<byte>> CreateCertificateSigningRequestAsync(
            DeviceKeyDescriptor key,
            DeviceCertificateRequest request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult<ReadOnlyMemory<byte>>(
                Enumerable.Repeat((byte)0x42, 512).ToArray());
        }

        public Task<InstalledDeviceCertificate> InstallIssuedCertificateAsync(
            DeviceKeyDescriptor key,
            DeviceCertificateRequest request,
            IssuedCertificateChain certificateChain,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task DeleteAsync(
            DeviceKeyDescriptor key,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            DeleteCalled = true;
            if (deleteFails)
            {
                throw new SecurityException("test-only cleanup failure");
            }

            return Task.CompletedTask;
        }
    }
}

public sealed class FailClosedClientHostedServiceTests
{
    [Fact]
    public async Task SessionControllerClearsEveryWindowsLogonAndRevokesTokens()
    {
        using var certificates =
            TestCertificateChain.Create("identity.example.test");
        var tls = certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        using var http = new HttpClient(
            new DelegateHttpMessageHandler((request, cancellationToken) =>
                throw new InvalidOperationException(
                    "The invalidation test must not perform OIDC HTTP.")));
        var networkPolicy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp([]),
            networkPolicy,
            new WfpProtectionState(networkPolicy.PolicyGeneration));
        var deviceControl = new RecordingDeviceControlPlaneClient();
        var revocationStore =
            new InMemoryPendingBrokerSessionRevocationStore();
        var bridge = new RecordingOidcBrokerSessionBridge(
            revocationStore,
            throwOnFirstInvalidation: true);
        var controllerEvents = new List<string>();
        await using var controller = new OidcInteractiveSessionController(
            new OidcProtocolClient(http, tls, policy),
            new OidcTokenValidator(policy, tls),
            new UnusedOidcCallbackListener(),
            policy,
            deviceControl,
            http,
            new RecordingEventSink(controllerEvents),
            protection,
            bridge,
            revocationStore,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        var firstCaller = new IpcCaller(
            "S-1-5-21-111111111-222222222-333333333-1001",
            2,
            IsExpectedInteractiveUser: true,
            IsLocalAdministrator: false,
            LogonAuthenticationId: "0000000000001234");
        var secondCaller = new IpcCaller(
            "S-1-5-21-111111111-222222222-333333333-1002",
            3,
            IsExpectedInteractiveUser: true,
            IsLocalAdministrator: false,
            LogonAuthenticationId: "0000000000005678");
        controller.BindValidatedSessionForTest(
            firstCaller,
            ValidatedSession("test-only-access-token-first", 1));
        controller.BindValidatedSessionForTest(
            secondCaller,
            ValidatedSession("test-only-access-token-second", 2));

        await controller.InvalidateAllAsync(
            InteractiveSessionInvalidationReason.NetworkUnavailable,
            CancellationToken.None);

        Assert.Equal(2, bridge.Invalidated.Count);
        Assert.All(
            bridge.RevocationWasPersistedBeforeInvalidation,
            Assert.True);
        Assert.Contains(
            "event:network_loss_local_session_invalidation_failed",
            controllerEvents);
        Assert.Equal(
            [
                "test-only-access-token-first",
                "test-only-access-token-second",
            ],
            deviceControl.RevokedTokens
                .OrderBy(value => value, StringComparer.Ordinal)
                .ToArray());
        Assert.Equal(
            "network_connection_lost_sign_in_required",
            controller.GetSnapshot(firstCaller).LastFailureCode);
        var unavailable = Assert.Throws<ClientCommandDeniedException>(
            () => controller.GetRequiredSession(firstCaller));
        Assert.Equal(
            "network_connection_lost_sign_in_required",
            unavailable.SafeCode);

        controller.RestoreAfterNetworkRecovery();
        var recovered = controller.GetSnapshot(firstCaller);
        Assert.Equal(
            InteractiveAuthenticationState.SignedOut,
            recovered.State);
        Assert.Equal(
            "network_connection_lost_sign_in_required",
            recovered.LastFailureCode);
        Assert.Null(recovered.ExpiresAt);
        var signedOut = Assert.Throws<ClientCommandDeniedException>(
            () => controller.GetRequiredSession(firstCaller));
        Assert.Equal("authentication_required", signedOut.SafeCode);

        await controller.InvalidateAllAsync(
            InteractiveSessionInvalidationReason
                .DeviceInstallationBindingInvalid,
            CancellationToken.None);
        await controller.InvalidateAllAsync(
            InteractiveSessionInvalidationReason.NetworkUnavailable,
            CancellationToken.None);
        controller.RestoreAfterNetworkRecovery();
        Assert.Equal(
            "device_install_binding_review_required",
            controller.GetSnapshot(firstCaller).LastFailureCode);
        var reviewRequired = Assert.Throws<ClientCommandDeniedException>(
            () => controller.GetRequiredSession(firstCaller));
        Assert.Equal(
            "device_install_binding_review_required",
            reviewRequired.SafeCode);
    }

    [Fact]
    public async Task ConfirmedNetworkLossInvalidatesSessionsBeforeTunnelTeardown()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var tunnel = new SafetyRecordingTunnel(events);
        var authentication = new SafetyRecordingAuthentication(events);
        var network = new ManualNetworkAvailabilitySource(
            initiallyAvailable: true);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            networkLossConfirmationInterval: TimeSpan.Zero);

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        network.SetAvailable(false);
        await authentication.Invalidated.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.SafetyDisconnect.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await WaitForEventAsync(
            events,
            "event:network_unavailable_fail_closed_completed");

        Assert.Equal(
            InteractiveSessionInvalidationReason.NetworkUnavailable,
            authentication.LastInvalidationReason);
        Assert.False(authentication.HasUsableSession);
        Assert.True(
            events.IndexOf("event:network_unavailable_fail_closed_started") <
            events.IndexOf("auth:invalidate:NetworkUnavailable"));
        Assert.True(
            events.IndexOf("auth:invalidate:NetworkUnavailable") <
            events.IndexOf("tunnel:disconnect:safety"));
        Assert.Equal(1, tunnel.DisconnectCount);

        network.SetAvailable(true);
        await authentication.NetworkRecovery.Task.WaitAsync(
            TimeSpan.FromSeconds(2));
        Assert.False(authentication.HasUsableSession);
        Assert.Equal(1, authentication.NetworkRecoveryCount);

        await service.StopAsync(CancellationToken.None);
        Assert.Equal(1, network.StartCount);
        Assert.Equal(1, network.StopCount);
        service.Dispose();
    }

    [Fact]
    public async Task NetworkContainmentCannotBeUndoneByAnInFlightConnect()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var tunnel = new BlockingActivationTunnel(events);
        var authentication = new SafetyRecordingAuthentication(events);
        var network = new ManualNetworkAvailabilitySource(
            initiallyAvailable: true);
        using var operationGate = new ClientSafetyOperationGate();
        var policy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events),
            policy,
            new WfpProtectionState(policy.PolicyGeneration));
        var applicationId =
            Guid.Parse("77777777-7777-4777-8777-777777777777");
        var application = new ApplicationCatalogItemV1(
            applicationId.ToString("D"),
            applicationId.ToString("D"),
            "Finance Portal",
            new Uri("https://finance.campus.internal/"),
            "finance.campus.internal",
            "available",
            null,
            policy.PolicyGeneration,
            policy.PolicyGeneration,
            "APP_FINANCE");
        using var handler = new ClientServiceCommandHandler(
            authentication,
            tunnel,
            protection,
            applicationCatalog: [application],
            operationGate: operationGate);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            networkLossConfirmationInterval: TimeSpan.Zero,
            operationGate: operationGate);
        var caller = new IpcCaller(
            "S-1-5-21-111111111-222222222-333333333-1001",
            2,
            IsExpectedInteractiveUser: true,
            IsLocalAdministrator: false,
            LogonAuthenticationId: "0000000000001234");

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        var connect = handler.HandleAsync(
            IpcOperation.Connect,
            JsonSerializer.SerializeToElement(new
            {
                applicationId,
            }),
            caller,
            CancellationToken.None);
        await tunnel.ConnectEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));

        network.SetAvailable(false);
        await authentication.Invalidated.Task.WaitAsync(TimeSpan.FromSeconds(2));
        tunnel.AllowActivation.TrySetResult();

        var denied = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => connect);
        Assert.Equal("safety_containment_in_progress", denied.SafeCode);
        await WaitForEventAsync(
            events,
            "event:network_unavailable_fail_closed_completed");

        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.True(tunnel.DisconnectCount >= 2);
        Assert.True(
            events.IndexOf("tunnel:connect:activated") <
            events.LastIndexOf("tunnel:disconnect:contained"));

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task TransientUnavailableEventIsIgnoredWhenAvailabilityRecovers()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var tunnel = new SafetyRecordingTunnel(events);
        var authentication = new SafetyRecordingAuthentication(events);
        var network = new ManualNetworkAvailabilitySource(
            initiallyAvailable: true);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            networkLossConfirmationInterval: TimeSpan.FromMilliseconds(50));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        network.SetAvailable(false);
        network.SetAvailable(true);
        await Task.Delay(TimeSpan.FromMilliseconds(100));

        Assert.Null(authentication.LastInvalidationReason);
        Assert.True(authentication.HasUsableSession);
        Assert.Equal(0, tunnel.DisconnectCount);
        Assert.DoesNotContain(
            "event:network_unavailable_fail_closed_started",
            events);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task PeriodicProbeDetectsLossWithoutANetworkChangeEvent()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var tunnel = new SafetyRecordingTunnel(events);
        var authentication = new SafetyRecordingAuthentication(events);
        var network = new ManualNetworkAvailabilitySource(
            initiallyAvailable: true);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            networkLossConfirmationInterval: TimeSpan.Zero,
            networkAvailabilityPollInterval: TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        network.SetAvailableSilently(false);

        await authentication.Invalidated.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.SafetyDisconnect.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(
            InteractiveSessionInvalidationReason.NetworkUnavailable,
            authentication.LastInvalidationReason);
        Assert.Contains(
            "event:network_unavailable_fail_closed_started",
            events);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public void CommissionedAvailabilityDoesNotFallBackToVirtualAdapters()
    {
        var binding = new MutableDeviceBindingMonitor();
        var source = new SystemNetworkAvailabilitySource(binding);

        Assert.True(source.IsAvailable);
        binding.Fail("device_install_network_identity_mismatch");

        Assert.False(source.IsAvailable);
    }

    [Fact]
    public async Task RuntimeDeviceBindingMismatchLatchesAdminReviewContainment()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var tunnel = new SafetyRecordingTunnel(events);
        var authentication = new SafetyRecordingAuthentication(events);
        var binding = new MutableDeviceBindingMonitor();
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            deviceBinding: binding,
            deviceBindingCheckInterval: TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        binding.Fail(
            "device_install_network_identity_mismatch");
        await authentication.Invalidated.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.SafetyDisconnect.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await WaitForEventAsync(
            events,
            "event:device_install_binding_admin_review_required");

        Assert.Equal(
            InteractiveSessionInvalidationReason
                .DeviceInstallationBindingInvalid,
            authentication.LastInvalidationReason);
        Assert.False(authentication.HasUsableSession);
        Assert.Contains(
            "event:device_install_binding_fail_closed_network_identity_mismatch",
            events);
        var inspectionCountAfterContainment = binding.InspectionCount;
        await Task.Delay(TimeSpan.FromMilliseconds(50));
        Assert.Equal(
            inspectionCountAfterContainment,
            binding.InspectionCount);
        Assert.Equal(1, tunnel.DisconnectCount);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task ApprovedAdapterLinkLossRequiresReauthenticationNotReenrollment()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var tunnel = new SafetyRecordingTunnel(events);
        var authentication = new SafetyRecordingAuthentication(events);
        var binding = new MutableDeviceBindingMonitor();
        binding.Fail("device_install_network_identity_mismatch");
        binding.SetAdapterStatus(
            CommissionedNetworkAdapterStatus.AdapterUnavailable);
        var network = new SystemNetworkAvailabilitySource(binding);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            deviceBinding: binding,
            networkLossConfirmationInterval: TimeSpan.Zero,
            networkAvailabilityPollInterval: TimeSpan.FromMilliseconds(10),
            deviceBindingCheckInterval: TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await authentication.Invalidated.Task.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Equal(
            InteractiveSessionInvalidationReason.NetworkUnavailable,
            authentication.LastInvalidationReason);
        Assert.DoesNotContain(
            events,
            entry => entry.StartsWith(
                "event:device_install_binding_fail_closed_",
                StringComparison.Ordinal));

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task UnboundPackageDoesNotEnableDeviceBindingContainment()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var binding = new DisabledDeviceBindingMonitor();
        var tunnel = new SafetyRecordingTunnel(events);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            tunnel,
            new RecordingEventSink(events),
            deviceBinding: binding,
            deviceBindingCheckInterval: TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await Task.Delay(TimeSpan.FromMilliseconds(40));

        Assert.Equal(0, binding.InspectionCount);
        Assert.Equal(0, tunnel.DisconnectCount);
        Assert.DoesNotContain(
            events,
            entry => entry.StartsWith(
                "event:device_install_binding_fail_closed_",
                StringComparison.Ordinal));

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task Start_AppliesWfpBeforeOpeningIpcAndStopKeepsProtection()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await service.StopAsync(CancellationToken.None);

        Assert.Equal("wfp", events[0]);
        Assert.True(events.IndexOf("wfp") < events.IndexOf("ipc"));
        Assert.Contains("tunnel:disconnect", events);
        Assert.DoesNotContain("wfp:remove", events);
        service.Dispose();
    }

    [Fact]
    public async Task Start_WfpFailurePreventsIpcReadiness()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events, fail: true),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events),
            startupRecoveryAttempts: 1,
            startupRecoveryInterval: TimeSpan.FromMilliseconds(1));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.StartAsync(CancellationToken.None));

        Assert.False(ipc.Started.Task.IsCompleted);
        Assert.Equal(
            [
                "wfp",
                "event:wfp_initial_apply_failed_startup_invalid_operation",
            ],
            events);
        service.Dispose();
    }

    [Fact]
    public async Task Start_RetriesTransientBfeUnavailableWithoutOpeningIpc()
    {
        var events = new List<string>();
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            new TransientStartupWfp(events, failuresBeforeSuccess: 2),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events),
            startupRecoveryAttempts: 3,
            startupRecoveryInterval: TimeSpan.FromMilliseconds(1));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(
            [
                "wfp:apply:1",
                "event:wfp_initial_recovery_wait",
                "wfp:apply:2",
                "event:wfp_initial_recovery_wait",
                "wfp:apply:3",
                "wfp:inspect:active",
                "event:fail_closed_policy_applied",
                "ipc",
                "tunnel:disconnect",
            ],
            events);
        service.Dispose();
    }

    [Fact]
    public async Task IpcPeerFailureIsRejectedWithoutStoppingProtectedService()
    {
        var events = new List<string>();
        var ipc = new RejectOnceThenWaitIpcServer(events);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events));

        await service.StartAsync(CancellationToken.None);
        await ipc.SecondAttempt.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await service.StopAsync(CancellationToken.None);

        Assert.Contains("event:ipc_peer_rejected", events);
        Assert.Equal(2, ipc.CallCount);
        service.Dispose();
    }

    [Fact]
    public async Task IpcListenerUnavailableRetriesWithoutSpendingPeerBudget()
    {
        var events = new List<string>();
        var ipc = new ListenerUnavailableThenWaitIpcServer(
            events,
            failuresBeforeSuccess: 3);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events),
            startupRecoveryAttempts: 1,
            startupRecoveryInterval: TimeSpan.FromMilliseconds(1),
            maximumConsecutiveRejectedPeers: 2);

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(4, ipc.CallCount);
        Assert.Equal(
            1,
            events.Count(entry =>
                entry == "event:ipc_listener_unavailable_win32_5"));
        Assert.DoesNotContain("event:ipc_peer_rejected", events);
        Assert.DoesNotContain("event:ipc_rejection_budget_exhausted", events);
        service.Dispose();
    }

    [Fact]
    public async Task MissingAuthorizedSessionRetriesWithoutSpendingPeerBudget()
    {
        var events = new List<string>();
        var ipc = new MissingSessionThenWaitIpcServer(
            events,
            failuresBeforeSuccess: 3);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events),
            startupRecoveryAttempts: 1,
            startupRecoveryInterval: TimeSpan.FromMilliseconds(1),
            maximumConsecutiveRejectedPeers: 2);

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(4, ipc.CallCount);
        Assert.Equal(
            1,
            events.Count(entry =>
                entry == "event:ipc_no_authorized_active_session"));
        Assert.DoesNotContain("event:ipc_peer_rejected", events);
        Assert.DoesNotContain("event:ipc_rejection_budget_exhausted", events);
        service.Dispose();
    }

    [Fact]
    public async Task IpcRejectionStormContainsTunnelButKeepsIpcRecoverable()
    {
        var events = new List<string>();
        var ipc = new AlwaysRejectingIpcServer(events, budget: 3);
        var tunnel = new ContainmentRecordingTunnel(events);
        var service = new FailClosedClientHostedService(
            new RecordingWfp(events),
            NetworkPolicyTestFixtures.Create(),
            ipc,
            tunnel,
            new RecordingEventSink(events),
            maximumConsecutiveRejectedPeers: 3);

        await service.StartAsync(CancellationToken.None);
        await ipc.BudgetReached.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.EmergencyDisconnect.Task.WaitAsync(TimeSpan.FromSeconds(2));
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
        {
            while (ipc.CallCount <= 3)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(5), timeout.Token);
            }
        }
        await service.StopAsync(CancellationToken.None);

        Assert.True(ipc.CallCount > 3);
        Assert.True(
            events.Count(entry => entry == "event:ipc_peer_rejected") > 3);
        Assert.Contains("event:ipc_rejection_budget_exhausted", events);
        Assert.Equal(
            1,
            events.Count(entry =>
                entry == "event:ipc_rejection_budget_exhausted"));
        Assert.True(
            events.IndexOf("event:ipc_rejection_budget_exhausted") <
            events.IndexOf("tunnel:disconnect:emergency"));
        service.Dispose();
    }

    [Fact]
    public async Task Start_RequiresReadOnlyVerificationBeforeIpcReadiness()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create();
        var state = new WfpProtectionState(policy.PolicyGeneration);
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events, verified: false),
            policy,
            state);
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events),
            startupRecoveryAttempts: 1,
            startupRecoveryInterval: TimeSpan.FromMilliseconds(1));

        await Assert.ThrowsAsync<System.Security.SecurityException>(
            () => service.StartAsync(CancellationToken.None));

        Assert.False(state.Read().IsActive);
        Assert.False(ipc.Started.Task.IsCompleted);
        Assert.Equal(
            [
                "wfp",
                "wfp:inspect:inactive",
                "event:wfp_initial_apply_failed_startup_security_invariant_failed",
            ],
            events);
        service.Dispose();
    }

    [Fact]
    public void StartupFailureCode_PreservesWfpOperationAndNativeCode()
    {
        var exception = WfpNativeException.From("filter_add", 0x80320014);

        Assert.Equal(
            "wfp_filter_add_0x80320014",
            ServiceStartupFailureCode.For(exception));
    }

    [Fact]
    public async Task RuntimeLoss_PublishesInactiveBeforeReapplyAndRecoversOnlyAfterVerification()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create();
        var state = new WfpProtectionState(policy.PolicyGeneration);
        var wfp = new RecoveringWfp();
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            state);
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            new RecordingServiceTunnel(events),
            new RecordingEventSink(events),
            TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await wfp.ReapplyStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.False(state.Read().IsActive);
        wfp.AllowReapply.TrySetResult();
        await wfp.RecoveryVerified.Task.WaitAsync(TimeSpan.FromSeconds(2));
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
        {
            while (!state.Read().IsActive)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(5), timeout.Token);
            }
        }

        Assert.True(state.Read().IsActive);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task RuntimePolicyTransitionMakesHealthRecoveryTrackTheTunnelInterfacePolicy()
    {
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 71);
        var wfp = new PolicyTrackingWfp();
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration));
        await protection.ApplyInitialAsync(CancellationToken.None);

        var connectedPolicy = policy with { TunnelInterfaceIndex = 73 };
        await protection.ApplyFailClosedAsync(
            connectedPolicy,
            CancellationToken.None);
        await protection.EnsureActiveAsync(CancellationToken.None);

        Assert.Equal(73U, wfp.ActiveInterfaceIndex);
        Assert.Equal(73U, wfp.InspectedInterfaceIndexes[^1]);
        Assert.True(protection.Snapshot.IsActive);
        await Assert.ThrowsAsync<System.Security.SecurityException>(() =>
            protection.ApplyFailClosedAsync(
                connectedPolicy with { ProtectedNetworks = ["10.90.0.0/16"] },
                CancellationToken.None));

        await protection.ApplyFailClosedAsync(policy, CancellationToken.None);
        await protection.EnsureActiveAsync(CancellationToken.None);
        Assert.Equal(0U, wfp.ActiveInterfaceIndex);
        Assert.Equal(0U, wfp.InspectedInterfaceIndexes[^1]);
    }

    [Fact]
    public async Task RuntimeWfpRecoveryFailureTriggersEmergencyTunnelContainment()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create();
        var state = new WfpProtectionState(policy.PolicyGeneration);
        using var protection = new WfpProtectionReconciler(
            new RuntimeInspectionFailureWfp(events),
            policy,
            state);
        var ipc = new WaitingIpcServer(events);
        var tunnel = new ContainmentRecordingTunnel(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            tunnel,
            new RecordingEventSink(events),
            TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.EmergencyDisconnect.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await service.StopAsync(CancellationToken.None);

        Assert.Contains("event:wfp_health_recovery_failed", events);
        Assert.Contains("event:emergency_tunnel_containment_requested", events);
        Assert.True(
            events.IndexOf("event:emergency_tunnel_containment_requested") <
            events.IndexOf("tunnel:disconnect:emergency"));
        Assert.True(
            events.IndexOf("tunnel:disconnect:emergency") <
            events.LastIndexOf("tunnel:disconnect:stop"));
        service.Dispose();
    }

    [Fact]
    public async Task TunnelTeardownWin32FailureIsReportedAsProtectedInsteadOfEscaping()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create();
        var state = new WfpProtectionState(policy.PolicyGeneration);
        using var protection = new WfpProtectionReconciler(
            new RuntimeInspectionFailureWfp(events),
            policy,
            state);
        var ipc = new WaitingIpcServer(events);
        var tunnel = new FailingDisconnectTunnel(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            tunnel,
            new RecordingEventSink(events),
            TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.DisconnectAttempted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await service.StopAsync(CancellationToken.None);

        Assert.Contains("event:emergency_tunnel_containment_requested", events);
        Assert.Contains("event:tunnel_shutdown_failed_protected", events);
        Assert.True(
            events.IndexOf("tunnel:disconnect:win32_failure") <
            events.IndexOf("event:tunnel_shutdown_failed_protected"));
        service.Dispose();
    }

    [Fact]
    public async Task UnexpectedHelperExitAutomaticallyRecoversCurrentApplication()
    {
        var events = new List<string>();
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new FixedTimeProvider(now);
        var policy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events),
            policy,
            new WfpProtectionState(
                policy.PolicyGeneration,
                timeProvider),
            timeProvider);
        var authentication = new SafetyRecordingAuthentication(events);
        var network = new ManualNetworkAvailabilitySource(
            initiallyAvailable: true);
        var posture = CurrentPosture(now);
        var tunnel = new RecoveryRecordingTunnel(
            authentication.CurrentSession,
            failuresBeforeSuccess: 0);
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            networkAvailabilityPollInterval: TimeSpan.FromMinutes(1),
            devicePosture: posture,
            tunnelRecoveryAttempts: 3,
            tunnelRecoveryInterval: TimeSpan.FromMilliseconds(1),
            timeProvider: timeProvider);
        var failedTunnelInstance = tunnel.CurrentTunnelInstanceId;

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        tunnel.RaiseUnexpectedExit();
        await tunnel.Recovered.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await WaitForEventAsync(
            events,
            "event:tunnel_automatic_recovery_completed");

        Assert.Equal(1, tunnel.RecoveryAttemptCount);
        Assert.Equal(ClientConnectionState.Connected, tunnel.State);
        Assert.Equal(
            RecoveryRecordingTunnel.ApplicationId,
            tunnel.CurrentEvidence?.ApplicationId);
        Assert.NotEqual(
            failedTunnelInstance,
            tunnel.CurrentEvidence?.TunnelInstanceId);
        Assert.All(
            tunnel.RecoverySessions,
            session => Assert.Same(
                authentication.CurrentSession,
                session));
        Assert.True(protection.Snapshot.IsActive);
        Assert.Contains(
            "event:tunnel_helper_exited_unexpectedly_protected",
            events);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task UnexpectedHelperExitStopsProtectedAfterBoundedRetryBudget()
    {
        var events = new List<string>();
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new FixedTimeProvider(now);
        var policy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events),
            policy,
            new WfpProtectionState(
                policy.PolicyGeneration,
                timeProvider),
            timeProvider);
        var authentication = new SafetyRecordingAuthentication(events);
        var tunnel = new RecoveryRecordingTunnel(
            authentication.CurrentSession,
            failuresBeforeSuccess: int.MaxValue);
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: new ManualNetworkAvailabilitySource(true),
            networkAvailabilityPollInterval: TimeSpan.FromMinutes(1),
            devicePosture: CurrentPosture(now),
            tunnelRecoveryAttempts: 3,
            tunnelRecoveryInterval: TimeSpan.FromMilliseconds(1),
            timeProvider: timeProvider);

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        tunnel.RaiseUnexpectedExit();
        await tunnel.RecoveryExhausted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await WaitForEventAsync(
            events,
            "event:tunnel_automatic_recovery_exhausted_protected");

        Assert.Equal(3, tunnel.RecoveryAttemptCount);
        Assert.Equal(
            ClientConnectionState.RecoveryExhaustedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.Equal(
            3,
            events.Count(value => value ==
                "event:tunnel_automatic_recovery_attempt_started"));
        Assert.Equal(
            3,
            events.Count(value => value ==
                "event:tunnel_automatic_recovery_attempt_failed_protected"));
        Assert.True(protection.Snapshot.IsActive);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task InFlightRecoveryIsRejectedWhenContainmentInvalidatesSafetyState()
    {
        var events = new List<string>();
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new FixedTimeProvider(now);
        var policy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events),
            policy,
            new WfpProtectionState(
                policy.PolicyGeneration,
                timeProvider),
            timeProvider);
        var authentication = new SafetyRecordingAuthentication(events);
        using var operationGate = new ClientSafetyOperationGate();
        using var tunnel = new RecoveryRecordingTunnel(
            authentication.CurrentSession,
            failuresBeforeSuccess: 0,
            pauseSuccessfulRecovery: true);
        var network = new ManualNetworkAvailabilitySource(true);
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            networkLossConfirmationInterval: TimeSpan.Zero,
            networkAvailabilityPollInterval: TimeSpan.FromMinutes(1),
            operationGate: operationGate,
            devicePosture: CurrentPosture(now),
            tunnelRecoveryAttempts: 3,
            tunnelRecoveryInterval: TimeSpan.FromMilliseconds(1),
            timeProvider: timeProvider);

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        tunnel.RaiseUnexpectedExit();
        await tunnel.RecoveryStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(tunnel.TryGetRecoveryCandidate(out var candidate));

        network.SetAvailable(false);
        await authentication.Invalidated.Task.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.True(candidate!.RecoveryCancellation.IsCancellationRequested);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.False(tunnel.TryGetRecoveryCandidate(out _));
        Assert.Equal(0, tunnel.ConnectedPublicationCount);

        await tunnel.Disconnected.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await WaitForEventAsync(
            events,
            "event:network_unavailable_fail_closed_completed");

        Assert.Equal(1, tunnel.RecoveryAttemptCount);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.Equal(0, tunnel.ConnectedPublicationCount);
        Assert.DoesNotContain(
            "event:tunnel_automatic_recovery_completed",
            events);
        Assert.True(protection.Snapshot.IsActive);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Theory]
    [InlineData(IpcOperation.Disconnect)]
    [InlineData(IpcOperation.SignOut)]
    public async Task ExplicitSafetyActionSynchronouslyCancelsInFlightRecoveryWithoutConnectedPublication(
        IpcOperation operation)
    {
        var events = new List<string>();
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new FixedTimeProvider(now);
        var policy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events),
            policy,
            new WfpProtectionState(policy.PolicyGeneration, timeProvider),
            timeProvider);
        var authentication = new SafetyRecordingAuthentication(events);
        using var operationGate = new ClientSafetyOperationGate();
        using var tunnel = new RecoveryRecordingTunnel(
            authentication.CurrentSession,
            failuresBeforeSuccess: 0,
            pauseSuccessfulRecovery: true);
        using var handler = new ClientServiceCommandHandler(
            authentication,
            tunnel,
            protection,
            operationGate: operationGate);
        var service = new FailClosedClientHostedService(
            protection,
            new WaitingIpcServer(events),
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: new ManualNetworkAvailabilitySource(true),
            networkAvailabilityPollInterval: TimeSpan.FromMinutes(1),
            operationGate: operationGate,
            devicePosture: CurrentPosture(now),
            tunnelRecoveryAttempts: 3,
            tunnelRecoveryInterval: TimeSpan.FromMilliseconds(1),
            timeProvider: timeProvider);
        var caller = new IpcCaller(
            "S-1-5-21-111111111-222222222-333333333-1001",
            2,
            IsExpectedInteractiveUser: true,
            IsLocalAdministrator: false,
            LogonAuthenticationId: "0000000000001234");

        await service.StartAsync(CancellationToken.None);
        tunnel.RaiseUnexpectedExit();
        await tunnel.RecoveryStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(tunnel.TryGetRecoveryCandidate(out var candidate));

        var explicitAction = handler.HandleAsync(
            operation,
            null,
            caller,
            CancellationToken.None);

        Assert.True(candidate!.RecoveryCancellation.IsCancellationRequested);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.False(tunnel.TryGetRecoveryCandidate(out _));
        Assert.Equal(0, tunnel.ConnectedPublicationCount);

        await explicitAction.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.Disconnected.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.Equal(0, tunnel.ConnectedPublicationCount);
        Assert.DoesNotContain(
            "event:tunnel_automatic_recovery_completed",
            events);
        Assert.True(protection.Snapshot.IsActive);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public async Task DevicePostureContainmentSynchronouslyCancelsInFlightRecoveryWithoutConnectedPublication()
    {
        var events = new List<string>();
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new FixedTimeProvider(now);
        var policy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events),
            policy,
            new WfpProtectionState(policy.PolicyGeneration, timeProvider),
            timeProvider);
        var authentication = new SafetyRecordingAuthentication(events);
        using var operationGate = new ClientSafetyOperationGate();
        using var tunnel = new RecoveryRecordingTunnel(
            authentication.CurrentSession,
            failuresBeforeSuccess: 0,
            pauseSuccessfulRecovery: true);
        using var containment = new ClientDevicePostureContainment(
            authentication,
            tunnel,
            operationGate,
            new RecordingEventSink(events));
        var service = new FailClosedClientHostedService(
            protection,
            new WaitingIpcServer(events),
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: new ManualNetworkAvailabilitySource(true),
            networkAvailabilityPollInterval: TimeSpan.FromMinutes(1),
            operationGate: operationGate,
            devicePosture: CurrentPosture(now),
            tunnelRecoveryAttempts: 3,
            tunnelRecoveryInterval: TimeSpan.FromMilliseconds(1),
            timeProvider: timeProvider);

        await service.StartAsync(CancellationToken.None);
        tunnel.RaiseUnexpectedExit();
        await tunnel.RecoveryStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(tunnel.TryGetRecoveryCandidate(out var candidate));

        var contain = containment.ContainAsync(
            "device_posture_review_required",
            CancellationToken.None);

        Assert.True(candidate!.RecoveryCancellation.IsCancellationRequested);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.False(tunnel.TryGetRecoveryCandidate(out _));
        Assert.Equal(0, tunnel.ConnectedPublicationCount);

        await contain.WaitAsync(TimeSpan.FromSeconds(2));
        await tunnel.Disconnected.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.Equal(0, tunnel.ConnectedPublicationCount);
        Assert.DoesNotContain(
            "event:tunnel_automatic_recovery_completed",
            events);
        Assert.True(protection.Snapshot.IsActive);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Theory]
    [InlineData("network")]
    [InlineData("session")]
    [InlineData("posture")]
    public async Task UnexpectedHelperExitDoesNotRecoverWithoutCurrentSafetyState(
        string unavailableSafetyState)
    {
        var events = new List<string>();
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new FixedTimeProvider(now);
        var policy = NetworkPolicyTestFixtures.Create();
        using var protection = new WfpProtectionReconciler(
            new RecordingWfp(events),
            policy,
            new WfpProtectionState(
                policy.PolicyGeneration,
                timeProvider),
            timeProvider);
        var authentication = new SafetyRecordingAuthentication(events);
        var network = new ManualNetworkAvailabilitySource(true);
        var posture = unavailableSafetyState == "posture"
            ? new DevicePostureRuntimeState()
            : CurrentPosture(now);
        var tunnel = new RecoveryRecordingTunnel(
            authentication.CurrentSession,
            failuresBeforeSuccess: 0);
        var ipc = new WaitingIpcServer(events);
        var service = new FailClosedClientHostedService(
            protection,
            ipc,
            tunnel,
            new RecordingEventSink(events),
            authentication: authentication,
            networkAvailability: network,
            networkAvailabilityPollInterval: TimeSpan.FromMinutes(1),
            devicePosture: posture,
            tunnelRecoveryAttempts: 3,
            tunnelRecoveryInterval: TimeSpan.FromMilliseconds(1),
            timeProvider: timeProvider);

        await service.StartAsync(CancellationToken.None);
        await ipc.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        if (unavailableSafetyState == "network")
        {
            network.SetAvailableSilently(false);
        }
        else if (unavailableSafetyState == "session")
        {
            authentication.InvalidateForTest();
        }

        tunnel.RaiseUnexpectedExit();
        await tunnel.Disconnected.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await WaitForEventAsync(
            events,
            "event:tunnel_automatic_recovery_cancelled_safety_state");

        Assert.Equal(0, tunnel.RecoveryAttemptCount);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.True(protection.Snapshot.IsActive);

        await service.StopAsync(CancellationToken.None);
        service.Dispose();
    }

    [Fact]
    public void ProtectionState_ExpiresAnActiveObservationFailClosed()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new AdjustableTimeProvider(now);
        var state = new WfpProtectionState(
            83,
            timeProvider,
            TimeSpan.FromSeconds(15));
        state.Publish(
            new WfpProtectionHealth(true, 83, [83], "ok"),
            now);

        Assert.True(state.Read().IsActive);
        timeProvider.UtcNow = now.AddSeconds(16);
        var stale = state.Read();

        Assert.False(stale.IsActive);
        Assert.Equal("wfp_health_stale", stale.StatusCode);
        Assert.Equal(now, stale.CheckedAt);
    }

    [Fact]
    public async Task HungInspection_IsBoundedAndPublishesInactive()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new FixedTimeProvider(now);
        var state = new WfpProtectionState(
            83,
            timeProvider,
            TimeSpan.FromMinutes(1));
        state.Publish(
            new WfpProtectionHealth(true, 83, [83], "ok"),
            now);
        using var protection = new WfpProtectionReconciler(
            new HungInspectionWfp(),
            NetworkPolicyTestFixtures.Create(policyGeneration: 83),
            state,
            timeProvider,
            TimeSpan.FromMilliseconds(25));

        await Assert.ThrowsAsync<System.Security.SecurityException>(
            () => protection.EnsureActiveAsync(CancellationToken.None));

        var failed = state.Read();
        Assert.False(failed.IsActive);
        Assert.Equal("wfp_inspection_timed_out", failed.StatusCode);
    }

    private static async Task WaitForEventAsync(
        List<string> events,
        string expected)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        while (!events.Contains(expected, StringComparer.Ordinal))
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5), timeout.Token);
        }
    }

    private static DevicePostureRuntimeState CurrentPosture(
        DateTimeOffset acceptedAt)
    {
        var posture = new DevicePostureRuntimeState();
        posture.Publish(new DevicePostureRuntimeSnapshot(
            "healthy",
            1,
            acceptedAt,
            null,
            null,
            "healthy",
            "recorded_no_automatic_action",
            RemoteAttestationVerified: false,
            RawIdentifiersUploaded: false));
        return posture;
    }

    private static ValidatedOidcSession ValidatedSession(
        string accessToken,
        long securityEpoch) =>
        new(
            Guid.Parse("464897da-d60c-43ba-82a4-927d08b96a67"),
            securityEpoch,
            SecurityProtocolTestFixtures.Now.AddMinutes(-1),
            SecurityProtocolTestFixtures.Now.AddMinutes(4),
            "urn:secure-transmission:acr:mfa",
            ["pwd", "totp"],
            new OidcAccessToken(accessToken),
            new OidcIdToken($"test-only-id-token-{securityEpoch}"));

    private sealed class RecordingDeviceControlPlaneClient :
        IDeviceControlPlaneClient
    {
        public List<string> RevokedTokens { get; } = [];

        public Task<Uri> CreatePortalLaunchAsync(
            Uri? authorizationContinuation,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task SignOutAsync(
            OidcAccessToken accessToken,
            CancellationToken cancellationToken)
        {
            RevokedTokens.Add(accessToken.Value);
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingOidcBrokerSessionBridge(
        IPendingBrokerSessionRevocationStore? revocationStore = null,
        bool throwOnFirstInvalidation = false) :
        IOidcBrokerSessionBridge
    {
        public List<ValidatedOidcSession> Invalidated { get; } = [];

        public List<bool> RevocationWasPersistedBeforeInvalidation { get; } = [];

        public Task<BrokerSessionCredential> CreateCurrentServerSessionAsync(
            ValidatedOidcSession oidcSession,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public void Invalidate(ValidatedOidcSession oidcSession)
        {
            Invalidated.Add(oidcSession);
            RevocationWasPersistedBeforeInvalidation.Add(
                revocationStore?.Load().Values.Contains(
                    oidcSession.AccessToken.Value,
                    StringComparer.Ordinal) ?? true);
            if (throwOnFirstInvalidation && Invalidated.Count == 1)
            {
                throw new SecurityException(
                    "test-only broker invalidation failure");
            }
        }
    }

    private sealed class UnusedOidcCallbackListener :
        IOidcLoopbackCallbackListener
    {
        public Task<AuthorizationCodeGrant> ReceiveOnceAsync(
            OidcAuthorizationFlow flow,
            Uri redirectUri,
            TimeSpan timeout,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class ManualNetworkAvailabilitySource(
        bool initiallyAvailable) : INetworkAvailabilitySource
    {
        private int _available = initiallyAvailable ? 1 : 0;

        public bool IsAvailable => Volatile.Read(ref _available) != 0;

        public int StartCount { get; private set; }

        public int StopCount { get; private set; }

        public event Action<bool>? AvailabilityChanged;

        public void Start() => StartCount++;

        public void Stop() => StopCount++;

        public void SetAvailable(bool isAvailable)
        {
            SetAvailableSilently(isAvailable);
            AvailabilityChanged?.Invoke(isAvailable);
        }

        public void SetAvailableSilently(bool isAvailable) =>
            Interlocked.Exchange(ref _available, isAvailable ? 1 : 0);
    }

    private sealed class SafetyRecordingAuthentication(List<string> events) :
        IInteractiveOidcSessionController
    {
        private readonly ValidatedOidcSession _session =
            ValidatedSession("test-only-access-token", 9);
        private int _hasUsableSession = 1;
        private int _networkRecoveryCount;

        public TaskCompletionSource Invalidated { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource NetworkRecovery { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public InteractiveSessionInvalidationReason? LastInvalidationReason
        {
            get;
            private set;
        }

        public bool HasUsableSession =>
            Volatile.Read(ref _hasUsableSession) != 0;

        public ValidatedOidcSession CurrentSession => _session;

        public int NetworkRecoveryCount =>
            Volatile.Read(ref _networkRecoveryCount);

        public Task<Uri> BeginAsync(
            IpcCaller caller,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public InteractiveAuthenticationSnapshot GetSnapshot(IpcCaller caller) =>
            new(
                HasUsableSession
                    ? InteractiveAuthenticationState.Authenticated
                    : InteractiveAuthenticationState.SignedOut,
                null,
                HasUsableSession
                    ? null
                    : "network_connection_lost_sign_in_required");

        public ValidatedOidcSession GetRequiredSession(IpcCaller caller)
        {
            if (!HasUsableSession)
            {
                throw new ClientCommandDeniedException(
                    "authentication_required");
            }

            return _session;
        }

        public Task<AuthenticationSignOutResult> SignOutAsync(
            IpcCaller caller,
            CancellationToken cancellationToken)
        {
            Interlocked.Exchange(ref _hasUsableSession, 0);
            return Task.FromResult(
                new AuthenticationSignOutResult(
                    new Uri("https://idp.example.test/access/?prompt=login"),
                    ServerSessionRevoked: true,
                    "signed_out"));
        }

        public Task InvalidateAllAsync(
            InteractiveSessionInvalidationReason reason,
            CancellationToken cancellationToken)
        {
            LastInvalidationReason = reason;
            Interlocked.Exchange(ref _hasUsableSession, 0);
            events.Add($"auth:invalidate:{reason}");
            Invalidated.TrySetResult();
            return Task.CompletedTask;
        }

        public bool IsCurrentSession(ValidatedOidcSession session) =>
            HasUsableSession && ReferenceEquals(_session, session);

        public void RestoreAfterNetworkRecovery()
        {
            Interlocked.Increment(ref _networkRecoveryCount);
            events.Add("auth:network-recovered");
            NetworkRecovery.TrySetResult();
        }

        public void InvalidateForTest() =>
            Interlocked.Exchange(ref _hasUsableSession, 0);
    }

    private sealed class RecoveryRecordingTunnel :
        IServiceTunnelController,
        IServiceTunnelRecoveryController,
        IDisposable
    {
        private readonly object _stateLock = new();
        private readonly int _failuresBeforeSuccess;
        private readonly bool _pauseSuccessfulRecovery;
        private TunnelRecoveryCandidate? _candidate;
        private NegotiatedTunnelEvidence? _evidence;
        private NegotiatedTunnelEvidence? _pendingRecoveryEvidence;
        private CancellationTokenSource? _recoveryCancellation;
        private ClientConnectionState _state =
            ClientConnectionState.Connected;
        private int _recoveryAttemptCount;
        private long _safetyEpoch;

        public RecoveryRecordingTunnel(
            ValidatedOidcSession session,
            int failuresBeforeSuccess,
            bool pauseSuccessfulRecovery = false)
        {
            _failuresBeforeSuccess = failuresBeforeSuccess;
            _pauseSuccessfulRecovery = pauseSuccessfulRecovery;
            var endpoint = Assert.Single(
                NetworkPolicyTestFixtures.Create().TunnelGatewayEndpoints);
            var tunnelInstanceId = Guid.NewGuid();
            _candidate = new TunnelRecoveryCandidate(
                session,
                ApplicationId,
                tunnelInstanceId,
                1);
            _evidence = Evidence(tunnelInstanceId, endpoint);
        }

        public event Action? UnexpectedExit;

        public static Guid ApplicationId { get; } =
            Guid.Parse("77777777-7777-4777-8777-777777777777");

        public TaskCompletionSource Recovered { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource RecoveryExhausted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource RecoveryStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource AllowRecoveryToFinish { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Disconnected { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public List<ValidatedOidcSession> RecoverySessions { get; } = [];

        public int RecoveryAttemptCount =>
            Volatile.Read(ref _recoveryAttemptCount);

        public long CaptureSafetyEpoch() =>
            Interlocked.Read(ref _safetyEpoch);

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            long expectedSafetyEpoch,
            CancellationToken cancellationToken)
        {
            Assert.Equal(CaptureSafetyEpoch(), expectedSafetyEpoch);
            return ConnectAsync(session, applicationId, cancellationToken);
        }

        public int ConnectedPublicationCount { get; private set; }

        public Guid CurrentTunnelInstanceId
        {
            get
            {
                lock (_stateLock)
                {
                    return _candidate?.FailedTunnelInstanceId ?? Guid.Empty;
                }
            }
        }

        public ClientConnectionState State
        {
            get
            {
                lock (_stateLock)
                {
                    return _state;
                }
            }
        }

        public NegotiatedTunnelEvidence? CurrentEvidence
        {
            get
            {
                lock (_stateLock)
                {
                    return _evidence;
                }
            }
        }

        public Guid? ActiveApplicationId =>
            State == ClientConnectionState.Connected
                ? CurrentEvidence?.ApplicationId
                : null;

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            InvalidateRecovery();
            Disconnected.TrySetResult();
            return Task.CompletedTask;
        }

        public bool TryGetRecoveryCandidate(
            out TunnelRecoveryCandidate? candidate)
        {
            lock (_stateLock)
            {
                candidate = _state ==
                        ClientConnectionState.RecoveringProtected
                    ? _candidate
                    : null;
                return candidate is not null;
            }
        }

        public bool IsRecoveryCandidateCurrent(
            TunnelRecoveryCandidate candidate)
        {
            lock (_stateLock)
            {
                return CandidateMatches(candidate) &&
                       _state ==
                           ClientConnectionState.RecoveringProtected;
            }
        }

        public async Task<NegotiatedTunnelEvidence> RecoverAsync(
            TunnelRecoveryCandidate candidate,
            CancellationToken cancellationToken)
        {
            lock (_stateLock)
            {
                if (!CandidateMatches(candidate) ||
                    _state != ClientConnectionState.RecoveringProtected)
                {
                    throw new InvalidOperationException(
                        "test-only stale recovery candidate");
                }
            }

            RecoverySessions.Add(candidate.UserSession);
            var attempt = Interlocked.Increment(
                ref _recoveryAttemptCount);
            if (attempt <= _failuresBeforeSuccess)
            {
                throw new IOException(
                    "test-only healthy gateway unavailable");
            }

            RecoveryStarted.TrySetResult();
            if (_pauseSuccessfulRecovery)
            {
                await AllowRecoveryToFinish.Task.WaitAsync(cancellationToken);
            }

            NegotiatedTunnelEvidence evidence;
            lock (_stateLock)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!CandidateMatches(candidate) ||
                    _state != ClientConnectionState.RecoveringProtected)
                {
                    throw new OperationCanceledException(cancellationToken);
                }

                var endpoint = Assert.Single(
                    NetworkPolicyTestFixtures.Create()
                        .TunnelGatewayEndpoints);
                var tunnelInstanceId = Guid.NewGuid();
                evidence = Evidence(tunnelInstanceId, endpoint);
                _pendingRecoveryEvidence = evidence;
            }

            Recovered.TrySetResult();
            return evidence;
        }

        public bool CompleteRecovery(
            TunnelRecoveryCandidate candidate,
            NegotiatedTunnelEvidence evidence)
        {
            lock (_stateLock)
            {
                if (!CandidateMatches(candidate) ||
                    _state != ClientConnectionState.RecoveringProtected ||
                    candidate.RecoveryCancellation.IsCancellationRequested ||
                    !ReferenceEquals(_pendingRecoveryEvidence, evidence))
                {
                    return false;
                }

                _candidate = new TunnelRecoveryCandidate(
                    candidate.UserSession,
                    candidate.ApplicationId,
                    evidence.TunnelInstanceId,
                    candidate.ConnectionGeneration + 1);
                _evidence = evidence;
                _pendingRecoveryEvidence = null;
                _state = ClientConnectionState.Connected;
                ConnectedPublicationCount++;
                _recoveryCancellation?.Dispose();
                _recoveryCancellation = null;
                return true;
            }
        }

        public void InvalidateRecovery()
        {
            CancellationTokenSource? cancellation;
            lock (_stateLock)
            {
                Interlocked.Increment(ref _safetyEpoch);
                _candidate = null;
                _evidence = null;
                _pendingRecoveryEvidence = null;
                _state = ClientConnectionState.DisconnectedProtected;
                cancellation = _recoveryCancellation;
                _recoveryCancellation = null;
            }

            if (cancellation is null)
            {
                return;
            }

            try
            {
                cancellation.Cancel();
            }
            finally
            {
                cancellation.Dispose();
            }
        }

        public void MarkRecoveryExhausted(
            TunnelRecoveryCandidate candidate)
        {
            lock (_stateLock)
            {
                if (!CandidateMatches(candidate))
                {
                    return;
                }

                _evidence = null;
                _pendingRecoveryEvidence = null;
                _state =
                    ClientConnectionState.RecoveryExhaustedProtected;
            }

            RecoveryExhausted.TrySetResult();
        }

        public void RaiseUnexpectedExit()
        {
            Action? handler;
            lock (_stateLock)
            {
                if (_state != ClientConnectionState.Connected ||
                    _candidate is null)
                {
                    return;
                }

                _recoveryCancellation?.Dispose();
                _recoveryCancellation = new CancellationTokenSource();
                _candidate = _candidate with
                {
                    RecoveryCancellation = _recoveryCancellation.Token,
                };
                _state = ClientConnectionState.RecoveringProtected;
                _evidence = null;
                _pendingRecoveryEvidence = null;
                handler = UnexpectedExit;
            }

            handler?.Invoke();
        }

        private bool CandidateMatches(TunnelRecoveryCandidate candidate) =>
            _candidate is not null &&
            _candidate.ConnectionGeneration ==
                candidate.ConnectionGeneration &&
            _candidate.ApplicationId == candidate.ApplicationId &&
            _candidate.FailedTunnelInstanceId ==
                candidate.FailedTunnelInstanceId &&
            ReferenceEquals(
                _candidate.UserSession,
                candidate.UserSession);

        private static NegotiatedTunnelEvidence Evidence(
            Guid tunnelInstanceId,
            TunnelGatewayEndpoint endpoint) =>
            new(
                tunnelInstanceId,
                ApplicationId,
                endpoint,
                "ikev2-classical-p384-aes256gcm-sha384-v1",
                endpoint.GatewayId,
                42);

        public void Dispose()
        {
            InvalidateRecovery();
        }
    }

    private sealed class SafetyRecordingTunnel(List<string> events) :
        IServiceTunnelController
    {
        private int _disconnectCount;

        public TaskCompletionSource SafetyDisconnect { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int DisconnectCount => Volatile.Read(ref _disconnectCount);

        public ClientConnectionState State =>
            ClientConnectionState.Connected;

        public long CaptureSafetyEpoch() => 0;

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            long expectedSafetyEpoch,
            CancellationToken cancellationToken)
        {
            Assert.Equal(0, expectedSafetyEpoch);
            return ConnectAsync(session, applicationId, cancellationToken);
        }

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            var count = Interlocked.Increment(ref _disconnectCount);
            events.Add(
                count == 1
                    ? "tunnel:disconnect:safety"
                    : "tunnel:disconnect:stop");
            if (count == 1)
            {
                SafetyDisconnect.TrySetResult();
            }

            return Task.CompletedTask;
        }
    }

    private sealed class BlockingActivationTunnel(List<string> events) :
        IServiceTunnelController
    {
        private int _state = (int)ClientConnectionState.DisconnectedProtected;
        private int _disconnectCount;

        public TaskCompletionSource ConnectEntered { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource AllowActivation { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int DisconnectCount => Volatile.Read(ref _disconnectCount);

        public ClientConnectionState State =>
            (ClientConnectionState)Volatile.Read(ref _state);

        public NegotiatedTunnelEvidence? CurrentEvidence { get; private set; }

        public long CaptureSafetyEpoch() => 0;

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            long expectedSafetyEpoch,
            CancellationToken cancellationToken)
        {
            Assert.Equal(0, expectedSafetyEpoch);
            return ConnectAsync(session, applicationId, cancellationToken);
        }

        public async Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            ConnectEntered.TrySetResult();
            await AllowActivation.Task.WaitAsync(cancellationToken);
            Interlocked.Exchange(
                ref _state,
                (int)ClientConnectionState.Connected);
            var endpoint = Assert.Single(
                NetworkPolicyTestFixtures.Create().TunnelGatewayEndpoints);
            CurrentEvidence = new NegotiatedTunnelEvidence(
                Guid.NewGuid(),
                applicationId,
                endpoint,
                "ikev2-classical-p384-aes256gcm-sha384-v1",
                endpoint.GatewayId,
                42,
                PrimaryKeyExchange: "ECP-384",
                TrafficCipher: "AES-256-GCM");
            events.Add("tunnel:connect:activated");
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _disconnectCount);
            Interlocked.Exchange(
                ref _state,
                (int)ClientConnectionState.DisconnectedProtected);
            CurrentEvidence = null;
            events.Add("tunnel:disconnect:contained");
            return Task.CompletedTask;
        }
    }

    private sealed class MutableDeviceBindingMonitor :
        IDeviceInstallationBindingMonitor
    {
        private string _statusCode = "ok";
        private int _inspectionCount;
        private int _adapterStatus =
            (int)CommissionedNetworkAdapterStatus.Available;

        public bool IsEnforced => true;

        public int InspectionCount => Volatile.Read(ref _inspectionCount);

        public DeviceInstallationBindingInspection Inspect()
        {
            Interlocked.Increment(ref _inspectionCount);
            var status = Volatile.Read(ref _statusCode);
            return new DeviceInstallationBindingInspection(
                string.Equals(status, "ok", StringComparison.Ordinal),
                Guid.Parse("11111111-1111-4111-8111-111111111111"),
                status);
        }

        public void Fail(string statusCode)
        {
            Volatile.Write(ref _statusCode, statusCode);
            Interlocked.Exchange(
                ref _adapterStatus,
                (int)CommissionedNetworkAdapterStatus.Ipv4AddressMismatch);
        }

        public CommissionedNetworkAdapterStatus InspectApprovedNetworkAdapter() =>
            (CommissionedNetworkAdapterStatus)Volatile.Read(
                ref _adapterStatus);

        public void SetAdapterStatus(
            CommissionedNetworkAdapterStatus status) =>
            Interlocked.Exchange(ref _adapterStatus, (int)status);
    }

    private sealed class DisabledDeviceBindingMonitor :
        IDeviceInstallationBindingMonitor
    {
        public bool IsEnforced => false;

        public int InspectionCount { get; private set; }

        public DeviceInstallationBindingInspection Inspect()
        {
            InspectionCount++;
            return new DeviceInstallationBindingInspection(
                false,
                Guid.Empty,
                "device_install_binding_inspection_failed");
        }

        public CommissionedNetworkAdapterStatus InspectApprovedNetworkAdapter() =>
            CommissionedNetworkAdapterStatus.NotEnforced;
    }

    private sealed class RecordingWfp(
        List<string> events,
        bool fail = false,
        bool verified = true) : IWfpController
    {
        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add("wfp");
            return fail
                ? Task.FromException(
                    new InvalidOperationException("test-only WFP failure"))
                : Task.CompletedTask;
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add(
                verified
                    ? "wfp:inspect:active"
                    : "wfp:inspect:inactive");
            return Task.FromResult(
                new WfpProtectionHealth(
                    verified,
                    policy.PolicyGeneration,
                    verified ? [policy.PolicyGeneration] : [],
                    verified ? "ok" : "wfp_policy_inventory_mismatch"));
        }
    }

    private sealed class PolicyTrackingWfp : IWfpController
    {
        public uint ActiveInterfaceIndex { get; private set; }

        public List<uint> InspectedInterfaceIndexes { get; } = [];

        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            ActiveInterfaceIndex = policy.TunnelInterfaceIndex;
            return Task.CompletedTask;
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            InspectedInterfaceIndexes.Add(policy.TunnelInterfaceIndex);
            var active = policy.TunnelInterfaceIndex == ActiveInterfaceIndex;
            return Task.FromResult(
                new WfpProtectionHealth(
                    active,
                    policy.PolicyGeneration,
                    active ? [policy.PolicyGeneration] : [],
                    active ? "ok" : "wfp_policy_inventory_mismatch"));
        }
    }

    private sealed class TransientStartupWfp(
        List<string> events,
        int failuresBeforeSuccess) : IWfpController
    {
        private int _applyCount;

        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            _applyCount++;
            events.Add($"wfp:apply:{_applyCount}");
            return _applyCount <= failuresBeforeSuccess
                ? Task.FromException(
                    new InvalidOperationException("test-only BFE unavailable"))
                : Task.CompletedTask;
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add("wfp:inspect:active");
            return Task.FromResult(
                new WfpProtectionHealth(
                    true,
                    policy.PolicyGeneration,
                    [policy.PolicyGeneration],
                    "ok"));
        }
    }

    private sealed class RecoveringWfp : IWfpController
    {
        private int _applyCount;
        private int _inspectionCount;

        public TaskCompletionSource ReapplyStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource AllowReapply { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource RecoveryVerified { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            _applyCount++;
            if (_applyCount == 2)
            {
                ReapplyStarted.TrySetResult();
                await AllowReapply.Task.WaitAsync(cancellationToken);
            }
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            _inspectionCount++;
            var active = _inspectionCount != 2;
            if (_inspectionCount >= 3)
            {
                RecoveryVerified.TrySetResult();
            }

            return Task.FromResult(
                new WfpProtectionHealth(
                    active,
                    policy.PolicyGeneration,
                    active ? [policy.PolicyGeneration] : [],
                    active ? "ok" : "wfp_policy_inventory_mismatch"));
        }
    }

    private sealed class HungInspectionWfp : IWfpController
    {
        private readonly TaskCompletionSource<WfpProtectionHealth> _never =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken) =>
            _never.Task;
    }

    private sealed class RuntimeInspectionFailureWfp(List<string> events) :
        IWfpController
    {
        private int _inspectionCount;

        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add("wfp");
            return Task.CompletedTask;
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            _inspectionCount++;
            if (_inspectionCount == 1)
            {
                events.Add("wfp:inspect:active");
                return Task.FromResult(
                    new WfpProtectionHealth(
                        true,
                        policy.PolicyGeneration,
                        [policy.PolicyGeneration],
                        "ok"));
            }

            events.Add("wfp:inspect:failed");
            return Task.FromException<WfpProtectionHealth>(
                new IOException("test-only WFP inspection failure"));
        }
    }

    private sealed class RecordingServiceTunnel(
        List<string> events) : IServiceTunnelController
    {
        public ClientConnectionState State =>
            ClientConnectionState.DisconnectedProtected;

        public long CaptureSafetyEpoch() => 0;

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            long expectedSafetyEpoch,
            CancellationToken cancellationToken)
        {
            Assert.Equal(0, expectedSafetyEpoch);
            return ConnectAsync(session, applicationId, cancellationToken);
        }

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            events.Add("tunnel:connect");
            return Task.CompletedTask;
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            events.Add("tunnel:disconnect");
            return Task.CompletedTask;
        }
    }

    private sealed class ContainmentRecordingTunnel(
        List<string> events) : IServiceTunnelController
    {
        private int _disconnectCount;

        public TaskCompletionSource EmergencyDisconnect { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ClientConnectionState State =>
            ClientConnectionState.Connected;

        public long CaptureSafetyEpoch() => 0;

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            long expectedSafetyEpoch,
            CancellationToken cancellationToken)
        {
            Assert.Equal(0, expectedSafetyEpoch);
            return ConnectAsync(session, applicationId, cancellationToken);
        }

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            events.Add("tunnel:connect");
            return Task.CompletedTask;
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            var count = Interlocked.Increment(ref _disconnectCount);
            events.Add(
                count == 1
                    ? "tunnel:disconnect:emergency"
                    : "tunnel:disconnect:stop");
            if (count == 1)
            {
                EmergencyDisconnect.TrySetResult();
            }

            return Task.CompletedTask;
        }
    }

    private sealed class FailingDisconnectTunnel(
        List<string> events) : IServiceTunnelController
    {
        public TaskCompletionSource DisconnectAttempted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ClientConnectionState State =>
            ClientConnectionState.Connected;

        public long CaptureSafetyEpoch() => 0;

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            long expectedSafetyEpoch,
            CancellationToken cancellationToken)
        {
            Assert.Equal(0, expectedSafetyEpoch);
            return ConnectAsync(session, applicationId, cancellationToken);
        }

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            events.Add("tunnel:connect");
            return Task.CompletedTask;
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            events.Add("tunnel:disconnect:win32_failure");
            DisconnectAttempted.TrySetResult();
            throw new System.ComponentModel.Win32Exception(
                5,
                "test-only adapter teardown denied");
        }
    }

    private sealed class RecordingEventSink(List<string> events) :
        IServiceEventSink
    {
        public void Write(string safeCode) =>
            events.Add($"event:{safeCode}");
    }

    private sealed class WaitingIpcServer(List<string> events) :
        IIpcRequestServer
    {
        public TaskCompletionSource Started { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task ServeOneAsync(CancellationToken cancellationToken)
        {
            events.Add("ipc");
            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }

    private sealed class RejectOnceThenWaitIpcServer(List<string> events) :
        IIpcRequestServer
    {
        public TaskCompletionSource SecondAttempt { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int CallCount { get; private set; }

        public async Task ServeOneAsync(CancellationToken cancellationToken)
        {
            events.Add("ipc");
            CallCount++;
            if (CallCount == 1)
            {
                throw new IOException("test-only rejected peer");
            }

            SecondAttempt.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }

    private sealed class ListenerUnavailableThenWaitIpcServer(
        List<string> events,
        int failuresBeforeSuccess) : IIpcRequestServer
    {
        public TaskCompletionSource Started { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int CallCount { get; private set; }

        public async Task ServeOneAsync(CancellationToken cancellationToken)
        {
            events.Add("ipc");
            CallCount++;
            if (CallCount <= failuresBeforeSuccess)
            {
                throw new IpcListenerUnavailableException(
                    "SecureTransmission.Test.ListenerUnavailable",
                    new System.ComponentModel.Win32Exception(
                        5,
                        "test-only listener bind denied"));
            }

            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }

    private sealed class MissingSessionThenWaitIpcServer(
        List<string> events,
        int failuresBeforeSuccess) : IIpcRequestServer
    {
        private int _callCount;

        public TaskCompletionSource Started { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int CallCount => Volatile.Read(ref _callCount);

        public async Task ServeOneAsync(CancellationToken cancellationToken)
        {
            events.Add("ipc");
            var call = Interlocked.Increment(ref _callCount);
            if (call <= failuresBeforeSuccess)
            {
                throw new IpcAuthorizedSessionUnavailableException();
            }

            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }

    private sealed class AlwaysRejectingIpcServer(
        List<string> events,
        int budget) : IIpcRequestServer
    {
        public TaskCompletionSource BudgetReached { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int CallCount { get; private set; }

        public Task ServeOneAsync(CancellationToken cancellationToken)
        {
            events.Add("ipc");
            CallCount++;
            if (CallCount == budget)
            {
                BudgetReached.TrySetResult();
            }

            throw new InvalidDataException("test-only rejected peer storm");
        }
    }
}

internal sealed class AdjustableTimeProvider(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset UtcNow { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => UtcNow;
}

public sealed class ClientServiceCommandHandlerTests
{
    private static readonly Guid ApplicationId =
        Guid.Parse("77777777-7777-4777-8777-777777777777");

    private static readonly JsonSerializerOptions WebSerializerOptions =
        new(JsonSerializerDefaults.Web);

    private static readonly IpcCaller ExpectedCaller =
        new(
            "S-1-5-21-111111111-222222222-333333333-1001",
            2,
            IsExpectedInteractiveUser: true,
            IsLocalAdministrator: false,
            LogonAuthenticationId: "0000000000001234");

    [Fact]
    public async Task SignInAndConnect_RequireRecentAcceptedDevicePosture()
    {
        var authentication = new RecordingAuthentication();
        var tunnel = new CommandRecordingTunnel();
        using var protection = CreateProtection();
        var posture = new DevicePostureRuntimeState();
        using var handler = new ClientServiceCommandHandler(
            authentication,
            tunnel,
            protection,
            [AvailableApplication()],
            devicePosture: posture);

        var signIn = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.BeginInteractiveSignIn,
                null,
                ExpectedCaller,
                CancellationToken.None));
        var connect = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.Connect,
                ConnectPayload(),
                ExpectedCaller,
                CancellationToken.None));

        Assert.Equal("device_posture_report_required", signIn.SafeCode);
        Assert.Equal("device_posture_report_required", connect.SafeCode);
        Assert.Equal(0, tunnel.ConnectCount);

        posture.Publish(new DevicePostureRuntimeSnapshot(
            "healthy",
            1,
            DateTimeOffset.UtcNow,
            null,
            null,
            "healthy",
            "recorded_no_automatic_action",
            RemoteAttestationVerified: false,
            RawIdentifiersUploaded: false));
        await handler.HandleAsync(
            IpcOperation.Connect,
            ConnectPayload(),
            ExpectedCaller,
            CancellationToken.None);
        Assert.Equal(1, tunnel.ConnectCount);
    }

    [Fact]
    public async Task Connect_RequiresCallerBoundAuthenticatedMfaSession()
    {
        var authentication = new RecordingAuthentication();
        var tunnel = new CommandRecordingTunnel();
        using var protection = CreateProtection();
        var handler = new ClientServiceCommandHandler(
            authentication,
            tunnel,
            protection,
            [AvailableApplication()]);

        authentication.RequireFailure =
            new ClientCommandDeniedException("authentication_required");
        var denied = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.Connect,
                ConnectPayload(),
                ExpectedCaller,
                CancellationToken.None));
        authentication.RequireFailure = null;
        await handler.HandleAsync(
            IpcOperation.Connect,
            ConnectPayload(),
            ExpectedCaller,
            CancellationToken.None);

        Assert.Equal("authentication_required", denied.SafeCode);
        Assert.Equal(1, tunnel.ConnectCount);
        Assert.Same(authentication.Session, tunnel.LastSession);
    }

    [Fact]
    public async Task AdministratorCannotStartOrReuseInteractiveUserSignIn()
    {
        using var protection = CreateProtection();
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            new CommandRecordingTunnel(),
            protection);
        var administrator = ExpectedCaller with
        {
            IsExpectedInteractiveUser = false,
            IsLocalAdministrator = true,
        };

        var signIn = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.BeginInteractiveSignIn,
                null,
                administrator,
                CancellationToken.None));
        var connect = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.Connect,
                null,
                administrator,
                CancellationToken.None));
        var disconnect = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.Disconnect,
                null,
                administrator,
                CancellationToken.None));
        var status = await handler.HandleAsync(
            IpcOperation.GetStatus,
            null,
            administrator,
            CancellationToken.None);

        Assert.Equal("expected_interactive_user_required", signIn.SafeCode);
        Assert.Equal("expected_interactive_user_required", connect.SafeCode);
        Assert.Equal(
            "expected_interactive_user_required",
            disconnect.SafeCode);
        Assert.NotNull(status);
    }

    [Fact]
    public async Task ApplicationCatalogIsReturnedAndUnexpectedPayloadFailsClosed()
    {
        using var protection = CreateProtection();
        var catalogItem = new ApplicationCatalogItemV1(
            ApplicationId.ToString("D"),
            ApplicationId.ToString("D"),
            "Finance Portal",
            new Uri("https://finance.campus.internal/"),
            "finance.campus.internal",
            "available",
            null,
            42,
            42,
            "APP_FINANCE");
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            new CommandRecordingTunnel(),
            protection,
            [catalogItem]);
        var payload = JsonSerializer.SerializeToElement(new { application = "x" });

        var catalog = await handler.HandleAsync(
                IpcOperation.ListApplications,
                null,
                ExpectedCaller,
                CancellationToken.None);
        var unexpectedPayload =
            await Assert.ThrowsAsync<ClientCommandDeniedException>(
                () => handler.HandleAsync(
                    IpcOperation.Connect,
                    payload,
                    ExpectedCaller,
                    CancellationToken.None));

        var catalogJson = JsonSerializer.SerializeToElement(
            catalog,
            WebSerializerOptions);
        var item = Assert.Single(catalogJson.GetProperty("items").EnumerateArray());
        Assert.Equal(
            ApplicationId.ToString("D"),
            item.GetProperty("applicationId").GetString());
        Assert.Equal("available", item.GetProperty("state").GetString());
        Assert.Equal("application_selection_invalid", unexpectedPayload.SafeCode);
    }

    [Fact]
    public async Task Connect_RequiresAnAuthorizedAvailableApplicationUuid()
    {
        using var protection = CreateProtection();
        var tunnel = new CommandRecordingTunnel();
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            tunnel,
            protection,
            [AvailableApplication()]);
        var otherApplicationId =
            Guid.Parse("88888888-8888-4888-8888-888888888888");

        var missing = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.Connect,
                null,
                ExpectedCaller,
                CancellationToken.None));
        var unlisted = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.Connect,
                ConnectPayload(otherApplicationId),
                ExpectedCaller,
                CancellationToken.None));
        var malformed = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.Connect,
                JsonSerializer.SerializeToElement(new
                {
                    applicationId = ApplicationId,
                    extra = true,
                }),
                ExpectedCaller,
                CancellationToken.None));

        Assert.Equal("application_selection_required", missing.SafeCode);
        Assert.Equal("application_selection_not_authorized", unlisted.SafeCode);
        Assert.Equal("application_selection_invalid", malformed.SafeCode);
        Assert.Equal(0, tunnel.ConnectCount);

        var unavailableHandler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            tunnel,
            protection,
            [AvailableApplication() with
            {
                State = "unavailable",
                UnavailableReason = "Policy is still converging.",
            }]);
        var unavailable = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => unavailableHandler.HandleAsync(
                IpcOperation.Connect,
                ConnectPayload(),
                ExpectedCaller,
                CancellationToken.None));

        Assert.Equal("application_tunnel_not_available", unavailable.SafeCode);
        Assert.Equal(0, tunnel.ConnectCount);
    }

    [Fact]
    public async Task ConnectInvalidatedWhileCatalogIsPausedNeverEntersConfiguredTunnelActivation()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 37);
        var wfp = new HealthyWfp();
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration));
        var tunnelDriver = new ActivationRecordingTunnel();
        var dns = new ActivationRecordingDns();
        await using var coordinator = new TunnelCoordinator(
            wfp,
            tunnelDriver,
            dns);
        var planSource = new UnusedTunnelPlanSource();
        using var tunnel = new ConfiguredTunnelController(
            policy,
            planSource,
            coordinator,
            protection);
        var authentication = new RecordingAuthentication();
        var catalog = new PausedApplicationCatalogSource(
            AvailableApplication());
        using var operationGate = new ClientSafetyOperationGate();
        using var handler = new ClientServiceCommandHandler(
            authentication,
            tunnel,
            protection,
            catalog,
            operationGate);
        using var containment = new ClientDevicePostureContainment(
            authentication,
            tunnel,
            operationGate,
            new CommandEventSink(events));

        var connect = handler.HandleAsync(
            IpcOperation.Connect,
            ConnectPayload(),
            ExpectedCaller,
            CancellationToken.None);
        await catalog.ListStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        var contain = containment.ContainAsync(
            "device_posture_review_required",
            CancellationToken.None);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            tunnel.State);
        Assert.Null(tunnel.CurrentEvidence);

        var observerHistory =
            new List<(ClientConnectionState State, bool HasEvidence)>();
        var observer = Task.Run(async () =>
        {
            do
            {
                observerHistory.Add((
                    tunnel.State,
                    tunnel.CurrentEvidence is not null));
                await Task.Yield();
            }
            while (!connect.IsCompleted || !contain.IsCompleted);
            observerHistory.Add((
                tunnel.State,
                tunnel.CurrentEvidence is not null));
        });

        catalog.AllowList.TrySetResult();
        var denied = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => connect);
        await contain.WaitAsync(TimeSpan.FromSeconds(2));
        await observer.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Equal("safety_containment_in_progress", denied.SafeCode);
        Assert.Equal(0, planSource.CallCount);
        Assert.Equal(0, tunnelDriver.ConnectCount);
        Assert.Equal(0, dns.EnableCount);
        Assert.Null(tunnel.CurrentEvidence);
        Assert.NotEmpty(observerHistory);
        Assert.All(
            observerHistory,
            observation =>
            {
                Assert.Equal(
                    ClientConnectionState.DisconnectedProtected,
                    observation.State);
                Assert.False(observation.HasEvidence);
            });
    }

    [Fact]
    public async Task Connect_ReturnsAndStatusReportsExactApplicationTunnelBinding()
    {
        using var protection = CreateProtection();
        var tunnel = new CommandRecordingTunnel();
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            tunnel,
            protection,
            [AvailableApplication()]);

        var result = await handler.HandleAsync(
            IpcOperation.Connect,
            ConnectPayload(),
            ExpectedCaller,
            CancellationToken.None);
        var connection = Assert.IsType<ApplicationTunnelConnectionV1>(result);
        var status = JsonSerializer.SerializeToElement(
            await handler.HandleAsync(
                IpcOperation.GetStatus,
                null,
                ExpectedCaller,
                CancellationToken.None),
            WebSerializerOptions);

        Assert.Equal(1, connection.SchemaVersion);
        Assert.Equal(ApplicationId, connection.ApplicationId);
        Assert.NotEqual(Guid.Empty, connection.TunnelInstanceId);
        Assert.Equal(ApplicationId, tunnel.LastApplicationId);
        Assert.Equal(
            ApplicationId,
            status.GetProperty("activeApplicationId").GetGuid());
        Assert.Equal("disconnect", status.GetProperty("primaryAction").GetString());
        Assert.Contains(
            ApplicationId.ToString("D"),
            status.GetProperty("displayStatus").GetString(),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Status_RejectsMismatchedActiveApplicationBinding()
    {
        using var protection = CreateProtection();
        var endpoint = Assert.Single(
            NetworkPolicyTestFixtures.Create().TunnelGatewayEndpoints);
        var tunnel = new CommandRecordingTunnel
        {
            State = ClientConnectionState.Connected,
            ActiveApplicationIdOverride =
                Guid.Parse("88888888-8888-4888-8888-888888888888"),
            CurrentEvidence = new NegotiatedTunnelEvidence(
                Guid.NewGuid(),
                ApplicationId,
                endpoint,
                "ikev2-classical-p384-aes256gcm-sha384-v1",
                endpoint.GatewayId,
                42),
        };
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            tunnel,
            protection);

        var exception = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.GetStatus,
                null,
                ExpectedCaller,
                CancellationToken.None));

        Assert.Equal("tunnel_application_binding_invalid", exception.SafeCode);
    }

    [Fact]
    public async Task SignOut_DisconnectsClearsAuthenticationAndReturnsForcedPortalEntry()
    {
        using var protection = CreateProtection();
        var authentication = new RecordingAuthentication();
        var tunnel = new CommandRecordingTunnel
        {
            State = ClientConnectionState.Connected,
        };
        var handler = new ClientServiceCommandHandler(
            authentication,
            tunnel,
            protection);

        var result = await handler.HandleAsync(
            IpcOperation.SignOut,
            null,
            ExpectedCaller,
            CancellationToken.None);
        var json = JsonSerializer.SerializeToElement(result, WebSerializerOptions);

        Assert.Equal(1, tunnel.DisconnectCount);
        Assert.Equal(1, authentication.SignOutCount);
        Assert.Equal(
            "https://idp.example.test/access/?prompt=login",
            json.GetProperty("portalUrl").GetString());
        Assert.True(json.GetProperty("localTeardownConfirmed").GetBoolean());
        Assert.True(json.GetProperty("serverSessionRevoked").GetBoolean());
        Assert.Equal("signed_out", json.GetProperty("completionCode").GetString());
    }

    [Fact]
    public async Task Status_OnlyMarksAnExactHybridNegotiationAsVerified()
    {
        using var protection = CreateProtection();
        var endpoint = Assert.Single(
            NetworkPolicyTestFixtures.Create().TunnelGatewayEndpoints);
        var tunnel = new CommandRecordingTunnel
        {
            State = ClientConnectionState.Connected,
            CurrentEvidence = new NegotiatedTunnelEvidence(
                Guid.NewGuid(),
                Guid.Parse("77777777-7777-4777-8777-777777777777"),
                endpoint,
                "hybrid-profile",
                endpoint.GatewayId,
                42,
                "X25519",
                "ML-KEM-768",
                "AES-256-GCM",
                ApprovedProposalMatched: true,
                DowngradeRejectionRecorded: true),
        };
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            tunnel,
            protection);

        var exact = JsonSerializer.SerializeToElement(
            await handler.HandleAsync(
                IpcOperation.GetStatus,
                null,
                ExpectedCaller,
                CancellationToken.None),
            WebSerializerOptions);
        tunnel.CurrentEvidence = tunnel.CurrentEvidence with
        {
            AdditionalKeyExchange = "unknown-additional-exchange",
        };
        var unknown = JsonSerializer.SerializeToElement(
            await handler.HandleAsync(
                IpcOperation.GetStatus,
                null,
                ExpectedCaller,
                CancellationToken.None),
            WebSerializerOptions);

        Assert.True(
            exact.GetProperty("connectionSecurity")
                .GetProperty("hybridPqcConnectionVerified")
                .GetBoolean());
        Assert.False(
            unknown.GetProperty("connectionSecurity")
                .GetProperty("hybridPqcConnectionVerified")
                .GetBoolean());
    }

    [Theory]
    [InlineData("network_connection_lost_sign_in_required")]
    [InlineData("device_install_binding_review_required")]
    public async Task Status_SafetyAuthenticationBlocksExposeWaitAction(
        string failureCode)
    {
        using var protection = CreateProtection();
        await protection.ApplyInitialAsync(CancellationToken.None);
        var authentication = new RecordingAuthentication
        {
            SnapshotOverride = new InteractiveAuthenticationSnapshot(
                InteractiveAuthenticationState.Failed,
                null,
                failureCode),
        };
        var handler = new ClientServiceCommandHandler(
            authentication,
            new CommandRecordingTunnel(),
            protection);

        var status = await handler.HandleAsync(
            IpcOperation.GetStatus,
            null,
            ExpectedCaller,
            CancellationToken.None);
        var json = JsonSerializer.SerializeToElement(
            status,
            WebSerializerOptions);

        Assert.True(json.GetProperty("protectionActive").GetBoolean());
        Assert.Equal("wait", json.GetProperty("primaryAction").GetString());
        Assert.Equal(
            failureCode,
            json.GetProperty("lastSignInFailure").GetString());
        if (failureCode ==
            "network_connection_lost_sign_in_required")
        {
            Assert.Contains(
                "network connection lost",
                json.GetProperty("displayStatus").GetString(),
                StringComparison.OrdinalIgnoreCase);
        }
        Assert.False(json.TryGetProperty(
            "authenticationLastFailureCode",
            out _));
    }

    [Fact]
    public async Task Status_RecoveredNetworkLossOffersFreshSignInOnlyAfterProtectionVerified()
    {
        using var protection = CreateProtection();
        await protection.ApplyInitialAsync(CancellationToken.None);
        var authentication = new RecordingAuthentication
        {
            SnapshotOverride = new InteractiveAuthenticationSnapshot(
                InteractiveAuthenticationState.SignedOut,
                null,
                "network_connection_lost_sign_in_required"),
        };
        var handler = new ClientServiceCommandHandler(
            authentication,
            new CommandRecordingTunnel(),
            protection);

        var status = await handler.HandleAsync(
            IpcOperation.GetStatus,
            null,
            ExpectedCaller,
            CancellationToken.None);
        var json = JsonSerializer.SerializeToElement(
            status,
            WebSerializerOptions);

        Assert.Equal(
            "SignedOut",
            json.GetProperty("authenticationState").GetString());
        Assert.Equal("signIn", json.GetProperty("primaryAction").GetString());
        Assert.Equal(
            "network_connection_lost_sign_in_required",
            json.GetProperty("lastSignInFailure").GetString());
        Assert.Contains(
            "network connection restored",
            json.GetProperty("displayStatus").GetString(),
            StringComparison.OrdinalIgnoreCase);
        Assert.Contains(
            "sign in again",
            json.GetProperty("displayStatus").GetString(),
            StringComparison.OrdinalIgnoreCase);

        using var unverifiedProtection = CreateProtection();
        var waitingHandler = new ClientServiceCommandHandler(
            authentication,
            new CommandRecordingTunnel(),
            unverifiedProtection);
        var waitingJson = JsonSerializer.SerializeToElement(
            await waitingHandler.HandleAsync(
                IpcOperation.GetStatus,
                null,
                ExpectedCaller,
                CancellationToken.None),
            WebSerializerOptions);

        Assert.False(
            waitingJson.GetProperty("protectionActive").GetBoolean());
        Assert.Equal(
            "SignedOut",
            waitingJson.GetProperty("authenticationState").GetString());
        Assert.Equal(
            "wait",
            waitingJson.GetProperty("primaryAction").GetString());
    }

    [Theory]
    [InlineData(
        ClientConnectionState.RecoveringProtected,
        "wait",
        "fresh binding")]
    [InlineData(
        ClientConnectionState.RecoveryExhaustedProtected,
        "selectApplication",
        "choose the approved application")]
    public async Task Status_ExplainsProtectedAutomaticRecoveryPhases(
        ClientConnectionState connectionState,
        string expectedAction,
        string expectedGuidance)
    {
        using var protection = CreateProtection();
        await protection.ApplyInitialAsync(CancellationToken.None);
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            new CommandRecordingTunnel
            {
                State = connectionState,
            },
            protection);

        var status = JsonSerializer.SerializeToElement(
            await handler.HandleAsync(
                IpcOperation.GetStatus,
                null,
                ExpectedCaller,
                CancellationToken.None),
            WebSerializerOptions);

        Assert.Equal(
            connectionState.ToString(),
            status.GetProperty("connectionState").GetString());
        Assert.Equal(
            expectedAction,
            status.GetProperty("primaryAction").GetString());
        Assert.Contains(
            expectedGuidance,
            status.GetProperty("displayStatus").GetString(),
            StringComparison.OrdinalIgnoreCase);
        Assert.Equal(
            "disconnected",
            status.GetProperty("connectionSecurity")
                .GetProperty("state")
                .GetString());
    }

    [Fact]
    public void DynamicCatalogParser_RequiresCertificateContextAndAllowsTransportTelemetry()
    {
        var valid = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            generatedAt = "2026-08-03T12:34:56.000Z",
            deviceContext = "certificate",
            pqcCapability = VerifiedPqcCapabilityFixture(),
            items = new[]
            {
                new
                {
                    id = "77777777-7777-4777-8777-777777777777",
                    applicationId =
                        "77777777-7777-4777-8777-777777777777",
                    displayName = "Finance Portal",
                    launchUri = "https://finance.campus.internal:9443/",
                    fqdn = "finance.campus.internal",
                    state = "available",
                    unavailableReason = (string?)null,
                    policyGeneration = 42,
                    firewallGeneration = 43,
                    supportCode = "APP_FINANCE",
                    vip = "10.40.0.20",
                    protocol = "tcp",
                    port = 9443,
                },
            },
        });

        var catalog = ClientApplicationCatalogParser.Parse(valid);
        var forged = Encoding.UTF8.GetBytes(
            Encoding.UTF8.GetString(valid).Replace(
                "\"certificate\"",
                "\"caller-supplied-device\"",
                StringComparison.Ordinal));

        Assert.Equal(
            "77777777-7777-4777-8777-777777777777",
            Assert.Single(catalog.Items).ApplicationId);
        Assert.Equal(
            "77777777-7777-4777-8777-777777777777",
            Assert.Single(catalog.Items).Id);
        Assert.Equal(43, Assert.Single(catalog.Items).FirewallGeneration);
        Assert.True(catalog.PqcCapability?.Verified);
        Assert.Equal(
            "ML-KEM-768",
            catalog.PqcCapability?.Evidence?.AdditionalKeyExchange);
        Assert.Throws<SecurityException>(
            () => ClientApplicationCatalogParser.Parse(forged));
        Assert.Throws<SecurityException>(() =>
            ClientApplicationCatalogParser.Parse(Encoding.UTF8.GetBytes(
                Encoding.UTF8.GetString(valid).Replace(
                    "ML-KEM-768",
                    "unknown-additional-exchange",
                    StringComparison.Ordinal))));
    }

    [Fact]
    public void DynamicCatalogParser_RejectsCrossStackIdentityAndFirewallGenerationMismatch()
    {
        static byte[] Catalog(string id, long firewallGeneration) =>
            JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                generatedAt = "2026-08-03T12:34:56.000Z",
                deviceContext = "certificate",
                pqcCapability = VerifiedPqcCapabilityFixture(),
                items = new[]
                {
                    new
                    {
                        id,
                        applicationId = "33333333-3333-4333-8333-333333333333",
                        displayName = "Finance Portal",
                        launchUri = "https://finance.campus.internal:9443/",
                        fqdn = "finance.campus.internal",
                        vip = "10.40.0.20",
                        protocol = "tcp",
                        port = 9443,
                        policyGeneration = 42,
                        firewallGeneration,
                        state = "available",
                        unavailableReason = (string?)null,
                        supportCode = "POLICY_MATCHED",
                    },
                },
            });

        var exactServerShape = Catalog(
            "33333333-3333-4333-8333-333333333333",
            43);
        var parsed = ClientApplicationCatalogParser.Parse(exactServerShape);

        Assert.Equal(43, Assert.Single(parsed.Items).FirewallGeneration);
        Assert.Throws<SecurityException>(() =>
            ClientApplicationCatalogParser.Parse(Catalog(
                "44444444-4444-4444-8444-444444444444",
                43)));
        Assert.Throws<SecurityException>(() =>
            ClientApplicationCatalogParser.Parse(Catalog(
                "33333333-3333-4333-8333-333333333333",
                0)));
    }

    private static object VerifiedPqcCapabilityFixture() => new
    {
        architecture_label = "PQC-grade architecture",
        verified = true,
        state = "hybrid-pqc-capability-verified",
        evidence = new
        {
            artifact_sha256 = new string('a', 64),
            artifact_name = "packet-path-result.json",
            base_key_exchange = "X25519",
            additional_key_exchange = "ML-KEM-768",
            traffic_cipher = "AES-256-GCM",
            rekey_verified = true,
            downgrade_rejection_verified = true,
            verifier_name = "Independent packet-path verifier",
            verifier_key_id = "demo-verifier-2026",
            verified_at = "2026-08-03T12:30:00.000Z",
            valid_until = "2026-08-04T12:30:00.000Z",
        },
        production_integration = new
        {
            external_key_provider_contract = "QRNG/CA/HSM provider contract",
            signing_provider = "ML-DSA signing provider",
            trust_roots = "Offline trust roots",
            rotation = "Audited rotation",
            downgrade_policy = "Fail-closed downgrade policy",
        },
    };

    [Fact]
    public async Task SecurityPrerequisiteFailureReturnsStableCodeThroughDispatcher()
    {
        using var protection = CreateProtection();
        var tunnel = new CommandRecordingTunnel
        {
            ConnectFailure = new System.Security.SecurityException(
                "test-only sensitive dependency detail"),
        };
        var dispatcher = new IpcDispatcher(
            new ClientServiceCommandHandler(
                new RecordingAuthentication(),
                tunnel,
                protection,
                [AvailableApplication()]));
        var requestId = Guid.NewGuid();
        var request = JsonSerializer.SerializeToUtf8Bytes(
            new IpcRequest(
                IpcProtocol.Version,
                requestId,
                IpcOperation.Connect,
                ConnectPayload()));

        var encodedResponse = await dispatcher.DispatchAsync(
            request,
            ExpectedCaller);
        var response = IpcDispatcher.DeserializeResponse(encodedResponse);

        Assert.False(response.Success);
        Assert.Equal("security_prerequisite_unavailable", response.Code);
        Assert.DoesNotContain(
            "sensitive",
            Encoding.UTF8.GetString(encodedResponse),
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UnverifiedProtection_IsReportedAndBlocksNetworkProducingCommands()
    {
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 37);
        using var protection = new WfpProtectionReconciler(
            new UnavailableWfp(),
            policy,
            new WfpProtectionState(policy.PolicyGeneration));
        var authentication = new RecordingAuthentication();
        var handler = new ClientServiceCommandHandler(
            authentication,
            new CommandRecordingTunnel(),
            protection);

        var status = await handler.HandleAsync(
            IpcOperation.GetStatus,
            null,
            ExpectedCaller,
            CancellationToken.None);
        var statusJson = JsonSerializer.SerializeToElement(
            status,
            WebSerializerOptions);
        var denied = await Assert.ThrowsAsync<ClientCommandDeniedException>(
            () => handler.HandleAsync(
                IpcOperation.BeginInteractiveSignIn,
                null,
                ExpectedCaller,
                CancellationToken.None));

        Assert.False(
            statusJson.GetProperty("protectionActive").GetBoolean());
        Assert.Equal(
            "wfp_not_verified",
            statusJson.GetProperty("protectionStatusCode").GetString());
        Assert.Equal("network_protection_unavailable", denied.SafeCode);
        Assert.Equal(0, authentication.BeginCount);
    }

    [Fact]
    public async Task Status_ReportsAnExpiredHealthObservationAsInactive()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var timeProvider = new AdjustableTimeProvider(now);
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 37);
        var state = new WfpProtectionState(
            policy.PolicyGeneration,
            timeProvider,
            TimeSpan.FromSeconds(15));
        state.Publish(
            new WfpProtectionHealth(
                true,
                policy.PolicyGeneration,
                [policy.PolicyGeneration],
                "ok"),
            now);
        using var protection = new WfpProtectionReconciler(
            new HealthyWfp(),
            policy,
            state,
            timeProvider);
        var handler = new ClientServiceCommandHandler(
            new RecordingAuthentication(),
            new CommandRecordingTunnel(),
            protection);
        timeProvider.UtcNow = now.AddSeconds(16);

        var status = await handler.HandleAsync(
            IpcOperation.GetStatus,
            null,
            ExpectedCaller,
            CancellationToken.None);
        var statusJson = JsonSerializer.SerializeToElement(
            status,
            WebSerializerOptions);

        Assert.False(
            statusJson.GetProperty("protectionActive").GetBoolean());
        Assert.Equal(
            "wfp_health_stale",
            statusJson.GetProperty("protectionStatusCode").GetString());
    }

    private sealed class RecordingAuthentication :
        IInteractiveOidcSessionController
    {
        public ValidatedOidcSession Session { get; } =
            new(
                Guid.Parse("464897da-d60c-43ba-82a4-927d08b96a67"),
                9,
                SecurityProtocolTestFixtures.Now.AddMinutes(-1),
                SecurityProtocolTestFixtures.Now.AddMinutes(4),
                "urn:secure-transmission:acr:mfa",
                ["pwd", "totp"],
                new OidcAccessToken("test-only-access-token"),
                new OidcIdToken("test-only-id-token"));

        public ClientCommandDeniedException? RequireFailure { get; set; }

        public int BeginCount { get; private set; }

        public int SignOutCount { get; private set; }

        public InteractiveAuthenticationSnapshot? SnapshotOverride { get; set; }

        public Task<Uri> BeginAsync(
            IpcCaller caller,
            CancellationToken cancellationToken)
        {
            BeginCount++;
            return Task.FromResult(
                new Uri("https://idp.example.test/authorize?state=redacted"));
        }

        public InteractiveAuthenticationSnapshot GetSnapshot(IpcCaller caller) =>
            SnapshotOverride ??
            new InteractiveAuthenticationSnapshot(
                InteractiveAuthenticationState.Authenticated,
                Session.ExpiresAt,
                null);

        public ValidatedOidcSession GetRequiredSession(IpcCaller caller)
        {
            if (RequireFailure is not null)
            {
                throw RequireFailure;
            }

            return Session;
        }

        public Task<AuthenticationSignOutResult> SignOutAsync(
            IpcCaller caller,
            CancellationToken cancellationToken)
        {
            SignOutCount++;
            return Task.FromResult(
                new AuthenticationSignOutResult(
                    new Uri("https://idp.example.test/access/?prompt=login"),
                    ServerSessionRevoked: true,
                    "signed_out"));
        }

        public Task InvalidateAllAsync(
            InteractiveSessionInvalidationReason reason,
            CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public bool IsCurrentSession(ValidatedOidcSession session) =>
            RequireFailure is null &&
            (SnapshotOverride is null ||
             SnapshotOverride.State ==
                 InteractiveAuthenticationState.Authenticated) &&
            ReferenceEquals(Session, session);

        public void RestoreAfterNetworkRecovery()
        {
        }
    }

    private static WfpProtectionReconciler CreateProtection()
    {
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 37);
        return new WfpProtectionReconciler(
            new HealthyWfp(),
            policy,
            new WfpProtectionState(policy.PolicyGeneration));
    }

    private static ApplicationCatalogItemV1 AvailableApplication(
        Guid applicationId = default)
    {
        var selectedId = applicationId == Guid.Empty
            ? ApplicationId
            : applicationId;
        return new ApplicationCatalogItemV1(
            selectedId.ToString("D"),
            selectedId.ToString("D"),
            "Finance Portal",
            new Uri("https://finance.campus.internal/"),
            "finance.campus.internal",
            "available",
            null,
            37,
            37,
            "APP_FINANCE");
    }

    private static JsonElement ConnectPayload(Guid applicationId = default)
    {
        var selectedId = applicationId == Guid.Empty
            ? ApplicationId
            : applicationId;
        return JsonSerializer.SerializeToElement(new
        {
            applicationId = selectedId,
        });
    }

    private sealed class HealthyWfp : IWfpController
    {
        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken) =>
            Task.FromResult(
                new WfpProtectionHealth(
                    true,
                    policy.PolicyGeneration,
                    [policy.PolicyGeneration],
                    "ok"));
    }

    private sealed class PausedApplicationCatalogSource(
        ApplicationCatalogItemV1 item) : IApplicationCatalogSource
    {
        public TaskCompletionSource ListStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource AllowList { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<ApplicationCatalogV1> ListAsync(
            ValidatedOidcSession session,
            CancellationToken cancellationToken)
        {
            ListStarted.TrySetResult();
            await AllowList.Task.WaitAsync(cancellationToken);
            return new ApplicationCatalogV1(
                1,
                DateTimeOffset.UtcNow,
                [item]);
        }
    }

    private sealed class UnusedTunnelPlanSource :
        ITunnelConnectionPlanSource
    {
        public int CallCount { get; private set; }

        public Task<IssuedTunnelConnectionPlan> IssueAsync(
            ValidatedOidcSession oidcSession,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            CallCount++;
            throw new InvalidOperationException(
                "A stale catalog operation must not request a tunnel plan.");
        }
    }

    private sealed class ActivationRecordingTunnel : ITunnelDriver
    {
        public int ConnectCount { get; private set; }

        public int DisconnectCount { get; private set; }

        public Task<NegotiatedTunnelEvidence> ConnectAsync(
            TunnelConnectionPlan plan,
            CancellationToken cancellationToken)
        {
            ConnectCount++;
            throw new InvalidOperationException(
                "A stale catalog operation must not activate a tunnel.");
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            DisconnectCount++;
            return Task.CompletedTask;
        }
    }

    private sealed class ActivationRecordingDns : IProtectedDnsController
    {
        public int EnableCount { get; private set; }

        public int DisableCount { get; private set; }

        public Task EnableAsync(CancellationToken cancellationToken)
        {
            EnableCount++;
            throw new InvalidOperationException(
                "A stale catalog operation must not enable protected DNS.");
        }

        public Task DisableAsync(CancellationToken cancellationToken)
        {
            DisableCount++;
            return Task.CompletedTask;
        }
    }

    private sealed class CommandEventSink(List<string> events) :
        IServiceEventSink
    {
        public void Write(string safeCode) => events.Add(safeCode);
    }

    private sealed class UnavailableWfp : IWfpController
    {
        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken) =>
            Task.FromException(
                new InvalidOperationException("test-only BFE unavailable"));

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken) =>
            Task.FromResult(
                new WfpProtectionHealth(
                    false,
                    policy.PolicyGeneration,
                    [],
                    "wfp_open_read_0x000006BA"));
    }

    private sealed class CommandRecordingTunnel : IServiceTunnelController
    {
        public ClientConnectionState State { get; set; } =
            ClientConnectionState.DisconnectedProtected;

        public NegotiatedTunnelEvidence? CurrentEvidence { get; set; }

        public Guid? ActiveApplicationIdOverride { get; set; }

        public Guid? ActiveApplicationId =>
            ActiveApplicationIdOverride ??
            (State == ClientConnectionState.Connected
                ? CurrentEvidence?.ApplicationId
                : null);

        public long CaptureSafetyEpoch() => 0;

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            long expectedSafetyEpoch,
            CancellationToken cancellationToken)
        {
            Assert.Equal(0, expectedSafetyEpoch);
            return ConnectAsync(session, applicationId, cancellationToken);
        }

        public int ConnectCount { get; private set; }

        public ValidatedOidcSession? LastSession { get; private set; }

        public Guid? LastApplicationId { get; private set; }

        public Exception? ConnectFailure { get; set; }

        public int DisconnectCount { get; private set; }

        public Task ConnectAsync(
            ValidatedOidcSession session,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            ConnectCount++;
            LastSession = session;
            LastApplicationId = applicationId;
            if (ConnectFailure is not null)
            {
                return Task.FromException(ConnectFailure);
            }

            var endpoint = Assert.Single(
                NetworkPolicyTestFixtures.Create().TunnelGatewayEndpoints);
            State = ClientConnectionState.Connected;
            CurrentEvidence = new NegotiatedTunnelEvidence(
                Guid.NewGuid(),
                applicationId,
                endpoint,
                "ikev2-classical-p384-aes256gcm-sha384-v1",
                endpoint.GatewayId,
                42,
                PrimaryKeyExchange: "ECP-384",
                AdditionalKeyExchange: null,
                TrafficCipher: "AES-256-GCM",
                ApprovedProposalMatched: true,
                DowngradeRejectionRecorded: false);
            return Task.CompletedTask;
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            DisconnectCount++;
            State = ClientConnectionState.DisconnectedProtected;
            CurrentEvidence = null;
            return Task.CompletedTask;
        }
    }
}

public sealed class ConfiguredTunnelControllerTests
{
    private static readonly Guid ApplicationId =
        Guid.Parse("77777777-7777-4777-8777-777777777777");

    [Fact]
    public async Task ConnectRejectsStaleExpectedSafetyEpochBeforeAnyNetworkDependency()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var wfp = new OrderedWfp(events);
        var source = new OrderedPlanSource(
            IssuedPlan(policy.TunnelGatewayEndpoints[0], 51),
            events);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            wfp,
            new ControllerRecordingTunnel(events),
            new ControllerRecordingDns(events));
        using var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        var expectedSafetyEpoch = controller.CaptureSafetyEpoch();

        controller.InvalidateRecovery();
        await Assert.ThrowsAsync<SecurityException>(() =>
            controller.ConnectAsync(
                Session(),
                ApplicationId,
                expectedSafetyEpoch,
                CancellationToken.None));

        Assert.Empty(events);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            controller.State);
        Assert.Null(controller.CurrentEvidence);
    }

    [Fact]
    public async Task Connect_ReconcilesAndVerifiesWfpBeforeBrokerPlanIssuance()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var wfp = new OrderedWfp(events);
        var issued = IssuedPlan(policy.TunnelGatewayEndpoints[0], 51);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            protection,
            new ControllerRecordingTunnel(events),
            new ControllerRecordingDns(events));
        var controller = new ConfiguredTunnelController(
            policy,
            new OrderedPlanSource(issued, events),
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        await controller.ConnectAsync(
            Session(),
            ApplicationId,
            CancellationToken.None);

        Assert.Equal(
            ["wfp:inspect", "wfp:apply", "wfp:inspect", "plan:issue"],
            events.Take(4));
    }

    [Fact]
    public async Task Connect_ReverifiesWfpAfterBrokerPlanIssuanceBeforeTunnelConsumesAssertion()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var wfp = new WfpLossAfterPlanIssuance(events);
        var issued = IssuedPlan(policy.TunnelGatewayEndpoints[0], 51);
        var state = new WfpProtectionState(policy.PolicyGeneration);
        await using var coordinator = new TunnelCoordinator(
            wfp,
            new ControllerRecordingTunnel(events),
            new ControllerRecordingDns(events));
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            state,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        var controller = new ConfiguredTunnelController(
            policy,
            new OrderedPlanSource(issued, events),
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => controller.ConnectAsync(
                Session(),
                ApplicationId,
                CancellationToken.None));

        Assert.Equal(
            [
                "wfp:inspect:1",
                "wfp:apply:1",
                "wfp:inspect:2",
                "plan:issue",
                "wfp:inspect:3",
                "wfp:apply:2",
            ],
            events);
        Assert.DoesNotContain("tunnel", events);
        Assert.DoesNotContain("dns", events);
        Assert.False(state.Read().IsActive);
        Assert.Equal("wfp_reapply_failed", state.Read().StatusCode);
    }

    [Fact]
    public async Task ConnectInvalidatedDuringPlanIssuanceNeverPublishesConnectedContext()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var source = new PausedPlanSource(
            IssuedPlan(policy.TunnelGatewayEndpoints[0], 51));
        var wfp = new ControllerRecordingWfp(events);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            wfp,
            new ControllerRecordingTunnel(events),
            new ControllerRecordingDns(events));
        using var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        var connect = controller.ConnectAsync(
            Session(),
            ApplicationId,
            CancellationToken.None);
        await source.IssueStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        controller.InvalidateRecovery();
        var observerHistory =
            new List<(ClientConnectionState State, bool HasEvidence)>();
        void ObservePublicState() => observerHistory.Add((
            controller.State,
            controller.CurrentEvidence is not null));
        ObservePublicState();

        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            controller.State);
        Assert.Null(controller.CurrentEvidence);

        source.AllowIssue.TrySetResult();
        do
        {
            ObservePublicState();
            await Task.Yield();
        }
        while (!connect.IsCompleted);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connect);
        ObservePublicState();

        Assert.True(source.CancellationObservedAfterRelease);
        Assert.DoesNotContain("tunnel", events);
        Assert.DoesNotContain("dns", events);
        Assert.NotEmpty(observerHistory);
        Assert.All(
            observerHistory,
            observation =>
            {
                Assert.Equal(
                    ClientConnectionState.DisconnectedProtected,
                    observation.State);
                Assert.False(observation.HasEvidence);
            });
    }

    [Fact]
    public async Task DrainedGatewayRetryUsesFreshAssertionBoundToNextExactGateway()
    {
        var now = SecurityProtocolTestFixtures.Now;
        var deviceId =
            Guid.Parse("97938df6-d95c-49cc-9cf1-d455515f9907");
        var primary = new TunnelGatewayEndpoint(
            "gateway-primary",
            "192.0.2.25",
            500,
            TunnelTransportProtocol.Ikev2);
        var secondary = new TunnelGatewayEndpoint(
            "gateway-secondary",
            "192.0.2.26",
            500,
            TunnelTransportProtocol.Ikev2);
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51) with
        {
            TunnelGatewayEndpoints = [primary, secondary],
            ProtectedNetworks = ["10.80.0.0/24"],
            ProtectedResolverEstablished = true,
            ProtectedDnsServers = ["10.80.0.53"],
        };
        var source = new BrokerTunnelConnectionPlanSource(
            deviceId,
            policy,
            "ikev2-classical-p384-aes256gcm-sha384-v1",
            null!,
            null!,
            null!,
            new FixedTimeProvider(now));
        var requests = new List<(
            Guid ApplicationId,
            Guid TunnelInstanceId,
            string Nonce,
            string GatewayId)>();
        using var certificates = TestCertificateChain.Create("broker.example.test");
        using var transport = new RecordingMutualTlsTransport(
            new ProvenMachineCertificate(deviceId, new string('A', 64)),
            async (request, cancellationToken) =>
            {
                var body = await request.Content!
                    .ReadAsByteArrayAsync(cancellationToken);
                using var document = JsonDocument.Parse(body);
                var root = document.RootElement;
                requests.Add((
                    root.GetProperty("application_id").GetGuid(),
                    root.GetProperty("tunnel_instance_id").GetGuid(),
                    root.GetProperty("client_nonce").GetString()!,
                    root.GetProperty("gateway_id").GetString()!));
                if (requests.Count == 1)
                {
                    return new System.Net.Http.HttpResponseMessage(
                        System.Net.HttpStatusCode.ServiceUnavailable);
                }

                var response = JsonSerializer.Serialize(new
                {
                    assertion = new string('B', 128),
                    assertion_id =
                        Guid.Parse("1853e65f-2bc0-40e1-a2e3-299430570227"),
                    expires_at = CanonicalUtc(now.AddSeconds(90)),
                    gateway_id = secondary.GatewayId,
                    device_id = deviceId,
                    application_id = ApplicationId,
                    policy_generation = 51,
                    protected_networks = policy.ProtectedNetworks,
                    protected_dns_servers = policy.ProtectedDnsServers,
                });
                return new System.Net.Http.HttpResponseMessage(
                    System.Net.HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        response,
                        Encoding.UTF8,
                        "application/json"),
                };
            });
        using var broker = new TunnelBrokerClient(
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test/api/v1/"),
                certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            transport,
            new FixedTimeProvider(now));
        var session = new BrokerSessionCredential(
            "st_session_0123456789ABCDEF0123456789abcDEF01234567890",
            "0123456789ABCDEF0123456789abcDEF01234567890",
            new Uri("https://broker.example.test/"));

        using var issued = await source.IssueFromCommissionedGatewaysAsync(
            broker,
            session,
            [primary, secondary],
            ApplicationId,
            CancellationToken.None);

        Assert.Equal(2, requests.Count);
        Assert.All(requests, request =>
            Assert.Equal(ApplicationId, request.ApplicationId));
        Assert.Equal(primary.GatewayId, requests[0].GatewayId);
        Assert.Equal(secondary.GatewayId, requests[1].GatewayId);
        Assert.NotEqual(requests[0].TunnelInstanceId, requests[1].TunnelInstanceId);
        Assert.NotEqual(requests[0].Nonce, requests[1].Nonce);
        Assert.Equal(secondary, issued.ConnectionPlan.GatewayEndpoint);
        Assert.Equal(
            secondary.GatewayId,
            issued.ConnectionPlan.TunnelAssertion.GatewayId);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task BrokerPlanSourceRejectsPolicyOrProtectedInfrastructureMismatchBeforePlan(
        bool generationMismatch)
    {
        var now = SecurityProtocolTestFixtures.Now;
        var deviceId =
            Guid.Parse("97938df6-d95c-49cc-9cf1-d455515f9907");
        var gateway = new TunnelGatewayEndpoint(
            "gateway-primary",
            "192.0.2.25",
            500,
            TunnelTransportProtocol.Ikev2);
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51) with
        {
            TunnelGatewayEndpoints = [gateway],
            ProtectedNetworks = ["10.80.0.0/24"],
            ProtectedResolverEstablished = true,
            ProtectedDnsServers = ["10.80.0.53"],
        };
        var source = new BrokerTunnelConnectionPlanSource(
            deviceId,
            policy,
            "ikev2-classical-p384-aes256gcm-sha384-v1",
            null!,
            null!,
            null!,
            new FixedTimeProvider(now));
        IReadOnlyList<string> responseProtectedNetworks = generationMismatch
            ? policy.ProtectedNetworks
            : ["10.81.0.0/24"];
        IReadOnlyList<string> responseProtectedDnsServers = generationMismatch
            ? policy.ProtectedDnsServers
            : ["10.81.0.53"];
        using var certificates = TestCertificateChain.Create("broker.example.test");
        using var transport = new RecordingMutualTlsTransport(
            new ProvenMachineCertificate(deviceId, new string('A', 64)),
            (_, _) =>
            {
                var response = JsonSerializer.Serialize(new
                {
                    assertion = new string('B', 128),
                    assertion_id =
                        Guid.Parse("1853e65f-2bc0-40e1-a2e3-299430570227"),
                    expires_at = CanonicalUtc(now.AddSeconds(90)),
                    gateway_id = gateway.GatewayId,
                    device_id = deviceId,
                    application_id = ApplicationId,
                    policy_generation = generationMismatch ? 50 : 51,
                    protected_networks = responseProtectedNetworks,
                    protected_dns_servers = responseProtectedDnsServers,
                });
                return Task.FromResult(new System.Net.Http.HttpResponseMessage(
                    System.Net.HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        response,
                        Encoding.UTF8,
                        "application/json"),
                });
            });
        using var broker = new TunnelBrokerClient(
            new TunnelBrokerConfiguration(
                new Uri("https://broker.example.test/api/v1/"),
                certificates.CreatePolicy(),
                TimeSpan.FromSeconds(5),
                8 * 1024),
            transport,
            new FixedTimeProvider(now));
        var session = new BrokerSessionCredential(
            "st_session_0123456789ABCDEF0123456789abcDEF01234567890",
            "0123456789ABCDEF0123456789abcDEF01234567890",
            new Uri("https://broker.example.test/"));

        var exception = await Assert.ThrowsAsync<TunnelBrokerException>(
            () => source.IssueFromCommissionedGatewaysAsync(
                broker,
                session,
                [gateway],
                ApplicationId,
                CancellationToken.None));

        Assert.Equal(
            generationMismatch
                ? "tunnel_broker_policy_generation_mismatch"
                : "tunnel_broker_protected_infrastructure_mismatch",
            exception.SafeCode);
    }

    [Fact]
    public void EndpointSelection_UsesHealthOrderButCannotExpandCommissionedWfpTuples()
    {
        var deviceId =
            Guid.Parse("97938df6-d95c-49cc-9cf1-d455515f9907");
        var primary = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var secondary = new TunnelGatewayEndpoint(
            "gateway-secondary",
            "192.0.2.26",
            500,
            TunnelTransportProtocol.Ikev2);
        var policy = primary with
        {
            TunnelGatewayEndpoints =
            [
                primary.TunnelGatewayEndpoints[0],
                secondary,
            ],
        };
        var source = new BrokerTunnelConnectionPlanSource(
            deviceId,
            policy,
            "ikev2-classical-p384-aes256gcm-sha384-v1",
            null!,
            null!,
            null!);
        var now = SecurityProtocolTestFixtures.Now;
        var discovery = new TunnelGatewayEndpointDiscovery(
            now,
            deviceId,
            [
                new TunnelGatewayEndpointCandidate(
                    secondary,
                    4500,
                    [
                        "ikev2-classical-p384-aes256gcm-sha384-v1",
                        "ikev2-hybrid-mlkem768-aes256gcm-sha384-v1",
                    ],
                    5,
                    100,
                    51,
                    now.AddSeconds(15)),
                new TunnelGatewayEndpointCandidate(
                    primary.TunnelGatewayEndpoints[0],
                    4500,
                    [
                        "ikev2-classical-p384-aes256gcm-sha384-v1",
                        "ikev2-hybrid-mlkem768-aes256gcm-sha384-v1",
                    ],
                    80,
                    100,
                    51,
                    now.AddSeconds(15)),
            ]);
        var uncommissioned = discovery with
        {
            Items =
            [
                new TunnelGatewayEndpointCandidate(
                    secondary with { Address = "192.0.2.99" },
                    4500,
                    [
                        "ikev2-classical-p384-aes256gcm-sha384-v1",
                        "ikev2-hybrid-mlkem768-aes256gcm-sha384-v1",
                    ],
                    1,
                    100,
                    51,
                    now.AddSeconds(15)),
            ],
        };

        Assert.Equal(
            secondary,
            source.SelectCommissionedEndpoint(discovery));
        var exception = Assert.Throws<TunnelBrokerException>(
            () => source.SelectCommissionedEndpoint(uncommissioned));
        Assert.Equal("tunnel_endpoint_not_commissioned", exception.SafeCode);
    }

    [Fact]
    public async Task SwitchingApplicationsTearsDownTheSoleSaBeforeIssuingFreshBinding()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var secondApplicationId =
            Guid.Parse("88888888-8888-4888-8888-888888888888");
        var wfp = new ControllerRecordingWfp(events);
        var source = new FreshApplicationPlanSource(
            policy.TunnelGatewayEndpoints[0],
            policy.PolicyGeneration,
            events);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            wfp,
            new ControllerRecordingTunnel(events),
            new ControllerRecordingDns(events));
        var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        await controller.ConnectAsync(
            Session(),
            ApplicationId,
            CancellationToken.None);
        await controller.ConnectAsync(
            Session(),
            secondApplicationId,
            CancellationToken.None);

        Assert.Equal(
            [ApplicationId, secondApplicationId],
            source.Issued.Select(item => item.ApplicationId));
        Assert.NotEqual(
            source.Issued[0].TunnelInstanceId,
            source.Issued[1].TunnelInstanceId);
        Assert.Equal(secondApplicationId, controller.ActiveApplicationId);
        Assert.Equal(
            source.Issued[1].TunnelInstanceId,
            controller.CurrentEvidence?.TunnelInstanceId);
        var disconnectIndex = events.FindIndex(
            value => value == "tunnel:disconnect");
        var secondIssueIndex = events.FindIndex(
            value => value == $"plan:issue:{secondApplicationId:D}");
        Assert.InRange(disconnectIndex, 0, int.MaxValue);
        Assert.True(
            disconnectIndex < secondIssueIndex,
            "The existing application SA must be gone before a new assertion is issued.");
    }

    [Fact]
    public async Task UnexpectedExitRecoveryUsesFreshSameApplicationBindingAndNextGateway()
    {
        var events = new List<string>();
        var primary = NetworkPolicyTestFixtures.Create(
            policyGeneration: 51).TunnelGatewayEndpoints[0];
        var secondary = new TunnelGatewayEndpoint(
            "gateway-secondary",
            "192.0.2.26",
            500,
            TunnelTransportProtocol.Ikev2);
        var policy = NetworkPolicyTestFixtures.Create(
            policyGeneration: 51) with
        {
            TunnelGatewayEndpoints = [primary, secondary],
        };
        var source = new RecoveryPlanSource(
            policy.PolicyGeneration,
            [primary, secondary],
            events);
        var tunnel = new RecoverableControllerTunnel(events);
        var wfp = new ControllerRecordingWfp(events);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            wfp,
            tunnel,
            new ControllerRecordingDns(events));
        using var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now),
            tunnel);
        var session = Session();
        var exitPublished = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        controller.UnexpectedExit += () => exitPublished.TrySetResult();

        await controller.ConnectAsync(
            session,
            ApplicationId,
            CancellationToken.None);
        var failedEvidence = controller.CurrentEvidence;
        tunnel.RaiseUnexpectedExit();
        await exitPublished.Task.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Equal(
            ClientConnectionState.RecoveringProtected,
            controller.State);
        Assert.Null(controller.CurrentEvidence);
        Assert.True(controller.TryGetRecoveryCandidate(out var candidate));

        var recovered = await controller.RecoverAsync(
            candidate!,
            CancellationToken.None);

        Assert.Equal(
            ClientConnectionState.RecoveringProtected,
            controller.State);
        Assert.Null(controller.CurrentEvidence);
        Assert.True(controller.CompleteRecovery(candidate!, recovered));
        Assert.Equal(ClientConnectionState.Connected, controller.State);
        Assert.Equal(ApplicationId, recovered.ApplicationId);
        Assert.Equal(secondary, recovered.GatewayEndpoint);
        Assert.NotEqual(
            failedEvidence?.TunnelInstanceId,
            recovered.TunnelInstanceId);
        Assert.Equal(2, source.Issued.Count);
        Assert.All(source.Issued, item =>
        {
            Assert.Same(session, item.Session);
            Assert.Equal(ApplicationId, item.ApplicationId);
        });
        Assert.NotEqual(
            source.Issued[0].TunnelInstanceId,
            source.Issued[1].TunnelInstanceId);
        Assert.True(
            events.IndexOf("tunnel:disconnect") <
            events.IndexOf($"plan:issue:{secondary.GatewayId}"));
    }

    [Fact]
    public async Task UnexpectedExitRecoveryRejectsReusedTunnelInstance()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var source = new RecoveryPlanSource(
            policy.PolicyGeneration,
            [
                policy.TunnelGatewayEndpoints[0],
                policy.TunnelGatewayEndpoints[0],
            ],
            events,
            reuseFirstTunnelInstance: true);
        var tunnel = new RecoverableControllerTunnel(events);
        var wfp = new ControllerRecordingWfp(events);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            wfp,
            tunnel,
            new ControllerRecordingDns(events));
        using var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now),
            tunnel);

        await controller.ConnectAsync(
            Session(),
            ApplicationId,
            CancellationToken.None);
        tunnel.RaiseUnexpectedExit();
        Assert.True(controller.TryGetRecoveryCandidate(out var candidate));

        await Assert.ThrowsAsync<SecurityException>(
            () => controller.RecoverAsync(
                candidate!,
                CancellationToken.None));

        Assert.Equal(
            ClientConnectionState.RecoveringProtected,
            controller.State);
        Assert.Equal(1, tunnel.ConnectCount);
        Assert.Equal(2, source.Issued.Count);
    }

    [Fact]
    public async Task ExplicitDisconnectSuppressesUnexpectedExitRecovery()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var source = new RecoveryPlanSource(
            policy.PolicyGeneration,
            [policy.TunnelGatewayEndpoints[0]],
            events);
        var tunnel = new RecoverableControllerTunnel(events)
        {
            RaiseUnexpectedExitOnDisconnect = true,
        };
        var wfp = new ControllerRecordingWfp(events);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            wfp,
            tunnel,
            new ControllerRecordingDns(events));
        using var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now),
            tunnel);
        var recoveryEvents = 0;
        controller.UnexpectedExit += () => recoveryEvents++;

        await controller.ConnectAsync(
            Session(),
            ApplicationId,
            CancellationToken.None);
        await controller.DisconnectAsync(CancellationToken.None);

        Assert.Equal(0, recoveryEvents);
        Assert.False(controller.TryGetRecoveryCandidate(out _));
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            controller.State);
    }

    [Fact]
    public async Task InFlightRecoveryInvalidationNeverPublishesConnectedContext()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var source = new RecoveryPlanSource(
            policy.PolicyGeneration,
            [
                policy.TunnelGatewayEndpoints[0],
                policy.TunnelGatewayEndpoints[0],
            ],
            events);
        var tunnel = new RecoverableControllerTunnel(events)
        {
            PauseRecoveryConnect = true,
        };
        var wfp = new ControllerRecordingWfp(events);
        using var protection = new WfpProtectionReconciler(
            wfp,
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        await using var coordinator = new TunnelCoordinator(
            wfp,
            tunnel,
            new ControllerRecordingDns(events));
        using var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now),
            tunnel);

        await controller.ConnectAsync(
            Session(),
            ApplicationId,
            CancellationToken.None);
        tunnel.RaiseUnexpectedExit();
        Assert.True(controller.TryGetRecoveryCandidate(out var candidate));
        var recovery = controller.RecoverAsync(
            candidate!,
            CancellationToken.None);
        await tunnel.RecoveryConnectStarted.Task.WaitAsync(
            TimeSpan.FromSeconds(2));

        controller.InvalidateRecovery();
        var observerHistory =
            new List<(ClientConnectionState State, bool HasEvidence)>();
        void ObservePublicState() => observerHistory.Add((
            controller.State,
            controller.CurrentEvidence is not null));
        ObservePublicState();

        Assert.True(candidate!.RecoveryCancellation.IsCancellationRequested);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            controller.State);
        Assert.Null(controller.CurrentEvidence);
        Assert.False(controller.TryGetRecoveryCandidate(out _));

        tunnel.AllowRecoveryConnect.TrySetResult();
        do
        {
            ObservePublicState();
            await Task.Yield();
        }
        while (!recovery.IsCompleted);
        await Assert.ThrowsAsync<SecurityException>(() => recovery);
        ObservePublicState();

        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            controller.State);
        Assert.Null(controller.CurrentEvidence);
        Assert.NotEmpty(observerHistory);
        Assert.All(
            observerHistory,
            observation =>
            {
                Assert.Equal(
                    ClientConnectionState.DisconnectedProtected,
                    observation.State);
                Assert.False(observation.HasEvidence);
            });
    }

    [Fact]
    public async Task PolicyGenerationMismatchRejectsBeforeWfpOrTunnelDriver()
    {
        var events = new List<string>();
        var policy = NetworkPolicyTestFixtures.Create(policyGeneration: 51);
        var issued = IssuedPlan(policy.TunnelGatewayEndpoints[0], 50);
        var source = new SinglePlanSource(issued);
        await using var coordinator = new TunnelCoordinator(
            new ControllerRecordingWfp(events),
            new ControllerRecordingTunnel(events),
            new ControllerRecordingDns(events));
        using var protection = new WfpProtectionReconciler(
            new ControllerRecordingWfp(events),
            policy,
            new WfpProtectionState(policy.PolicyGeneration),
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        var controller = new ConfiguredTunnelController(
            policy,
            source,
            coordinator,
            protection,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));

        await Assert.ThrowsAsync<System.Security.SecurityException>(
            () => controller.ConnectAsync(
                Session(),
                ApplicationId,
                CancellationToken.None));

        Assert.Empty(events);
        Assert.Equal(
            ClientConnectionState.DisconnectedProtected,
            controller.State);
    }

    private static IssuedTunnelConnectionPlan IssuedPlan(
        TunnelGatewayEndpoint gateway,
        long generation,
        Guid applicationId = default,
        Guid tunnelInstanceId = default)
    {
        var selectedApplicationId = applicationId == Guid.Empty
            ? ApplicationId
            : applicationId;
        var selectedTunnelInstanceId = tunnelInstanceId == Guid.Empty
            ? Guid.Parse("89b007f1-8138-4acf-b6de-e9b50d242921")
            : tunnelInstanceId;
        var nonce = new TunnelClientNonce(new string('A', 43));
        var redemption = new TunnelAssertionRedemption(
            Enumerable.Repeat((byte)0x5a, 256).ToArray(),
            selectedApplicationId,
            selectedTunnelInstanceId,
            nonce,
            Guid.Parse("97938df6-d95c-49cc-9cf1-d455515f9907"),
            new string('B', 64),
            gateway.GatewayId,
            NetworkPolicyTestFixtures.Create().ProtectedNetworks,
            NetworkPolicyTestFixtures.Create().ProtectedDnsServers);
        var plan = new TunnelConnectionPlan(
            redemption.BindForTunnelDriver(),
            gateway,
            "ikev2-classical-p384-aes256gcm-sha384-v1",
            gateway.GatewayId);
        return new IssuedTunnelConnectionPlan(
            redemption,
            plan,
            generation,
            SecurityProtocolTestFixtures.Now.AddMinutes(1));
    }

    private static ValidatedOidcSession Session() =>
        new(
            Guid.Parse("464897da-d60c-43ba-82a4-927d08b96a67"),
            9,
            SecurityProtocolTestFixtures.Now.AddMinutes(-1),
            SecurityProtocolTestFixtures.Now.AddMinutes(4),
            "urn:secure-transmission:acr:mfa",
            ["pwd", "totp"],
            new OidcAccessToken("test-only-access-token"),
            new OidcIdToken("test-only-id-token"));

    private sealed class SinglePlanSource(IssuedTunnelConnectionPlan plan) :
        ITunnelConnectionPlanSource
    {
        public Task<IssuedTunnelConnectionPlan> IssueAsync(
            ValidatedOidcSession oidcSession,
            Guid applicationId,
            CancellationToken cancellationToken) =>
            Task.FromResult(plan);
    }

    private sealed class PausedPlanSource(
        IssuedTunnelConnectionPlan plan) : ITunnelConnectionPlanSource
    {
        public TaskCompletionSource IssueStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource AllowIssue { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool CancellationObservedAfterRelease { get; private set; }

        public async Task<IssuedTunnelConnectionPlan> IssueAsync(
            ValidatedOidcSession oidcSession,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            IssueStarted.TrySetResult();
            await AllowIssue.Task;
            CancellationObservedAfterRelease =
                cancellationToken.IsCancellationRequested;
            return plan;
        }
    }

    private sealed class OrderedPlanSource(
        IssuedTunnelConnectionPlan plan,
        List<string> events) : ITunnelConnectionPlanSource
    {
        public Task<IssuedTunnelConnectionPlan> IssueAsync(
            ValidatedOidcSession oidcSession,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            events.Add("plan:issue");
            return Task.FromResult(plan);
        }
    }

    private sealed class FreshApplicationPlanSource(
        TunnelGatewayEndpoint gateway,
        long generation,
        List<string> events) : ITunnelConnectionPlanSource
    {
        public List<(Guid ApplicationId, Guid TunnelInstanceId)> Issued { get; } = [];

        public Task<IssuedTunnelConnectionPlan> IssueAsync(
            ValidatedOidcSession oidcSession,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            var tunnelInstanceId = Guid.NewGuid();
            Issued.Add((applicationId, tunnelInstanceId));
            events.Add($"plan:issue:{applicationId:D}");
            return Task.FromResult(IssuedPlan(
                gateway,
                generation,
                applicationId,
                tunnelInstanceId));
        }
    }

    private sealed class RecoveryPlanSource(
        long generation,
        IReadOnlyList<TunnelGatewayEndpoint> gateways,
        List<string> events,
        bool reuseFirstTunnelInstance = false) :
        ITunnelConnectionPlanSource
    {
        private Guid _firstTunnelInstanceId;

        public List<(
            ValidatedOidcSession Session,
            Guid ApplicationId,
            Guid TunnelInstanceId,
            TunnelGatewayEndpoint Gateway)> Issued { get; } = [];

        public Task<IssuedTunnelConnectionPlan> IssueAsync(
            ValidatedOidcSession oidcSession,
            Guid applicationId,
            CancellationToken cancellationToken)
        {
            var index = Issued.Count;
            var gateway = gateways[Math.Min(index, gateways.Count - 1)];
            var tunnelInstanceId = reuseFirstTunnelInstance && index > 0
                ? _firstTunnelInstanceId
                : Guid.NewGuid();
            if (index == 0)
            {
                _firstTunnelInstanceId = tunnelInstanceId;
            }

            Issued.Add((
                oidcSession,
                applicationId,
                tunnelInstanceId,
                gateway));
            events.Add($"plan:issue:{gateway.GatewayId}");
            return Task.FromResult(IssuedPlan(
                gateway,
                generation,
                applicationId,
                tunnelInstanceId));
        }
    }

    private sealed class OrderedWfp(List<string> events) : IWfpController
    {
        private bool _applied;

        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add("wfp:apply");
            _applied = true;
            return Task.CompletedTask;
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add("wfp:inspect");
            return Task.FromResult(
                new WfpProtectionHealth(
                    _applied,
                    policy.PolicyGeneration,
                    _applied ? [policy.PolicyGeneration] : [],
                    _applied ? "ok" : "wfp_policy_inventory_mismatch"));
        }
    }

    private sealed class WfpLossAfterPlanIssuance(List<string> events) :
        IWfpController
    {
        private int _applyCount;
        private int _inspectionCount;

        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            _applyCount++;
            events.Add($"wfp:apply:{_applyCount}");
            return _applyCount == 1
                ? Task.CompletedTask
                : Task.FromException(
                    new InvalidOperationException(
                        "test-only WFP loss after assertion issuance"));
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            _inspectionCount++;
            events.Add($"wfp:inspect:{_inspectionCount}");
            var active = _inspectionCount == 2;
            return Task.FromResult(
                new WfpProtectionHealth(
                    active,
                    policy.PolicyGeneration,
                    active ? [policy.PolicyGeneration] : [],
                    active ? "ok" : "wfp_policy_inventory_mismatch"));
        }
    }

    private sealed class ControllerRecordingWfp(List<string> events) :
        IWfpController
    {
        public Task ApplyFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken)
        {
            events.Add("wfp");
            return Task.CompletedTask;
        }

        public Task<WfpProtectionHealth> InspectFailClosedAsync(
            FailClosedNetworkPolicy policy,
            CancellationToken cancellationToken) =>
            Task.FromResult(
                new WfpProtectionHealth(
                    true,
                    policy.PolicyGeneration,
                    [policy.PolicyGeneration],
                    "ok"));
    }

    private sealed class ControllerRecordingTunnel(List<string> events) :
        ITunnelDriver
    {
        public Task<NegotiatedTunnelEvidence> ConnectAsync(
            TunnelConnectionPlan plan,
            CancellationToken cancellationToken)
        {
            events.Add("tunnel");
            return Task.FromResult(
                new NegotiatedTunnelEvidence(
                    plan.TunnelInstanceId,
                    plan.ApplicationId,
                    plan.GatewayEndpoint,
                    plan.ApprovedSecurityProfileId,
                    plan.ExpectedGatewayIdentity,
                    42));
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            events.Add("tunnel:disconnect");
            return Task.CompletedTask;
        }
    }

    private sealed class RecoverableControllerTunnel(List<string> events) :
        ITunnelDriver,
        ITunnelUnexpectedExitSource
    {
        public event Action? UnexpectedExit;

        public int ConnectCount { get; private set; }

        public bool RaiseUnexpectedExitOnDisconnect { get; init; }

        public bool PauseRecoveryConnect { get; init; }

        public TaskCompletionSource RecoveryConnectStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource AllowRecoveryConnect { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<NegotiatedTunnelEvidence> ConnectAsync(
            TunnelConnectionPlan plan,
            CancellationToken cancellationToken)
        {
            ConnectCount++;
            events.Add($"tunnel:connect:{plan.GatewayEndpoint.GatewayId}");
            if (PauseRecoveryConnect && ConnectCount > 1)
            {
                RecoveryConnectStarted.TrySetResult();
                await AllowRecoveryConnect.Task;
            }

            return new NegotiatedTunnelEvidence(
                plan.TunnelInstanceId,
                plan.ApplicationId,
                plan.GatewayEndpoint,
                plan.ApprovedSecurityProfileId,
                plan.ExpectedGatewayIdentity,
                42);
        }

        public Task DisconnectAsync(CancellationToken cancellationToken)
        {
            events.Add("tunnel:disconnect");
            if (RaiseUnexpectedExitOnDisconnect)
            {
                UnexpectedExit?.Invoke();
            }

            return Task.CompletedTask;
        }

        public void RaiseUnexpectedExit() => UnexpectedExit?.Invoke();
    }

    private sealed class ControllerRecordingDns(List<string> events) :
        IProtectedDnsController
    {
        public Task EnableAsync(CancellationToken cancellationToken)
        {
            events.Add("dns");
            return Task.CompletedTask;
        }

        public Task DisableAsync(CancellationToken cancellationToken)
        {
            events.Add("dns:disable");
            return Task.CompletedTask;
        }
    }

    private sealed class FixedWindowsSessionInventory(
        IReadOnlyList<WindowsInteractiveSessionSnapshot> snapshots) :
        IWindowsInteractiveSessionInventory
    {
        public IReadOnlyList<WindowsInteractiveSessionSnapshot> CurrentSessions() =>
            snapshots;
    }

    private static string CanonicalUtc(DateTimeOffset value) =>
        value
            .ToUniversalTime()
            .ToString(
                "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                CultureInfo.InvariantCulture);
}
