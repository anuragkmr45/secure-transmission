using System.Net;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Ipc;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Enrollment;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Service;

internal sealed record InteractiveSessionConfiguration(
    string ExpectedUserSid,
    int ExpectedSessionId);

internal sealed record AuthorizedInteractiveSession(
    SecurityIdentifier ExpectedUser,
    int ExpectedSessionId);

internal sealed record PinnedTlsConfiguration(
    string ExpectedServerName,
    IReadOnlyList<string> TrustAnchorsBase64Der,
    X509RevocationMode RevocationMode)
{
    private const int MaximumAnchorCharacters = 96 * 1024;

    public PinnedTlsPolicy CreatePolicy()
    {
        ArgumentNullException.ThrowIfNull(TrustAnchorsBase64Der);
        var anchors = new List<ReadOnlyMemory<byte>>(TrustAnchorsBase64Der.Count);
        foreach (var encoded in TrustAnchorsBase64Der)
        {
            if (string.IsNullOrEmpty(encoded) ||
                encoded.Length > MaximumAnchorCharacters)
            {
                throw new ServiceConfigurationException("tls_anchor_invalid");
            }

            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(encoded);
            }
            catch (FormatException)
            {
                throw new ServiceConfigurationException("tls_anchor_invalid");
            }

            if (!string.Equals(
                    Convert.ToBase64String(decoded),
                    encoded,
                    StringComparison.Ordinal))
            {
                throw new ServiceConfigurationException("tls_anchor_invalid");
            }

            anchors.Add(decoded);
        }

        try
        {
            return new PinnedTlsPolicy(
                ExpectedServerName,
                anchors,
                RevocationMode);
        }
        catch (ArgumentException)
        {
            throw new ServiceConfigurationException("tls_policy_invalid");
        }
    }

    public IReadOnlyList<ReadOnlyMemory<byte>> DecodeAnchors()
    {
        ArgumentNullException.ThrowIfNull(TrustAnchorsBase64Der);
        var anchors = new List<ReadOnlyMemory<byte>>(TrustAnchorsBase64Der.Count);
        foreach (var encoded in TrustAnchorsBase64Der)
        {
            if (string.IsNullOrEmpty(encoded) ||
                encoded.Length > MaximumAnchorCharacters)
            {
                throw new ServiceConfigurationException("tls_anchor_invalid");
            }

            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(encoded);
            }
            catch (FormatException)
            {
                throw new ServiceConfigurationException("tls_anchor_invalid");
            }

            if (!string.Equals(
                    Convert.ToBase64String(decoded),
                    encoded,
                    StringComparison.Ordinal))
            {
                throw new ServiceConfigurationException("tls_anchor_invalid");
            }

            anchors.Add(decoded);
        }

        return anchors;
    }
}

internal sealed record OidcServiceConfiguration(
    Uri Issuer,
    string ClientId,
    string AccessTokenAudience,
    Uri RedirectUri,
    IReadOnlyList<string> Scopes,
    IReadOnlyList<string> AllowedAcrValues,
    IReadOnlyList<string> RequiredMfaMethods,
    string SecurityEpochClaim,
    int AuthorizationLifetimeSeconds,
    int ClockSkewSeconds,
    int MaximumTokenLifetimeSeconds,
    int MaximumMfaAgeSeconds,
    int HttpTimeoutSeconds,
    Uri? SessionSignOutEndpoint = null,
    Uri? AccessPortalUri = null)
{
    public OidcRelyingPartyPolicy CreatePolicy(PinnedTlsPolicy tlsPolicy)
    {
        try
        {
            return new OidcRelyingPartyPolicy(
                Issuer,
                ClientId,
                AccessTokenAudience,
                RedirectUri,
                Scopes,
                AllowedAcrValues,
                RequiredMfaMethods,
                SecurityEpochClaim,
                TimeSpan.FromSeconds(AuthorizationLifetimeSeconds),
                TimeSpan.FromSeconds(ClockSkewSeconds),
                TimeSpan.FromSeconds(MaximumTokenLifetimeSeconds),
                TimeSpan.FromSeconds(MaximumMfaAgeSeconds),
                TimeSpan.FromSeconds(HttpTimeoutSeconds),
                SessionSignOutEndpoint,
                AccessPortalUri);
        }
        catch (OverflowException)
        {
            throw new ServiceConfigurationException("oidc_policy_invalid");
        }
    }
}

internal sealed record TunnelBrokerServiceConfiguration(
    Uri ApiBaseUri,
    int RequestTimeoutSeconds,
    int MaximumResponseBytes)
{
    public TunnelBrokerConfiguration CreateConfiguration(PinnedTlsPolicy tlsPolicy)
    {
        try
        {
            return new TunnelBrokerConfiguration(
                ApiBaseUri,
                tlsPolicy,
                TimeSpan.FromSeconds(RequestTimeoutSeconds),
                MaximumResponseBytes);
        }
        catch (OverflowException)
        {
            throw new ServiceConfigurationException("tunnel_broker_policy_invalid");
        }
    }
}

internal sealed record CertificateLifecycleServiceConfiguration(
    Uri ApiBaseUri,
    int RequestTimeoutSeconds,
    int MaximumResponseBytes,
    PinnedTlsConfiguration Tls,
    IReadOnlyList<string> IssuingTrustAnchorsBase64Der,
    X509RevocationMode IssuedCertificateRevocationMode)
{
    private const int MaximumAnchorCharacters = 96 * 1024;
    private const int MaximumIssuingAnchors = 8;

    public DeviceCertificateLifecycleClientConfiguration CreateClientConfiguration(
        PinnedTlsPolicy tlsPolicy)
    {
        try
        {
            return new DeviceCertificateLifecycleClientConfiguration(
                ApiBaseUri,
                tlsPolicy,
                TimeSpan.FromSeconds(RequestTimeoutSeconds),
                MaximumResponseBytes);
        }
        catch (OverflowException)
        {
            throw new ServiceConfigurationException(
                "certificate_lifecycle_policy_invalid");
        }
    }

    public IIssuedDeviceCertificateChainValidator CreateChainValidator()
    {
        if (IssuedCertificateRevocationMode is not (
                X509RevocationMode.Online or
                X509RevocationMode.Offline or
                X509RevocationMode.NoCheck))
        {
            throw new ServiceConfigurationException(
                "certificate_lifecycle_policy_invalid");
        }

        ArgumentNullException.ThrowIfNull(IssuingTrustAnchorsBase64Der);
        if (IssuingTrustAnchorsBase64Der.Count is < 1 or > MaximumIssuingAnchors)
        {
            throw new ServiceConfigurationException(
                "certificate_lifecycle_anchor_invalid");
        }

        var anchors = new List<ReadOnlyMemory<byte>>(
            IssuingTrustAnchorsBase64Der.Count);
        foreach (var encoded in IssuingTrustAnchorsBase64Der)
        {
            if (string.IsNullOrEmpty(encoded) ||
                encoded.Length > MaximumAnchorCharacters)
            {
                throw new ServiceConfigurationException(
                    "certificate_lifecycle_anchor_invalid");
            }

            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(encoded);
            }
            catch (FormatException)
            {
                throw new ServiceConfigurationException(
                    "certificate_lifecycle_anchor_invalid");
            }

            if (!string.Equals(
                    Convert.ToBase64String(decoded),
                    encoded,
                    StringComparison.Ordinal))
            {
                throw new ServiceConfigurationException(
                    "certificate_lifecycle_anchor_invalid");
            }

            anchors.Add(decoded);
        }

        try
        {
            return new IssuedDeviceCertificateChainValidator(
                anchors,
                IssuedCertificateRevocationMode);
        }
        catch (Exception exception) when (
            exception is ArgumentException or CryptographicException)
        {
            throw new ServiceConfigurationException(
                "certificate_lifecycle_anchor_invalid");
        }
    }
}

internal sealed record MachineCertificateServiceConfiguration(
    StoreName StoreName,
    StoreLocation StoreLocation,
    string CertificateThumbprintSha256,
    string CngKeyName,
    bool EnrollmentAttestationVerified,
    MachineCertificateAssuranceMode AssuranceMode =
        MachineCertificateAssuranceMode.RaVerified,
    string IkeIdentity = "")
{
    public MachineTunnelCertificateSelectorConfiguration CreateSelectorConfiguration(
        Guid expectedDeviceId)
    {
        var configuration = new MachineTunnelCertificateSelectorConfiguration(
            StoreName,
            StoreLocation,
            CertificateThumbprintSha256,
            CngKeyName,
            EnrollmentAttestationVerified,
            AssuranceMode,
            IkeIdentity);
        try
        {
            configuration.Validate(expectedDeviceId);
            return configuration;
        }
        catch (SecurityException)
        {
            throw new ServiceConfigurationException(
                "machine_certificate_selector_invalid");
        }
    }
}

internal sealed record ProtectedDnsServiceConfiguration(
    string InterfaceAlias)
{
    public WindowsProtectedDnsConfiguration CreateConfiguration(
        FailClosedNetworkPolicy networkPolicy)
    {
        ArgumentNullException.ThrowIfNull(networkPolicy);
        if (!networkPolicy.ProtectedResolverEstablished ||
            networkPolicy.ProtectedDnsServers.Count == 0)
        {
            throw new ServiceConfigurationException("protected_dns_policy_invalid");
        }

        var configuration = new WindowsProtectedDnsConfiguration(
            InterfaceAlias,
            networkPolicy.ProtectedDnsServers);
        try
        {
            configuration.Validate();
            return configuration;
        }
        catch (SecurityException)
        {
            throw new ServiceConfigurationException("protected_dns_invalid");
        }
    }
}

internal sealed record Ikev2IpsecServiceConfiguration(
    string ExecutablePath,
    int StartupTimeoutSeconds,
    string ProfileName = "Secure Transmission Classical IKEv2",
    int AdmissionPort = 9445,
    string AdmissionServerTrustAnchorSha256 = "")
{
    public Ikev2IpsecDriverConfiguration CreateConfiguration(
        string approvedSecurityProfileId,
        FailClosedNetworkPolicy networkPolicy)
    {
        ArgumentNullException.ThrowIfNull(networkPolicy);
        var configuration = new Ikev2IpsecDriverConfiguration(
            approvedSecurityProfileId,
            StartupTimeoutSeconds)
        {
            ExecutablePath = ExecutablePath,
            ProtectedNetworks = networkPolicy.ProtectedNetworks,
            ProfileName = ProfileName,
            AdmissionPort = checked((ushort)AdmissionPort),
            AdmissionServerTrustAnchorSha256 =
                AdmissionServerTrustAnchorSha256,
        };
        try
        {
            configuration.Validate();
            ValidateCommissionedTunnelTransportExecutable(
                configuration,
                networkPolicy);
            return configuration;
        }
        catch (Exception exception) when (
            exception is SecurityException or ArgumentException or
                InvalidOperationException or NotSupportedException or
                PathTooLongException or OverflowException)
        {
            throw new SecurityException(
                "The commissioned IKEv2/IPsec driver configuration is invalid.",
                exception);
        }
    }

    private static void ValidateCommissionedTunnelTransportExecutable(
        Ikev2IpsecDriverConfiguration configuration,
        FailClosedNetworkPolicy networkPolicy)
    {
        var tunnelTransportPaths = networkPolicy.ApplicationPaths
            .Where(path => path.Role == KillSwitchApplicationRole.TunnelTransport)
            .Select(path => Path.GetFullPath(path.ExecutablePath))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (tunnelTransportPaths.Count != 1 ||
            !tunnelTransportPaths.Contains(configuration.FullExecutablePath))
        {
            throw new SecurityException(
                "The commissioned tunnel transport executable must match the exact WFP tunnel transport role path.");
        }
    }
}

internal sealed record LocalClassicalValidationServiceConfiguration(
    bool Enabled,
    DateTimeOffset ExpiresAt,
    string SecurityLabel)
{
    private const string RequiredSecurityLabel =
        "PQC-grade architecture";

    public ValidatedLocalClassicalValidationConfiguration Validate(
        Guid deviceId,
        FailClosedNetworkPolicy networkPolicy,
        MachineCertificateServiceConfiguration machineCertificate,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(networkPolicy);
        ArgumentNullException.ThrowIfNull(machineCertificate);
        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var gateway = networkPolicy.TunnelGatewayEndpoints.Count == 1
            ? networkPolicy.TunnelGatewayEndpoints[0]
            : null;
        if (!Enabled ||
            !string.Equals(
                SecurityLabel,
                RequiredSecurityLabel,
                StringComparison.Ordinal) ||
            ExpiresAt <= now.AddMinutes(5) ||
            ExpiresAt > now.AddDays(7) ||
            gateway is null ||
            gateway.Protocol != TunnelTransportProtocol.Ikev2 ||
            gateway.Port != 500 ||
            !IPAddress.TryParse(gateway.Address, out var gatewayAddress) ||
            gatewayAddress.AddressFamily !=
                System.Net.Sockets.AddressFamily.InterNetwork ||
            !IsPrivateIpv4(gatewayAddress) ||
            machineCertificate.StoreName != StoreName.My ||
            machineCertificate.StoreLocation != StoreLocation.LocalMachine ||
            machineCertificate.EnrollmentAttestationVerified ||
            !IsSha256(machineCertificate.CertificateThumbprintSha256) ||
            machineCertificate.CertificateThumbprintSha256.All(
                character => character == '0') ||
            string.IsNullOrWhiteSpace(machineCertificate.CngKeyName) ||
            !machineCertificate.CngKeyName.StartsWith(
                $"SecureTransmission.Device.{deviceId:N}.",
                StringComparison.Ordinal))
        {
            throw new ServiceConfigurationException(
                "local_classical_validation_invalid");
        }

        return new ValidatedLocalClassicalValidationConfiguration(
            ExpiresAt,
            SecurityLabel);
    }

    private static bool IsSha256(string value) =>
        value is not null &&
        value.Length == 64 &&
        value.All(char.IsAsciiHexDigit);

    private static bool IsPrivateIpv4(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes[0] == 10 ||
               (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
               (bytes[0] == 192 && bytes[1] == 168);
    }
}

internal sealed record ValidatedLocalClassicalValidationConfiguration(
    DateTimeOffset ExpiresAt,
    string SecurityLabel);

internal enum LocalIpcSessionDiscoveryMode
{
    CommissionedStatic,
    WindowsWtsActiveSessions,
}

internal sealed record LocalIpcServiceConfiguration(
    int MaximumConsecutiveRejectedPeers)
{
    public LocalIpcSessionDiscoveryMode SessionDiscoveryMode { get; init; } =
        LocalIpcSessionDiscoveryMode.CommissionedStatic;

    public ValidatedLocalIpcServiceConfiguration Validate()
    {
        if (MaximumConsecutiveRejectedPeers is < 1 or > 100)
        {
            throw new ServiceConfigurationException("local_ipc_policy_invalid");
        }

        if (!Enum.IsDefined(SessionDiscoveryMode))
        {
            throw new ServiceConfigurationException("local_ipc_policy_invalid");
        }

        return new ValidatedLocalIpcServiceConfiguration(
            MaximumConsecutiveRejectedPeers,
            SessionDiscoveryMode);
    }
}

internal sealed record ValidatedLocalIpcServiceConfiguration(
    int MaximumConsecutiveRejectedPeers,
    LocalIpcSessionDiscoveryMode SessionDiscoveryMode);

internal sealed record ExecutableInventoryEntry(
    KillSwitchApplicationRole Role,
    string ExecutablePath,
    string Sha256,
    IReadOnlyList<string> PublisherSha256Thumbprints);

internal sealed record ClientApplicationCatalogEntry(
    string ApplicationId,
    string DisplayName,
    Uri LaunchUri,
    string Fqdn,
    long PolicyGeneration,
    bool Available,
    string? UnavailableReason,
    string SupportCode);

internal sealed record ClientServiceConfiguration(
    int SchemaVersion,
    Guid DeviceId,
    IReadOnlyList<InteractiveSessionConfiguration> InteractiveSessions,
    FailClosedNetworkPolicy NetworkPolicy,
    IReadOnlyList<ExecutableInventoryEntry> ExecutableInventory,
    string ApprovedSecurityProfileId,
    PinnedTlsConfiguration OidcTls,
    OidcServiceConfiguration Oidc,
    PinnedTlsConfiguration BrokerTls,
    TunnelBrokerServiceConfiguration Broker,
    CertificateLifecycleServiceConfiguration CertificateLifecycle,
    MachineCertificateServiceConfiguration MachineCertificate,
    ProtectedDnsServiceConfiguration ProtectedDns,
    Ikev2IpsecServiceConfiguration Ikev2Ipsec,
    LocalIpcServiceConfiguration LocalIpc,
    IReadOnlyList<ClientApplicationCatalogEntry>? ApplicationCatalog = null,
    LocalClassicalValidationServiceConfiguration?
        LocalClassicalValidation = null)
{
    private const int MaximumExecutablePathLength = 32_767;

    private static readonly Regex SecurityProfilePattern =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex ApplicationIdPattern =
        new(
            "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-8][0-9A-Fa-f]{3}-[89AaBb][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex FqdnPattern =
        new(
            "^(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
            RegexOptions.CultureInvariant);
    private static readonly Regex SupportCodePattern =
        new(
            "^[A-Z0-9][A-Z0-9_-]{2,63}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public ValidatedClientServiceConfiguration Validate()
    {
        if (SchemaVersion != 1 ||
            DeviceId == Guid.Empty ||
            InteractiveSessions is null ||
            NetworkPolicy is null ||
            ExecutableInventory is null ||
            OidcTls is null ||
            Oidc is null ||
            BrokerTls is null ||
            Broker is null ||
            CertificateLifecycle is null ||
            CertificateLifecycle.Tls is null ||
            MachineCertificate is null ||
            ProtectedDns is null ||
            Ikev2Ipsec is null ||
            LocalIpc is null ||
            !SecurityProfilePattern.IsMatch(ApprovedSecurityProfileId ?? string.Empty))
        {
            throw new ServiceConfigurationException("configuration_invalid");
        }

        var authorizedInteractiveSessions =
            ValidateInteractiveSessions(InteractiveSessions);

        try
        {
            if (NetworkPolicy.TunnelInterfaceIndex != 0)
            {
                throw new ArgumentException(
                    "The commissioned network policy must begin disconnected.");
            }

            WfpKillSwitchRuleCompiler.Validate(NetworkPolicy);
            ValidateExecutableInventory();
        }
        catch (Exception exception) when (
            exception is ArgumentException or InvalidOperationException)
        {
            throw new ServiceConfigurationException("network_policy_invalid");
        }

        var oidcTls = OidcTls.CreatePolicy();
        var brokerTls = BrokerTls.CreatePolicy();
        var certificateLifecycleTls = CertificateLifecycle.Tls.CreatePolicy();
        var oidcPolicy = Oidc.CreatePolicy(oidcTls);
        var brokerConfiguration = Broker.CreateConfiguration(brokerTls);
        var certificateLifecycleConfiguration =
            CertificateLifecycle.CreateClientConfiguration(
                certificateLifecycleTls);
        var certificateChainValidator =
            CertificateLifecycle.CreateChainValidator();
        var localClassicalValidation =
            LocalClassicalValidation?.Validate(
                DeviceId,
                NetworkPolicy,
                MachineCertificate);
        if (localClassicalValidation is not null)
        {
            throw new ServiceConfigurationException("local_validation_disabled");
        }
        var machineCertificateConfiguration =
            MachineCertificate.CreateSelectorConfiguration(DeviceId);
        var protectedDnsConfiguration =
            ProtectedDns.CreateConfiguration(NetworkPolicy);
        Ikev2IpsecDriverConfiguration ikev2IpsecConfiguration;
        try
        {
            ikev2IpsecConfiguration =
                Ikev2Ipsec.CreateConfiguration(
                    ApprovedSecurityProfileId!,
                    NetworkPolicy);
        }
        catch (SecurityException)
        {
            throw new ServiceConfigurationException("ikev2_ipsec_driver_invalid");
        }

        var localIpcConfiguration = LocalIpc.Validate();
        var applicationCatalog = ValidateApplicationCatalog();
        try
        {
            oidcPolicy.Validate(oidcTls);
            brokerConfiguration.Validate();
            certificateLifecycleConfiguration.Validate();
        }
        catch (ArgumentException)
        {
            throw new ServiceConfigurationException("remote_policy_invalid");
        }

        return new ValidatedClientServiceConfiguration(
            this,
            authorizedInteractiveSessions,
            oidcTls,
            oidcPolicy,
            brokerTls,
            brokerConfiguration,
            certificateLifecycleTls,
            certificateLifecycleConfiguration,
            certificateChainValidator,
            machineCertificateConfiguration,
            protectedDnsConfiguration,
            ikev2IpsecConfiguration,
            localIpcConfiguration,
            applicationCatalog,
            localClassicalValidation);
    }

    private List<ApplicationCatalogItemV1> ValidateApplicationCatalog()
    {
        if (ApplicationCatalog is null)
        {
            return [];
        }

        if (ApplicationCatalog.Count > 200)
        {
            throw new ServiceConfigurationException(
                "application_catalog_invalid");
        }

        var catalog =
            new List<ApplicationCatalogItemV1>(ApplicationCatalog.Count);
        var uniqueApplications =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in ApplicationCatalog)
        {
            var applicationId = entry?.ApplicationId ?? string.Empty;
            var displayName = entry?.DisplayName ?? string.Empty;
            var fqdn = entry?.Fqdn ?? string.Empty;
            var supportCode = entry?.SupportCode ?? string.Empty;
            if (entry is null ||
                string.IsNullOrWhiteSpace(displayName) ||
                displayName.Length > 80 ||
                !ApplicationIdPattern.IsMatch(applicationId) ||
                !FqdnPattern.IsMatch(fqdn) ||
                entry.PolicyGeneration <= 0 ||
                !SupportCodePattern.IsMatch(supportCode) ||
                entry.LaunchUri is null ||
                !entry.LaunchUri.IsAbsoluteUri ||
                !string.Equals(
                    entry.LaunchUri.Scheme,
                    Uri.UriSchemeHttps,
                    StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(
                    entry.LaunchUri.Host,
                    entry.Fqdn,
                    StringComparison.OrdinalIgnoreCase) ||
                (!entry.Available &&
                 string.IsNullOrWhiteSpace(entry.UnavailableReason)) ||
                (entry.UnavailableReason?.Length ?? 0) > 160)
            {
                throw new ServiceConfigurationException(
                    "application_catalog_invalid");
            }

            if (!uniqueApplications.Add(applicationId))
            {
                throw new ServiceConfigurationException(
                    "application_catalog_invalid");
            }

            catalog.Add(
                new ApplicationCatalogItemV1(
                    applicationId,
                    applicationId,
                    displayName,
                    entry.LaunchUri,
                    fqdn,
                    entry.Available ? "available" : "unavailable",
                    entry.UnavailableReason,
                    entry.PolicyGeneration,
                    entry.PolicyGeneration,
                    supportCode));
        }

        return catalog;
    }

    private static List<AuthorizedInteractiveSession> ValidateInteractiveSessions(
        IReadOnlyList<InteractiveSessionConfiguration> sessions)
    {
        if (sessions.Count is < 1 or > 16)
        {
            throw new ServiceConfigurationException("interactive_session_invalid");
        }

        var authorizedSessions =
            new List<AuthorizedInteractiveSession>(sessions.Count);
        var uniqueSessions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var session in sessions)
        {
            if (session is null || session.ExpectedSessionId <= 0)
            {
                throw new ServiceConfigurationException(
                    "interactive_session_invalid");
            }

            SecurityIdentifier expectedUser;
            try
            {
                expectedUser = new SecurityIdentifier(session.ExpectedUserSid);
            }
            catch (Exception exception) when (
                exception is ArgumentException or SystemException)
            {
                throw new ServiceConfigurationException(
                    "interactive_session_invalid");
            }

            if (IsUnsafeInteractiveUserSid(expectedUser))
            {
                throw new ServiceConfigurationException(
                    "interactive_session_invalid");
            }

            var uniqueKey = $"{expectedUser.Value}|{session.ExpectedSessionId}";
            if (!uniqueSessions.Add(uniqueKey))
            {
                throw new ServiceConfigurationException(
                    "interactive_session_invalid");
            }

            authorizedSessions.Add(
                new AuthorizedInteractiveSession(
                    expectedUser,
                    session.ExpectedSessionId));
        }

        return authorizedSessions;
    }

    private static bool IsUnsafeInteractiveUserSid(SecurityIdentifier sid)
    {
        if (sid.IsWellKnown(WellKnownSidType.WorldSid) ||
            sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) ||
            sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            sid.IsWellKnown(WellKnownSidType.LocalServiceSid) ||
            sid.IsWellKnown(WellKnownSidType.NetworkServiceSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinGuestsSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAccountOperatorsSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinBackupOperatorsSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinPowerUsersSid))
        {
            return true;
        }

        return sid.Value.StartsWith("S-1-5-32-", StringComparison.Ordinal);
    }

    public void ValidateRuntimeExecutablePath(string executablePath)
    {
        var configuredServicePaths = NetworkPolicy.ApplicationPaths
            .Where(path => path.Role == KillSwitchApplicationRole.ClientService)
            .Select(path => Path.GetFullPath(path.ExecutablePath))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (configuredServicePaths.Count != 1 ||
            !configuredServicePaths.Contains(Path.GetFullPath(executablePath)))
        {
            throw new ServiceConfigurationException(
                "service_executable_inventory_mismatch");
        }
    }

    public void ValidateRuntimeExecutableInventory(
        IExecutableInventoryEvidenceProvider evidenceProvider)
    {
        var inspection = InspectRuntimeExecutableInventory(evidenceProvider);
        if (inspection.IsValid)
        {
            return;
        }

        throw new ServiceConfigurationException(inspection.StatusCode);
    }

    public ExecutableInventoryInspection InspectRuntimeExecutableInventory(
        IExecutableInventoryEvidenceProvider evidenceProvider)
    {
        ArgumentNullException.ThrowIfNull(evidenceProvider);
        var inspectedEntries =
            new List<ExecutableInventoryInspectionEntry>(ExecutableInventory.Count);
        foreach (var entry in ExecutableInventory)
        {
            string observedSha256;
            ExecutablePublisherEvidence publisherEvidence;
            try
            {
                observedSha256 = evidenceProvider.GetSha256(entry.ExecutablePath);
                publisherEvidence =
                    evidenceProvider.GetPublisherEvidence(entry.ExecutablePath);
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or
                SecurityException or NotSupportedException)
            {
                inspectedEntries.Add(
                    ExecutableInventoryInspectionEntry.Unreadable(entry));
                continue;
            }

            inspectedEntries.Add(
                ExecutableInventoryInspectionEntry.FromEvidence(
                    entry,
                    observedSha256,
                    publisherEvidence));
        }

        var statusCode =
            inspectedEntries.Any(entry =>
                string.Equals(
                    entry.StatusCode,
                    "executable_inventory_unreadable",
                    StringComparison.Ordinal))
                ? "executable_inventory_unreadable"
                : inspectedEntries.Any(entry => !entry.Sha256Matches)
                    ? "executable_inventory_digest_mismatch"
                    : inspectedEntries.Any(entry => !entry.PublisherAllowed)
                        ? "executable_inventory_publisher_mismatch"
                        : "ok";
        return new ExecutableInventoryInspection(
            string.Equals(statusCode, "ok", StringComparison.Ordinal),
            statusCode,
            inspectedEntries);
    }

    private void ValidateExecutableInventory()
    {
        if (ExecutableInventory.Count != NetworkPolicy.ApplicationPaths.Count)
        {
            throw new ArgumentException(
                "The executable inventory must match the network policy application paths exactly.");
        }

        var inventory = ExecutableInventory
            .Select(ValidateExecutableInventoryEntry)
            .ToArray();
        var policyPaths = NetworkPolicy.ApplicationPaths
            .Select(path => (path.Role, ExecutablePath: Path.GetFullPath(path.ExecutablePath)))
            .OrderBy(path => path.Role)
            .ThenBy(path => path.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var inventoryPaths = inventory
            .Select(entry => (entry.Role, entry.ExecutablePath))
            .OrderBy(path => path.Role)
            .ThenBy(path => path.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (!policyPaths.SequenceEqual(inventoryPaths))
        {
            throw new ArgumentException(
                "The executable inventory must contain the exact commissioned role/path tuples.");
        }

        if (inventory
                .Select(entry => (entry.Role, Path: entry.ExecutablePath.ToUpperInvariant()))
                .Distinct()
                .Count() != inventory.Length)
        {
            throw new ArgumentException(
                "Duplicate executable inventory entries are not allowed.");
        }
    }

    private static ExecutableInventoryEntry ValidateExecutableInventoryEntry(
        ExecutableInventoryEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!Enum.IsDefined(entry.Role) ||
            !IsSha256Hex(entry.Sha256) ||
            entry.PublisherSha256Thumbprints is null ||
            entry.PublisherSha256Thumbprints.Count is < 1 or > 8 ||
            entry.PublisherSha256Thumbprints.Any(thumbprint => !IsSha256Hex(thumbprint)) ||
            entry.PublisherSha256Thumbprints
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count() != entry.PublisherSha256Thumbprints.Count)
        {
            throw new ArgumentException(
                "Executable inventory entries require a valid role, SHA-256 digest, and publisher thumbprint allow-list.");
        }

        try
        {
            var normalizedPath = ValidateLocalExecutableInventoryPath(
                entry.ExecutablePath);
            return entry with
            {
                ExecutablePath = normalizedPath,
                PublisherSha256Thumbprints = entry.PublisherSha256Thumbprints
                    .Select(thumbprint => thumbprint.ToUpperInvariant())
                    .Order(StringComparer.Ordinal)
                    .ToArray(),
            };
        }
        catch (Exception exception) when (
            exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException(
                "Executable inventory entries require valid local executable paths.",
                exception);
        }
    }

    private static string ValidateLocalExecutableInventoryPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            path.Length > MaximumExecutablePathLength ||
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
                "Executable inventory paths must be fully qualified local-drive .exe paths without wildcards, device paths, UNC paths, or alternate data streams.");
        }

        var segments = path[3..].Split('\\');
        if (segments.Any(segment =>
                segment.Length == 0 ||
                segment is "." or ".." ||
                segment.EndsWith(' ') ||
                segment.EndsWith('.')))
        {
            throw new ArgumentException(
                "Executable inventory paths must be canonical and must not contain empty, dot, or Windows-trimmed path segments.");
        }

        var normalizedPath = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(path) ||
            !string.Equals(path, normalizedPath, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Executable inventory paths must already be canonical fully qualified local paths.");
        }

        return normalizedPath;
    }

    private static bool IsAsciiLetter(char value) =>
        value is >= 'A' and <= 'Z' or >= 'a' and <= 'z';

    private static bool IsSha256Hex(string value) =>
        value is not null &&
        value.Length == 64 &&
        value.All(char.IsAsciiHexDigit);
}

internal interface IExecutableInventoryEvidenceProvider
{
    string GetSha256(string executablePath);

    ExecutablePublisherEvidence GetPublisherEvidence(string executablePath);
}

internal sealed record ExecutablePublisherEvidence(
    bool AuthenticodeSignatureValid,
    string SignerCertificateSha256Thumbprint);

internal sealed record ExecutableInventoryInspection(
    bool IsValid,
    string StatusCode,
    IReadOnlyList<ExecutableInventoryInspectionEntry> Entries);

internal sealed record ExecutableInventoryInspectionEntry(
    KillSwitchApplicationRole Role,
    string ExecutablePath,
    string ExpectedSha256,
    string? ObservedSha256,
    bool Sha256Matches,
    bool AuthenticodeSignatureValid,
    IReadOnlyList<string> ApprovedPublisherSha256Thumbprints,
    string? ObservedPublisherSha256Thumbprint,
    bool PublisherAllowed,
    string StatusCode)
{
    public static ExecutableInventoryInspectionEntry FromEvidence(
        ExecutableInventoryEntry entry,
        string observedSha256,
        ExecutablePublisherEvidence publisherEvidence)
    {
        var sha256Matches = string.Equals(
            observedSha256,
            entry.Sha256,
            StringComparison.OrdinalIgnoreCase);
        var publisherAllowed =
            publisherEvidence.AuthenticodeSignatureValid &&
            entry.PublisherSha256Thumbprints.Contains(
                publisherEvidence.SignerCertificateSha256Thumbprint,
                StringComparer.OrdinalIgnoreCase);
        return new ExecutableInventoryInspectionEntry(
            entry.Role,
            entry.ExecutablePath,
            entry.Sha256,
            observedSha256,
            sha256Matches,
            publisherEvidence.AuthenticodeSignatureValid,
            entry.PublisherSha256Thumbprints,
            publisherEvidence.SignerCertificateSha256Thumbprint,
            publisherAllowed,
            sha256Matches
                ? publisherAllowed
                    ? "ok"
                    : "executable_inventory_publisher_mismatch"
                : "executable_inventory_digest_mismatch");
    }

    public static ExecutableInventoryInspectionEntry Unreadable(
        ExecutableInventoryEntry entry) =>
        new(
            entry.Role,
            entry.ExecutablePath,
            entry.Sha256,
            null,
            false,
            false,
            entry.PublisherSha256Thumbprints,
            null,
            false,
            "executable_inventory_unreadable");
}

internal sealed class FileExecutableInventoryEvidenceProvider :
    IExecutableInventoryEvidenceProvider
{
    public string GetSha256(string executablePath)
    {
        using var stream = File.OpenRead(executablePath);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    public ExecutablePublisherEvidence GetPublisherEvidence(string executablePath)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Authenticode verification requires Windows.");
        }

        if (!WindowsAuthenticodeTrustVerifier.Verify(executablePath))
        {
            return new ExecutablePublisherEvidence(false, string.Empty);
        }

#pragma warning disable SYSLIB0057
        using var certificate = X509Certificate2.CreateFromSignedFile(
            executablePath);
#pragma warning restore SYSLIB0057
        return new ExecutablePublisherEvidence(
            true,
            certificate.GetCertHashString(HashAlgorithmName.SHA256));
    }
}

internal static unsafe partial class WindowsAuthenticodeTrustVerifier
{
    private const uint WinTrustUiNone = 2;
    private const uint WinTrustRevokeWholeChain = 1;
    private const uint WinTrustChoiceFile = 1;
    private const uint WinTrustStateActionVerify = 1;
    private const uint WinTrustStateActionClose = 2;
    private const uint WinTrustSaferFlag = 0x100;
    private static readonly Guid WinTrustActionGenericVerifyV2 =
        new("00aac56b-cd44-11d0-8cc2-00c04fc295ee");

    public static bool Verify(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        fixed (char* filePath = executablePath)
        {
            var fileInfo = new WinTrustFileInfo
            {
                StructSize = (uint)sizeof(WinTrustFileInfo),
                FilePath = filePath,
            };
            var data = new WinTrustData
            {
                StructSize = (uint)sizeof(WinTrustData),
                UiChoice = WinTrustUiNone,
                RevocationChecks = WinTrustRevokeWholeChain,
                UnionChoice = WinTrustChoiceFile,
                Choice = &fileInfo,
                StateAction = WinTrustStateActionVerify,
                ProvFlags = WinTrustSaferFlag,
            };
            var action = WinTrustActionGenericVerifyV2;
            var result = WinVerifyTrust(IntPtr.Zero, &action, &data);
            try
            {
                return result == 0;
            }
            finally
            {
                data.StateAction = WinTrustStateActionClose;
                _ = WinVerifyTrust(IntPtr.Zero, &action, &data);
            }
        }
    }

    [LibraryImport("wintrust.dll", SetLastError = true)]
    private static partial int WinVerifyTrust(
        IntPtr windowHandle,
        Guid* actionId,
        WinTrustData* winTrustData);

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint StructSize;
        public char* FilePath;
        public IntPtr FileHandle;
        public Guid* KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public void* Choice;
        public uint StateAction;
        public IntPtr StateData;
        public char* UrlReference;
        public uint ProvFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }
}

internal sealed record ValidatedClientServiceConfiguration(
    ClientServiceConfiguration Source,
    IReadOnlyList<AuthorizedInteractiveSession> AuthorizedInteractiveSessions,
    PinnedTlsPolicy OidcTlsPolicy,
    OidcRelyingPartyPolicy OidcPolicy,
    PinnedTlsPolicy BrokerTlsPolicy,
    TunnelBrokerConfiguration BrokerConfiguration,
    PinnedTlsPolicy CertificateLifecycleTlsPolicy,
    DeviceCertificateLifecycleClientConfiguration CertificateLifecycleConfiguration,
    IIssuedDeviceCertificateChainValidator CertificateChainValidator,
    MachineTunnelCertificateSelectorConfiguration?
        MachineCertificateConfiguration,
    WindowsProtectedDnsConfiguration ProtectedDnsConfiguration,
    Ikev2IpsecDriverConfiguration Ikev2IpsecConfiguration,
    ValidatedLocalIpcServiceConfiguration LocalIpcConfiguration,
    IReadOnlyList<ApplicationCatalogItemV1> ApplicationCatalog,
    ValidatedLocalClassicalValidationConfiguration?
        LocalClassicalValidation)
{
    public int MaximumConsecutiveRejectedPeers =>
        LocalIpcConfiguration.MaximumConsecutiveRejectedPeers;

    public LocalIpcSessionDiscoveryMode SessionDiscoveryMode =>
        LocalIpcConfiguration.SessionDiscoveryMode;
}

internal sealed class ServiceConfigurationException : SecurityException
{
    public ServiceConfigurationException(string safeCode)
        : base("The commissioned VPN client service configuration is invalid.")
    {
        SafeCode = safeCode;
    }

    public string SafeCode { get; }
}

internal static partial class ClientServiceConfigurationLoader
{
    private const int MaximumConfigurationBytes = 512 * 1024;
    private const int MaximumWindowsPathCharacters = 32_768;
    private const uint GenericRead = 0x80000000;
    private const uint OpenExisting = 3;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileFlagSequentialScan = 0x08000000;
    private const FileSystemRights MutatingRights =
        FileSystemRights.WriteData |
        FileSystemRights.AppendData |
        FileSystemRights.WriteExtendedAttributes |
        FileSystemRights.WriteAttributes |
        FileSystemRights.Delete |
        FileSystemRights.ChangePermissions |
        FileSystemRights.TakeOwnership;
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web)
        {
            MaxDepth = 32,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            Converters =
            {
                new JsonStringEnumConverter(
                    JsonNamingPolicy.CamelCase,
                allowIntegerValues: false),
            },
        };
    private static readonly string[] ForbiddenSecretPropertyFragments =
    [
        "pfx",
        "pkcs12",
        "privatekey",
        "password",
        "passphrase",
        "certificatebundle",
        "clientbundle",
        "secretbundle",
        "exportedkey",
        "rawkey",
        "dummyseed",
        "qrngseed",
    ];
    private static readonly string[] ForbiddenSecretValueMarkers =
    [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENVPN STATIC KEY V1-----",
        "-----BEGIN PKCS12-----",
        "-----BEGIN PFX-----",
    ];
    private static readonly string[] ForbiddenSecretValueFragments =
    [
        "clientbundlepassword",
        "certificatebundlepassword",
        "secretbundlepassword",
        "pfxpassword",
        "pkcs12password",
        "pkcs12bundle",
        "pfxbundle",
        "privatekeypem",
        "privatekeypassword",
        "exportedprivatekey",
        "rawprivatekey",
        "dummyseed",
        "qrngseed",
    ];

    public static ValidatedClientServiceConfiguration LoadCommissionedFile(
        string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new ServiceConfigurationException("windows_required");
        }

        var fullPath = ValidateLocalConfigurationPath(path);
        EnsureNoReparsePointAncestors(fullPath);
        using var handle = OpenConfigurationFile(fullPath);
        var information = GetHandleInformation(handle);
        if ((information.FileAttributes &
             (FileAttributes.Directory |
              FileAttributes.Device |
              FileAttributes.ReparsePoint)) != 0)
        {
            throw new ServiceConfigurationException("configuration_file_invalid");
        }

        var length = checked(
            ((long)information.FileSizeHigh << 32) |
            information.FileSizeLow);
        if (length is <= 0 or > MaximumConfigurationBytes ||
            !string.Equals(
                GetFinalPath(handle),
                fullPath,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ServiceConfigurationException("configuration_file_invalid");
        }

        using var stream = new FileStream(
            handle,
            FileAccess.Read,
            bufferSize: 16 * 1024,
            isAsync: false);
        EnsureProtectedAcl(stream);
        var bytes = new byte[checked((int)length)];
        stream.ReadExactly(bytes);
        return Parse(bytes);
    }

    internal static ValidatedClientServiceConfiguration Parse(
        ReadOnlySpan<byte> encoded)
    {
        if (encoded.IsEmpty || encoded.Length > MaximumConfigurationBytes)
        {
            throw new ServiceConfigurationException("configuration_file_invalid");
        }

        try
        {
            using var document = JsonDocument.Parse(
                encoded.ToArray(),
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = SerializerOptions.MaxDepth,
                });
            EnsureNoDuplicateProperties(document.RootElement);
            EnsureNoForbiddenSecretMaterial(document.RootElement);
            var configuration = JsonSerializer.Deserialize<ClientServiceConfiguration>(
                encoded,
                SerializerOptions);
            return configuration?.Validate() ??
                   throw new ServiceConfigurationException("configuration_invalid");
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is JsonException or NotSupportedException or
            ArgumentException or InvalidOperationException or OverflowException)
        {
            throw new ServiceConfigurationException("configuration_invalid");
        }
    }

    private static string ValidateLocalConfigurationPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path))
        {
            throw new ServiceConfigurationException("configuration_path_invalid");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception exception) when (
            exception is ArgumentException or NotSupportedException or
            PathTooLongException)
        {
            throw new ServiceConfigurationException("configuration_path_invalid");
        }

        var root = Path.GetPathRoot(fullPath);
        if (fullPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            root is null ||
            root.Length != 3 ||
            !char.IsAsciiLetter(root[0]) ||
            root[1] != Path.VolumeSeparatorChar ||
            root[2] != Path.DirectorySeparatorChar ||
            fullPath.AsSpan(2).Contains(Path.VolumeSeparatorChar))
        {
            throw new ServiceConfigurationException("configuration_path_invalid");
        }

        return fullPath;
    }

    private static void EnsureNoReparsePointAncestors(string fullPath)
    {
        var root = Path.GetPathRoot(fullPath) ??
                   throw new ServiceConfigurationException(
                       "configuration_path_invalid");
        var relative = Path.GetRelativePath(root, fullPath);
        var components = relative.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);
        var current = root;
        try
        {
            for (var index = 0; index < components.Length - 1; index++)
            {
                current = Path.Combine(current, components[index]);
                var attributes = File.GetAttributes(current);
                if ((attributes & FileAttributes.Directory) == 0 ||
                    (attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new ServiceConfigurationException(
                        "configuration_path_unsafe");
                }
            }
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is UnauthorizedAccessException or IOException or
            SystemException)
        {
            throw new ServiceConfigurationException("configuration_path_unreadable");
        }
    }

    private static SafeFileHandle OpenConfigurationFile(string fullPath)
    {
        var handle = CreateFile(
            fullPath,
            GenericRead,
            shareMode: 0,
            IntPtr.Zero,
            OpenExisting,
            FileFlagOpenReparsePoint | FileFlagSequentialScan,
            IntPtr.Zero);
        if (!handle.IsInvalid)
        {
            return handle;
        }

        handle.Dispose();
        throw new ServiceConfigurationException("configuration_file_unreadable");
    }

    private static ByHandleFileInformation GetHandleInformation(
        SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle, out var information))
        {
            throw new ServiceConfigurationException("configuration_file_unreadable");
        }

        return information;
    }

    private static string GetFinalPath(SafeFileHandle handle)
    {
        var buffer = Marshal.AllocHGlobal(
            checked(MaximumWindowsPathCharacters * sizeof(char)));
        try
        {
            var length = GetFinalPathNameByHandle(
                handle,
                buffer,
                MaximumWindowsPathCharacters,
                flags: 0);
            if (length == 0 || length >= MaximumWindowsPathCharacters)
            {
                throw new ServiceConfigurationException(
                    "configuration_file_unreadable");
            }

            var resolved = Marshal.PtrToStringUni(buffer, checked((int)length)) ??
                           throw new ServiceConfigurationException(
                               "configuration_file_unreadable");
            const string localExtendedPrefix = @"\\?\";
            if (resolved.StartsWith(localExtendedPrefix, StringComparison.Ordinal))
            {
                resolved = resolved[localExtendedPrefix.Length..];
            }

            return Path.GetFullPath(resolved);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void EnsureProtectedAcl(FileStream stream)
    {
        FileSecurity security;
        try
        {
            security = FileSystemAclExtensions.GetAccessControl(
                stream);
        }
        catch (Exception exception) when (
            exception is UnauthorizedAccessException or IOException or
            SystemException)
        {
            throw new ServiceConfigurationException("configuration_acl_unreadable");
        }

        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administratorsSid = new SecurityIdentifier(
            WellKnownSidType.BuiltinAdministratorsSid,
            null);
        if (!security.AreAccessRulesProtected ||
            (owner != systemSid && owner != administratorsSid))
        {
            throw new ServiceConfigurationException("configuration_acl_unsafe");
        }

        foreach (FileSystemAccessRule rule in security.GetAccessRules(
                     includeExplicit: true,
                     includeInherited: true,
                     typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                (rule.FileSystemRights & MutatingRights) == 0)
            {
                continue;
            }

            var identity = (SecurityIdentifier)rule.IdentityReference;
            if (identity != systemSid && identity != administratorsSid)
            {
                throw new ServiceConfigurationException("configuration_acl_unsafe");
            }
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW",
        StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(
        SafeFileHandle file,
        out ByHandleFileInformation information);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW",
        SetLastError = true)]
    private static partial uint GetFinalPathNameByHandle(
        SafeFileHandle file,
        IntPtr path,
        int pathLength,
        uint flags);

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public FileAttributes FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    internal static void EnsureNoDuplicateProperties(JsonElement element) =>
        EnsureNoDuplicatePropertiesCore(element);

    internal static void EnsureNoForbiddenSecretMaterial(
        JsonElement element,
        string safeCode = "configuration_forbidden_secret_material") =>
        EnsureNoForbiddenSecretMaterialCore(element, safeCode);

    private static void EnsureNoDuplicatePropertiesCore(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name))
                {
                    throw new ServiceConfigurationException(
                        "configuration_duplicate_property");
                }

                EnsureNoDuplicatePropertiesCore(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                EnsureNoDuplicatePropertiesCore(item);
            }
        }
    }

    private static void EnsureNoForbiddenSecretMaterialCore(
        JsonElement element,
        string safeCode)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (IsForbiddenSecretPropertyName(property.Name))
                {
                    throw new ServiceConfigurationException(safeCode);
                }

                EnsureNoForbiddenSecretMaterialCore(property.Value, safeCode);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                EnsureNoForbiddenSecretMaterialCore(item, safeCode);
            }
        }
        else if (element.ValueKind == JsonValueKind.String &&
                 IsForbiddenSecretStringValue(element.GetString() ?? string.Empty))
        {
            throw new ServiceConfigurationException(safeCode);
        }
    }

    private static bool IsForbiddenSecretPropertyName(string propertyName)
    {
        Span<char> buffer = stackalloc char[propertyName.Length];
        var length = 0;
        foreach (var character in propertyName)
        {
            if (char.IsAsciiLetterOrDigit(character))
            {
                buffer[length++] = char.ToLowerInvariant(character);
            }
        }

        var normalized = buffer[..length];
        if (normalized.SequenceEqual("seed"))
        {
            return true;
        }

        foreach (var fragment in ForbiddenSecretPropertyFragments)
        {
            if (normalized.Contains(fragment, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsForbiddenSecretStringValue(string value)
    {
        foreach (var marker in ForbiddenSecretValueMarkers)
        {
            if (value.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        var normalized = NormalizeSecretScanText(value);
        if (normalized == "seed")
        {
            return true;
        }

        foreach (var fragment in ForbiddenSecretValueFragments)
        {
            if (normalized.Contains(fragment, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizeSecretScanText(string value)
    {
        var buffer = new char[value.Length];
        var length = 0;
        foreach (var character in value)
        {
            if (char.IsAsciiLetterOrDigit(character))
            {
                buffer[length++] = char.ToLowerInvariant(character);
            }
        }

        return new string(buffer, 0, length);
    }
}
