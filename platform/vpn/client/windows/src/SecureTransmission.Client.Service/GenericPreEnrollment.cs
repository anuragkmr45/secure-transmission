using System.Net;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Enrollment;
using SecureTransmission.Client.Platform.Windows.Firewall;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Service;

internal sealed class PreEnrollmentClientHostedService : BackgroundService
{
    private readonly GenericPreEnrollmentConfiguration _configuration;
    private readonly WindowsFilteringPlatformKillSwitch _killSwitch;

    public PreEnrollmentClientHostedService(
        GenericPreEnrollmentConfiguration configuration,
        WindowsFilteringPlatformKillSwitch killSwitch)
    {
        _configuration = configuration;
        _killSwitch = killSwitch;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _killSwitch.ApplyPreEnrollmentAsync(
                _configuration.PreEnrollmentNetworkPolicy.CreatePolicy(),
                stoppingToken)
            .ConfigureAwait(false);
        await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken)
            .ConfigureAwait(false);
    }
}

internal sealed record GenericPreEnrollmentConfiguration(
    int SchemaVersion,
    string Kind,
    Uri ApiBaseUri,
    string ExpectedServerName,
    IReadOnlyList<string> TlsTrustAnchorsBase64Der,
    IReadOnlyList<string> IssuingTrustAnchorsBase64Der,
    GenericPreEnrollmentNetworkPolicyConfiguration PreEnrollmentNetworkPolicy,
    JsonElement CommissionedConfigurationTemplate,
    MachineCertificateAssuranceMode CommissioningAssuranceMode =
        MachineCertificateAssuranceMode.RaVerified,
    string? ExpectedRaVerifierKeyId = null)
{
    public const string ExpectedKind =
        "secure-transmission.windows-client.generic-pre-enrollment.v1";
    private static readonly Regex AttestationIdentifierPattern =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public CertificateLifecycleServiceConfiguration
        CreateCertificateLifecycleConfiguration()
    {
        Validate();
        return new CertificateLifecycleServiceConfiguration(
            ApiBaseUri,
            15,
            64 * 1024,
            new PinnedTlsConfiguration(
                ExpectedServerName,
                TlsTrustAnchorsBase64Der,
                System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck),
            IssuingTrustAnchorsBase64Der,
            System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck);
    }

    public void Validate()
    {
        if (SchemaVersion != 1 ||
            !string.Equals(Kind, ExpectedKind, StringComparison.Ordinal) ||
            ApiBaseUri is null ||
            !ApiBaseUri.IsAbsoluteUri ||
            !string.Equals(ApiBaseUri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal) ||
            !string.Equals(
                ApiBaseUri.IdnHost,
                ExpectedServerName,
                StringComparison.OrdinalIgnoreCase) ||
            !ApiBaseUri.AbsolutePath.EndsWith("/api/v1/", StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(ApiBaseUri.UserInfo) ||
            !string.IsNullOrEmpty(ApiBaseUri.Query) ||
            !string.IsNullOrEmpty(ApiBaseUri.Fragment) ||
            TlsTrustAnchorsBase64Der is null ||
            TlsTrustAnchorsBase64Der.Count is < 1 or > 8 ||
            IssuingTrustAnchorsBase64Der is null ||
            IssuingTrustAnchorsBase64Der.Count is < 1 or > 8 ||
            PreEnrollmentNetworkPolicy is null ||
            CommissionedConfigurationTemplate.ValueKind != JsonValueKind.Object ||
            !Enum.IsDefined(CommissioningAssuranceMode) ||
            (CommissioningAssuranceMode ==
                MachineCertificateAssuranceMode.RaVerified &&
             !AttestationIdentifierPattern.IsMatch(
                 ExpectedRaVerifierKeyId ?? string.Empty)) ||
            (CommissioningAssuranceMode ==
                MachineCertificateAssuranceMode.DemoLocalCaHardwareKey &&
             (ExpectedRaVerifierKeyId is not null ||
              !ExpectedServerName.EndsWith(".local", StringComparison.Ordinal) ||
              ApiBaseUri.Port != 8443 ||
              TlsTrustAnchorsBase64Der.Count != 1 ||
              IssuingTrustAnchorsBase64Der.Count != 1)))
        {
            throw new ServiceConfigurationException(
                "generic_pre_enrollment_metadata_invalid");
        }

        _ = CreatePinnedTlsConfiguration();
        _ = PreEnrollmentNetworkPolicy.CreatePolicy();
        GenericCommissionedConfigurationComposer.ValidateTemplate(
            CommissionedConfigurationTemplate);
        var validationDeviceId =
            Guid.Parse("11111111-1111-4111-8111-111111111111");
        const string validationCertificateSerial =
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        _ = GenericCommissionedConfigurationComposer.Compose(
            CommissionedConfigurationTemplate,
            validationDeviceId,
            "S-1-5-21-111111111-222222222-333333333-1001",
            1,
            new DeviceEnrollmentOutcome(
                new InstalledDeviceCertificate(
                    new string('A', 64),
                    DateTimeOffset.UtcNow.AddDays(1),
                    $"SecureTransmission.Device.{validationDeviceId:N}.AAAAAAAAAAAAAAAA",
                    DeviceIkeIdentity.FromSerial(
                        validationDeviceId,
                        validationCertificateSerial)),
                EnrollmentAttestationVerified:
                    CommissioningAssuranceMode ==
                    MachineCertificateAssuranceMode.RaVerified),
            CommissioningAssuranceMode);
    }

    public PinnedTlsConfiguration CreatePinnedTlsConfiguration()
    {
        try
        {
            var configuration = new PinnedTlsConfiguration(
                ExpectedServerName,
                TlsTrustAnchorsBase64Der,
                System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck);
            _ = configuration.CreatePolicy();
            return configuration;
        }
        catch (Exception exception) when (
            exception is ArgumentException or SecurityException or
                System.Security.Cryptography.CryptographicException)
        {
            throw new ServiceConfigurationException(
                "generic_pre_enrollment_metadata_invalid");
        }
    }
}

internal sealed record GenericPreEnrollmentNetworkPolicyConfiguration(
    long PolicyGeneration,
    IReadOnlyList<GenericPreEnrollmentControlEndpoint> ControlEndpoints,
    IReadOnlyList<string> BootstrapDnsEndpoints,
    IReadOnlyList<GenericPreEnrollmentApplicationPath> ApplicationPaths)
{
    public PreEnrollmentNetworkPolicy CreatePolicy()
    {
        try
        {
            var policy = new PreEnrollmentNetworkPolicy(
                PolicyGeneration,
                ControlEndpoints.Select(endpoint => endpoint.Create()).ToArray(),
                BootstrapDnsEndpoints.Select(address =>
                    new BootstrapDnsEndpoint(address)).ToArray(),
                ApplicationPaths.Select(application => application.Create()).ToArray());
            WfpKillSwitchRuleCompiler.ValidatePreEnrollment(policy);
            return policy;
        }
        catch (Exception exception) when (
            exception is ArgumentException or InvalidOperationException or
                OverflowException)
        {
            throw new ServiceConfigurationException(
                "generic_pre_enrollment_network_policy_invalid");
        }
    }
}

internal sealed record GenericPreEnrollmentControlEndpoint(
    string Role,
    string Address,
    int Port)
{
    public ControlEndpoint Create()
    {
        if (!Enum.TryParse<ControlEndpointRole>(Role, ignoreCase: true, out var role) ||
            Port is < 1 or > 65_535)
        {
            throw new ArgumentException("The pre-enrollment control endpoint is invalid.");
        }

        return new ControlEndpoint(role, Address, checked((ushort)Port));
    }
}

internal sealed record GenericPreEnrollmentApplicationPath(
    string Role,
    string ExecutablePath)
{
    public KillSwitchApplicationPath Create()
    {
        if (!Enum.TryParse<KillSwitchApplicationRole>(
                Role,
                ignoreCase: true,
                out var role))
        {
            throw new ArgumentException("The pre-enrollment application role is invalid.");
        }

        return new KillSwitchApplicationPath(role, ExecutablePath);
    }
}

internal static class GenericPreEnrollmentConfigurationLoader
{
    private const int MaximumBytes = 512 * 1024;
    private static readonly JsonSerializerOptions Options =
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

    public static GenericPreEnrollmentConfiguration Load(string path)
    {
        var fullPath = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(fullPath) ||
            !File.Exists(fullPath) ||
            new FileInfo(fullPath).Length is <= 0 or > MaximumBytes)
        {
            throw new ServiceConfigurationException(
                "generic_pre_enrollment_metadata_invalid");
        }

        try
        {
            var bytes = File.ReadAllBytes(fullPath);
            using var document = JsonDocument.Parse(
                bytes,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 32,
                });
            ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
                document.RootElement);
            ClientServiceConfigurationLoader.EnsureNoForbiddenSecretMaterial(
                document.RootElement,
                "generic_pre_enrollment_secret_material_rejected");
            var configuration = JsonSerializer.Deserialize<
                GenericPreEnrollmentConfiguration>(bytes, Options) ??
                throw new ServiceConfigurationException(
                    "generic_pre_enrollment_metadata_invalid");
            configuration.Validate();
            return configuration;
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is JsonException or IOException or UnauthorizedAccessException or
                ArgumentException or NotSupportedException or InvalidOperationException)
        {
            throw new ServiceConfigurationException(
                "generic_pre_enrollment_metadata_invalid");
        }
    }
}

internal static class GenericBootstrapAuthorizationParser
{
    private static readonly Regex Pattern = new(
        "^stb1\\.(?<device>[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})\\.(?<issued>[1-9][0-9]{9})\\.(?<expires>[1-9][0-9]{9})\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static Guid ParseDeviceId(string authorization)
        => Parse(authorization).DeviceId;

    public static GenericBootstrapAuthorizationMetadata Parse(
        string authorization)
    {
        if (string.IsNullOrWhiteSpace(authorization) ||
            authorization.Length > 256 ||
            authorization.Any(char.IsWhiteSpace))
        {
            throw new ServiceConfigurationException(
                "generic_activation_invalid");
        }

        var match = Pattern.Match(authorization);
        if (!match.Success ||
            !Guid.TryParseExact(match.Groups["device"].Value, "D", out var deviceId) ||
            deviceId == Guid.Empty ||
            !long.TryParse(
                match.Groups["issued"].Value,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var issuedAtUnixSeconds) ||
            !long.TryParse(
                match.Groups["expires"].Value,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var expiresAtUnixSeconds) ||
            expiresAtUnixSeconds <= issuedAtUnixSeconds ||
            expiresAtUnixSeconds - issuedAtUnixSeconds is < 60 or > 600)
        {
            throw new ServiceConfigurationException(
                "generic_activation_invalid");
        }

        return new GenericBootstrapAuthorizationMetadata(
            deviceId,
            issuedAtUnixSeconds,
            expiresAtUnixSeconds);
    }
}

internal sealed record GenericBootstrapAuthorizationMetadata(
    Guid DeviceId,
    long IssuedAtUnixSeconds,
    long ExpiresAtUnixSeconds);

internal static class GenericCommissionedConfigurationComposer
{
    private static readonly string[] ForbiddenTemplateProperties =
    [
        "activationCode",
        "bootstrapAuthorization",
        "deviceId",
        "interactiveSessions",
        "machineCertificate",
    ];

    public static void ValidateTemplate(JsonElement template)
    {
        if (template.ValueKind != JsonValueKind.Object)
        {
            throw new ServiceConfigurationException(
                "generic_commissioned_template_invalid");
        }

        foreach (var property in ForbiddenTemplateProperties)
        {
            if (ContainsProperty(template, property))
            {
                throw new ServiceConfigurationException(
                    "generic_commissioned_template_contains_device_material");
            }
        }
    }

    public static byte[] Compose(
        JsonElement template,
        Guid deviceId,
        string interactiveUserSid,
        int interactiveSessionId,
        DeviceEnrollmentOutcome enrollment,
        MachineCertificateAssuranceMode assuranceMode =
            MachineCertificateAssuranceMode.RaVerified)
    {
        ValidateTemplate(template);
        ArgumentNullException.ThrowIfNull(enrollment);
        var certificate = enrollment.Certificate;
        var thumbprint = certificate.Thumbprint;
        if (deviceId == Guid.Empty ||
            string.IsNullOrWhiteSpace(interactiveUserSid) ||
            interactiveSessionId < 0 ||
            !MachineCertificateAssurance.IsValid(
                assuranceMode,
                enrollment.EnrollmentAttestationVerified) ||
            string.IsNullOrWhiteSpace(certificate.KeyName) ||
            !Regex.IsMatch(
                thumbprint ?? string.Empty,
                "^[A-Fa-f0-9]{64}$",
                RegexOptions.CultureInvariant) ||
            !DeviceIkeIdentity.IsCanonicalForDevice(
                certificate.IkeIdentity,
                deviceId))
        {
            throw new ServiceConfigurationException(
                "generic_commissioning_assurance_not_satisfied");
        }

        var root = JsonNode.Parse(template.GetRawText())?.AsObject() ??
            throw new ServiceConfigurationException(
                "generic_commissioned_template_invalid");
        root["deviceId"] = deviceId.ToString("D");
        root["interactiveSessions"] = new JsonArray(
            new JsonObject
            {
                ["expectedUserSid"] = interactiveUserSid,
                ["expectedSessionId"] = interactiveSessionId,
            });
        root["machineCertificate"] = new JsonObject
        {
            ["storeName"] = "my",
            ["storeLocation"] = "localMachine",
            ["certificateThumbprintSha256"] =
                thumbprint!.ToUpperInvariant(),
            ["cngKeyName"] = certificate.KeyName,
            ["ikeIdentity"] = certificate.IkeIdentity,
            ["enrollmentAttestationVerified"] =
                enrollment.EnrollmentAttestationVerified,
            ["assuranceMode"] = assuranceMode switch
            {
                MachineCertificateAssuranceMode.RaVerified => "raVerified",
                MachineCertificateAssuranceMode.DemoLocalCaHardwareKey =>
                    "demoLocalCaHardwareKey",
                _ => throw new ServiceConfigurationException(
                    "generic_commissioning_assurance_invalid"),
            },
        };

        var encoded = Encoding.UTF8.GetBytes(
            root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) +
            Environment.NewLine);
        _ = ClientServiceConfigurationLoader.Parse(encoded);
        return encoded;
    }

    private static bool ContainsProperty(JsonElement element, string name)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (string.Equals(property.Name, name, StringComparison.Ordinal) ||
                    ContainsProperty(property.Value, name))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            return element.EnumerateArray().Any(item => ContainsProperty(item, name));
        }

        return false;
    }
}

internal sealed class AtomicCommissionedConfigurationWriter
{
    public static void Write(string path, ReadOnlySpan<byte> configuration)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Commissioned configuration protection requires Windows.");
        }

        _ = ClientServiceConfigurationLoader.Parse(configuration);
        var fullPath = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(fullPath) ||
            Path.GetFileName(fullPath).Contains(':', StringComparison.Ordinal))
        {
            throw new ServiceConfigurationException(
                "configuration_path_unsafe");
        }

        var directory = Path.GetDirectoryName(fullPath) ??
            throw new ServiceConfigurationException("configuration_path_unsafe");
        Directory.CreateDirectory(directory);
        var directoryInfo = new DirectoryInfo(directory);
        if ((directoryInfo.Attributes & FileAttributes.ReparsePoint) != 0 ||
            (File.Exists(fullPath) &&
             (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0))
        {
            throw new ServiceConfigurationException("configuration_path_unsafe");
        }

        FileSystemAclExtensions.SetAccessControl(
            directoryInfo,
            CreateDirectorySecurity());
        var temporaryPath = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var information = new FileInfo(temporaryPath);
            using (var stream = information.Create(
                       FileMode.CreateNew,
                       FileSystemRights.Read | FileSystemRights.Write |
                       FileSystemRights.Delete | FileSystemRights.ReadPermissions |
                       FileSystemRights.ChangePermissions,
                       FileShare.None,
                       bufferSize: 4096,
                       FileOptions.WriteThrough,
                       CreateFileSecurity()))
            {
                stream.Write(configuration);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, fullPath, overwrite: true);
            _ = ClientServiceConfigurationLoader.LoadCommissionedFile(fullPath);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                try
                {
                    File.Delete(temporaryPath);
                }
                catch (Exception exception) when (
                    exception is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    private static DirectorySecurity CreateDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm(
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        return security;
    }

    private static FileSecurity CreateFileSecurity()
    {
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm(
            "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
        return security;
    }
}
