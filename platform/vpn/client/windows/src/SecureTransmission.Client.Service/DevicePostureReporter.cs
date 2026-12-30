using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Win32;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Service;

internal sealed record DevicePostureMeasurements(
    [property: JsonPropertyName("installation_binding_sha256")]
    string InstallationBindingSha256,
    [property: JsonPropertyName("hardware_identity_hmac_sha256")]
    string? HardwareIdentityHmacSha256,
    [property: JsonPropertyName("tpm_present")]
    bool TpmPresent,
    [property: JsonPropertyName("tpm_ek_public_sha256")]
    string? TpmEkPublicSha256,
    [property: JsonPropertyName("secure_boot_enabled")]
    bool SecureBootEnabled,
    [property: JsonPropertyName("os")]
    DevicePostureOperatingSystem OperatingSystem,
    [property: JsonPropertyName("client")]
    DevicePostureClientExecutable Client,
    [property: JsonPropertyName("wfp")]
    DevicePostureControlState Wfp,
    [property: JsonPropertyName("protected_dns")]
    DevicePostureControlState ProtectedDns,
    [property: JsonPropertyName("network_identity_hmac_sha256")]
    string? NetworkIdentityHmacSha256);

internal sealed record DevicePostureOperatingSystem(
    [property: JsonPropertyName("family")] string Family,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("build")] string Build,
    [property: JsonPropertyName("architecture")] string Architecture);

internal sealed record DevicePostureClientExecutable(
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("executable_sha256")]
    string ExecutableSha256);

internal sealed record DevicePostureControlState(
    [property: JsonPropertyName("enforced")] bool Enforced,
    [property: JsonPropertyName("policy_sha256")]
    string PolicySha256);

internal sealed record DevicePostureCheckIn(
    [property: JsonPropertyName("device_id")] Guid DeviceId,
    [property: JsonPropertyName("generation")] long Generation,
    [property: JsonPropertyName("nonce")] string Nonce,
    [property: JsonPropertyName("observed_at")] DateTimeOffset ObservedAt,
    [property: JsonPropertyName("certificate_thumbprint_sha256")]
    string CertificateThumbprintSha256,
    [property: JsonPropertyName("measurements")]
    DevicePostureMeasurements Measurements);

internal sealed record DevicePostureServerCursor(
    Guid DeviceId,
    long LastGeneration,
    long NextGeneration,
    string? LastNonceSha256,
    DateTimeOffset? LastReceivedAt,
    string DeviceStatus,
    string PostureState);

internal sealed record DevicePostureSubmissionResult(
    Guid DeviceId,
    long Generation,
    string Assessment,
    string Action,
    string DeviceStatus,
    string PostureState,
    int FindingCount);

internal enum DevicePostureTransportFailureKind
{
    Transient,
    Security,
    Contract,
    Replay,
}

internal sealed class DevicePostureTransportException : Exception
{
    public DevicePostureTransportException(
        string safeCode,
        DevicePostureTransportFailureKind kind,
        Exception? innerException = null)
        : base("The device posture control-plane operation failed.", innerException)
    {
        SafeCode = safeCode;
        Kind = kind;
    }

    public string SafeCode { get; }

    public DevicePostureTransportFailureKind Kind { get; }
}

internal interface IDevicePostureTransport
{
    Task<DevicePostureServerCursor> GetCursorAsync(
        CancellationToken cancellationToken);

    Task<DevicePostureSubmissionResult> SubmitAsync(
        DevicePostureCheckIn checkIn,
        CancellationToken cancellationToken);
}

internal sealed class MutualTlsDevicePostureTransport :
    IDevicePostureTransport
{
    private const int MaximumResponseBytes = 64 * 1024;
    private static readonly Regex SafeCodePattern = new(
        "^[A-Z][A-Z0-9_]{2,95}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private readonly Guid _deviceId;
    private readonly TunnelBrokerConfiguration _configuration;
    private readonly Uri _endpoint;
    private readonly Func<CancellationToken, Task<IMutualTlsHttpTransport>>
        _transportFactory;

    public MutualTlsDevicePostureTransport(
        Guid deviceId,
        IMachineTunnelCertificateSource certificateSource,
        TunnelBrokerConfiguration configuration,
        TimeProvider? timeProvider = null)
        : this(
            deviceId,
            configuration,
            async cancellationToken =>
                await MachineCertificateHttpTransport.CreateAsync(
                        deviceId,
                        certificateSource,
                        configuration.TlsPolicy,
                        timeProvider,
                        cancellationToken)
                    .ConfigureAwait(false))
    {
        ArgumentNullException.ThrowIfNull(certificateSource);
    }

    internal MutualTlsDevicePostureTransport(
        Guid deviceId,
        TunnelBrokerConfiguration configuration,
        Func<CancellationToken, Task<IMutualTlsHttpTransport>> transportFactory)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required.",
                nameof(deviceId));
        }

        _deviceId = deviceId;
        _configuration = configuration ??
            throw new ArgumentNullException(nameof(configuration));
        _transportFactory = transportFactory ??
            throw new ArgumentNullException(nameof(transportFactory));
        _configuration.Validate();
        _endpoint = new Uri(
            _configuration.ApiBaseUri,
            $"devices/{_deviceId:D}/posture/check-ins");
        _configuration.TlsPolicy.ValidateEndpoint(
            _endpoint,
            nameof(configuration));
    }

    public async Task<DevicePostureServerCursor> GetCursorAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            using var transport = await _transportFactory(cancellationToken)
                .ConfigureAwait(false);
            RequireTransportBinding(transport, claimedThumbprint: null);
            using var request = new HttpRequestMessage(HttpMethod.Get, _endpoint);
            request.Headers.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));
            PinnedHttpClientFactory.RequireExactHttp2(request);
            using var response = await SendAsync(
                    transport,
                    request,
                    cancellationToken)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw await RejectionAsync(response, "posture_cursor", cancellationToken)
                    .ConfigureAwait(false);
            }

            RequireJson(response, "posture_cursor_content_type");
            var bytes = await BoundedHttpContent.ReadAsync(
                    response.Content,
                    Math.Min(MaximumResponseBytes, _configuration.MaximumResponseBytes),
                    "posture_cursor",
                    cancellationToken)
                .ConfigureAwait(false);
            return DevicePostureResponseParser.ParseCursor(bytes, _deviceId);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (DevicePostureTransportException)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new DevicePostureTransportException(
                "posture_cursor_timeout",
                DevicePostureTransportFailureKind.Transient,
                exception);
        }
        catch (Exception exception) when (IsSecurityFailure(exception))
        {
            throw new DevicePostureTransportException(
                "posture_mtls_binding_failed",
                DevicePostureTransportFailureKind.Security,
                exception);
        }
        catch (Exception exception) when (IsTransientFailure(exception))
        {
            throw new DevicePostureTransportException(
                "posture_cursor_unavailable",
                DevicePostureTransportFailureKind.Transient,
                exception);
        }
    }

    public async Task<DevicePostureSubmissionResult> SubmitAsync(
        DevicePostureCheckIn checkIn,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(checkIn);
        DevicePostureContract.ValidateCheckIn(checkIn, _deviceId);
        try
        {
            using var transport = await _transportFactory(cancellationToken)
                .ConfigureAwait(false);
            RequireTransportBinding(
                transport,
                checkIn.CertificateThumbprintSha256);
            var encoded = JsonSerializer.SerializeToUtf8Bytes(
                checkIn,
                DevicePostureContract.JsonOptions);
            if (encoded.Length > 32 * 1024)
            {
                throw new DevicePostureTransportException(
                    "posture_request_too_large",
                    DevicePostureTransportFailureKind.Contract);
            }

            using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
            {
                Content = new ByteArrayContent(encoded),
            };
            request.Content.Headers.ContentType =
                new MediaTypeHeaderValue("application/json");
            request.Headers.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));
            PinnedHttpClientFactory.RequireExactHttp2(request);
            using var response = await SendAsync(
                    transport,
                    request,
                    cancellationToken)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.Created)
            {
                throw await RejectionAsync(response, "posture_submit", cancellationToken)
                    .ConfigureAwait(false);
            }

            RequireJson(response, "posture_submit_content_type");
            var bytes = await BoundedHttpContent.ReadAsync(
                    response.Content,
                    Math.Min(MaximumResponseBytes, _configuration.MaximumResponseBytes),
                    "posture_submit",
                    cancellationToken)
                .ConfigureAwait(false);
            return DevicePostureResponseParser.ParseSubmission(
                bytes,
                _deviceId,
                checkIn.Generation);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (DevicePostureTransportException)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new DevicePostureTransportException(
                "posture_submit_timeout",
                DevicePostureTransportFailureKind.Transient,
                exception);
        }
        catch (Exception exception) when (IsSecurityFailure(exception))
        {
            throw new DevicePostureTransportException(
                "posture_mtls_binding_failed",
                DevicePostureTransportFailureKind.Security,
                exception);
        }
        catch (Exception exception) when (IsTransientFailure(exception))
        {
            throw new DevicePostureTransportException(
                "posture_submit_unavailable",
                DevicePostureTransportFailureKind.Transient,
                exception);
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        IMutualTlsHttpTransport transport,
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        timeout.CancelAfter(_configuration.RequestTimeout);
        return await transport.SendAsync(request, timeout.Token)
            .ConfigureAwait(false);
    }

    private void RequireTransportBinding(
        IMutualTlsHttpTransport transport,
        string? claimedThumbprint)
    {
        if (transport.Binding.DeviceId != _deviceId ||
            (claimedThumbprint is not null &&
             !string.Equals(
                 transport.Binding.CertificateThumbprintSha256,
                 claimedThumbprint,
                 StringComparison.OrdinalIgnoreCase)))
        {
            throw new DevicePostureTransportException(
                "posture_mtls_binding_mismatch",
                DevicePostureTransportFailureKind.Security);
        }
    }

    private static void RequireJson(
        HttpResponseMessage response,
        string safeCode)
    {
        if (!string.Equals(
                response.Content.Headers.ContentType?.MediaType,
                "application/json",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new DevicePostureTransportException(
                safeCode,
                DevicePostureTransportFailureKind.Contract);
        }
    }

    private static async Task<DevicePostureTransportException> RejectionAsync(
        HttpResponseMessage response,
        string operation,
        CancellationToken cancellationToken)
    {
        var code = await ReadErrorCodeAsync(response.Content, cancellationToken)
            .ConfigureAwait(false);
        var status = (int)response.StatusCode;
        var safeCode = code ?? $"{operation}_http_{status}";
        var kind = response.StatusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
                DevicePostureTransportFailureKind.Security,
            HttpStatusCode.Conflict =>
                DevicePostureTransportFailureKind.Replay,
            HttpStatusCode.TooManyRequests =>
                DevicePostureTransportFailureKind.Transient,
            _ when status >= 500 =>
                DevicePostureTransportFailureKind.Transient,
            _ => DevicePostureTransportFailureKind.Contract,
        };
        return new DevicePostureTransportException(safeCode, kind);
    }

    private static async Task<string?> ReadErrorCodeAsync(
        HttpContent content,
        CancellationToken cancellationToken)
    {
        try
        {
            var bytes = await BoundedHttpContent.ReadAsync(
                    content,
                    4096,
                    "posture_error",
                    cancellationToken)
                .ConfigureAwait(false);
            using var document = JsonDocument.Parse(bytes);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !document.RootElement.TryGetProperty("error", out var error) ||
                error.ValueKind != JsonValueKind.Object ||
                !error.TryGetProperty("code", out var code) ||
                code.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            var value = code.GetString();
            return SafeCodePattern.IsMatch(value ?? string.Empty)
                ? value
                : null;
        }
        catch (Exception exception) when (
            exception is JsonException or IOException or InvalidOperationException)
        {
            return null;
        }
    }

    private static bool IsSecurityFailure(Exception exception) =>
        exception is SecurityException or UnauthorizedAccessException or
            CryptographicException or Win32Exception;

    private static bool IsTransientFailure(Exception exception) =>
        exception is HttpRequestException or IOException or InvalidOperationException;
}

internal static class DevicePostureResponseParser
{
    private static readonly HashSet<string> CursorFields =
    [
        "device_id",
        "last_generation",
        "next_generation",
        "last_nonce_sha256",
        "last_received_at",
        "device",
        "limitations",
    ];
    private static readonly HashSet<string> CursorDeviceFields =
        ["status", "posture_state", "version"];
    private static readonly HashSet<string> SubmissionFields =
        ["report", "findings", "action", "device", "limitations"];
    private static readonly HashSet<string> LimitationsFields =
    [
        "universal_hardware_identity",
        "remote_attestation_of_live_report",
        "raw_hardware_or_network_identifiers_stored",
    ];
    private static readonly Regex Sha256 = new(
        "^[a-f0-9]{64}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static DevicePostureServerCursor ParseCursor(
        ReadOnlyMemory<byte> encoded,
        Guid expectedDeviceId)
    {
        try
        {
            using var document = StrictDocument(encoded);
            var root = document.RootElement;
            RequireFields(root, CursorFields);
            var deviceId = RequiredGuid(root, "device_id");
            var lastGeneration = RequiredInt64(root, "last_generation", 0);
            var nextGeneration = RequiredInt64(root, "next_generation", 1);
            var nonce = NullableString(root, "last_nonce_sha256");
            var received = NullableTimestamp(root, "last_received_at");
            var device = RequiredObject(root, "device");
            RequireFields(device, CursorDeviceFields);
            RequireLimitations(root);
            _ = RequiredInt64(device, "version", 1);
            if (deviceId != expectedDeviceId ||
                lastGeneration == long.MaxValue ||
                nextGeneration != lastGeneration + 1 ||
                ((lastGeneration == 0) != (nonce is null)) ||
                ((lastGeneration == 0) != (received is null)) ||
                (nonce is not null && !Sha256.IsMatch(nonce)))
            {
                throw ContractFailure("posture_cursor_invalid");
            }

            return new DevicePostureServerCursor(
                deviceId,
                lastGeneration,
                nextGeneration,
                nonce,
                received,
                RequiredEnum(device, "status", "active", "quarantined"),
                RequiredEnum(
                    device,
                    "posture_state",
                    "compliant",
                    "noncompliant",
                    "unknown"));
        }
        catch (DevicePostureTransportException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is JsonException or InvalidOperationException or
                FormatException or OverflowException)
        {
            throw ContractFailure("posture_cursor_invalid", exception);
        }
    }

    public static DevicePostureSubmissionResult ParseSubmission(
        ReadOnlyMemory<byte> encoded,
        Guid expectedDeviceId,
        long expectedGeneration)
    {
        try
        {
            using var document = StrictDocument(encoded);
            var root = document.RootElement;
            RequireFields(root, SubmissionFields);
            RequireLimitations(root);
            var report = RequiredObject(root, "report");
            var device = RequiredObject(root, "device");
            var findings = root.GetProperty("findings");
            if (findings.ValueKind != JsonValueKind.Array ||
                findings.GetArrayLength() > 20)
            {
                throw ContractFailure("posture_submit_response_invalid");
            }

            var deviceId = RequiredGuid(report, "device_id");
            var responseDeviceId = RequiredGuid(device, "id");
            var generation = RequiredInt64(report, "generation", 1);
            var assessment = RequiredEnum(
                report,
                "assessment",
                "healthy",
                "review",
                "quarantine");
            var action = RequiredEnum(
                root,
                "action",
                "recorded_no_automatic_action",
                "recorded_for_review",
                "quarantined_and_active_tunnels_terminated",
                "quarantine_retained");
            var deviceStatus = RequiredEnum(
                device,
                "status",
                "active",
                "quarantined");
            var postureState = RequiredEnum(
                device,
                "posture_state",
                "compliant",
                "noncompliant",
                "unknown");
            var actionMatchesAssessment = assessment switch
            {
                "healthy" => action == "recorded_no_automatic_action",
                "review" => action == "recorded_for_review",
                "quarantine" => action is
                    "quarantined_and_active_tunnels_terminated" or
                    "quarantine_retained",
                _ => false,
            };
            if (deviceId != expectedDeviceId ||
                responseDeviceId != expectedDeviceId ||
                generation != expectedGeneration ||
                !actionMatchesAssessment ||
                (assessment == "quarantine" &&
                 (deviceStatus != "quarantined" ||
                  postureState != "noncompliant")))
            {
                throw ContractFailure("posture_submit_response_invalid");
            }

            return new DevicePostureSubmissionResult(
                deviceId,
                generation,
                assessment,
                action,
                deviceStatus,
                postureState,
                findings.GetArrayLength());
        }
        catch (DevicePostureTransportException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is JsonException or InvalidOperationException or
                FormatException or OverflowException)
        {
            throw ContractFailure("posture_submit_response_invalid", exception);
        }
    }

    private static JsonDocument StrictDocument(ReadOnlyMemory<byte> encoded)
    {
        var document = JsonDocument.Parse(
            encoded,
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16,
            });
        ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
            document.RootElement);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            throw ContractFailure("posture_response_invalid");
        }

        return document;
    }

    private static void RequireLimitations(JsonElement root)
    {
        var limitations = RequiredObject(root, "limitations");
        RequireFields(limitations, LimitationsFields);
        foreach (var name in LimitationsFields)
        {
            if (limitations.GetProperty(name).ValueKind != JsonValueKind.False)
            {
                throw ContractFailure("posture_assurance_claim_invalid");
            }
        }
    }

    private static void RequireFields(
        JsonElement element,
        IReadOnlySet<string> expected)
    {
        if (element.ValueKind != JsonValueKind.Object ||
            !element.EnumerateObject()
                .Select(property => property.Name)
                .ToHashSet(StringComparer.Ordinal)
                .SetEquals(expected))
        {
            throw ContractFailure("posture_response_shape_invalid");
        }
    }

    private static JsonElement RequiredObject(JsonElement root, string name)
    {
        var value = root.GetProperty(name);
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw ContractFailure("posture_response_shape_invalid");
        }

        return value;
    }

    private static Guid RequiredGuid(JsonElement root, string name) =>
        root.GetProperty(name).ValueKind == JsonValueKind.String &&
        Guid.TryParseExact(root.GetProperty(name).GetString(), "D", out var value) &&
        value != Guid.Empty
            ? value
            : throw ContractFailure("posture_response_identifier_invalid");

    private static long RequiredInt64(
        JsonElement root,
        string name,
        long minimum)
    {
        var property = root.GetProperty(name);
        if (property.ValueKind != JsonValueKind.Number ||
            !property.TryGetInt64(out var value) ||
            value < minimum ||
            value > 9_007_199_254_740_991)
        {
            throw ContractFailure("posture_response_generation_invalid");
        }

        return value;
    }

    private static string RequiredEnum(
        JsonElement root,
        string name,
        params string[] allowed)
    {
        var property = root.GetProperty(name);
        var value = property.ValueKind == JsonValueKind.String
            ? property.GetString()
            : null;
        return value is not null && allowed.Contains(value, StringComparer.Ordinal)
            ? value
            : throw ContractFailure("posture_response_value_invalid");
    }

    private static string? NullableString(JsonElement root, string name)
    {
        var property = root.GetProperty(name);
        return property.ValueKind switch
        {
            JsonValueKind.Null => null,
            JsonValueKind.String => property.GetString(),
            _ => throw ContractFailure("posture_response_value_invalid"),
        };
    }

    private static DateTimeOffset? NullableTimestamp(
        JsonElement root,
        string name)
    {
        var property = root.GetProperty(name);
        if (property.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return property.ValueKind == JsonValueKind.String &&
               property.TryGetDateTimeOffset(out var value)
            ? value
            : throw ContractFailure("posture_response_time_invalid");
    }

    private static DevicePostureTransportException ContractFailure(
        string safeCode,
        Exception? exception = null) =>
        new(safeCode, DevicePostureTransportFailureKind.Contract, exception);
}

internal static class DevicePostureContract
{
    private static readonly Regex Sha256 = new(
        "^[a-f0-9]{64}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Nonce = new(
        "^[A-Za-z0-9_-]{43}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex SafeText = new(
        "^[A-Za-z0-9.+_ -]{1,64}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static JsonSerializerOptions JsonOptions { get; } = new(
        JsonSerializerDefaults.Web)
    {
        MaxDepth = 16,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static void ValidateCheckIn(
        DevicePostureCheckIn checkIn,
        Guid expectedDeviceId)
    {
        ArgumentNullException.ThrowIfNull(checkIn);
        ArgumentNullException.ThrowIfNull(checkIn.Measurements);
        var measurement = checkIn.Measurements;
        if (expectedDeviceId == Guid.Empty || checkIn.DeviceId != expectedDeviceId ||
            checkIn.Generation is < 1 or > 9_007_199_254_740_991 ||
            !Nonce.IsMatch(checkIn.Nonce ?? string.Empty) ||
            !Sha256.IsMatch(checkIn.CertificateThumbprintSha256 ?? string.Empty) ||
            !Sha256.IsMatch(measurement.InstallationBindingSha256 ?? string.Empty) ||
            !NullableSha256(measurement.HardwareIdentityHmacSha256) ||
            !NullableSha256(measurement.TpmEkPublicSha256) ||
            !NullableSha256(measurement.NetworkIdentityHmacSha256) ||
            measurement.OperatingSystem is null ||
            !string.Equals(
                measurement.OperatingSystem.Family,
                "windows",
                StringComparison.Ordinal) ||
            !SafeText.IsMatch(measurement.OperatingSystem.Version ?? string.Empty) ||
            !SafeText.IsMatch(measurement.OperatingSystem.Build ?? string.Empty) ||
            measurement.OperatingSystem.Architecture is not ("x64" or "arm64") ||
            measurement.Client is null ||
            !SafeText.IsMatch(measurement.Client.Version ?? string.Empty) ||
            !Sha256.IsMatch(measurement.Client.ExecutableSha256 ?? string.Empty) ||
            measurement.Wfp is null ||
            !Sha256.IsMatch(measurement.Wfp.PolicySha256 ?? string.Empty) ||
            measurement.ProtectedDns is null ||
            !Sha256.IsMatch(measurement.ProtectedDns.PolicySha256 ?? string.Empty))
        {
            throw new SecurityException(
                "The bounded device posture report is invalid.");
        }
    }

    public static string CreateNonce()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    public static string Sha256Hex(string value) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    public static string NonceSha256(string nonce) => Sha256Hex(nonce);

    private static bool NullableSha256(string? value) =>
        value is null || Sha256.IsMatch(value);
}

internal interface IDevicePostureCollector
{
    Task<DevicePostureCheckIn> CollectAsync(
        long generation,
        string nonce,
        DateTimeOffset observedAt,
        CancellationToken cancellationToken);
}

internal sealed class ProtectedDnsRuntimeState
{
    private int _enforced;

    public bool IsEnforced => Volatile.Read(ref _enforced) != 0;

    public void Publish(bool enforced) =>
        Interlocked.Exchange(ref _enforced, enforced ? 1 : 0);
}

internal sealed class WindowsDevicePostureCollector : IDevicePostureCollector
{
    private const long MaximumExecutableBytes = 512L * 1024 * 1024;
    private readonly Guid _deviceId;
    private readonly string _bindingManifestPath;
    private readonly IMachineTunnelCertificateSource _certificateSource;
    private readonly FailClosedNetworkPolicy _networkPolicy;
    private readonly WfpProtectionState _wfpState;
    private readonly IServiceTunnelController _tunnel;
    private readonly ProtectedDnsRuntimeState _protectedDnsState;
    private readonly WindowsProtectedDnsConfiguration _protectedDnsConfiguration;
    private readonly string _clientExecutablePath;
    private readonly string _clientVersion;
    private readonly string _wfpPolicySha256;
    private readonly string _protectedDnsPolicySha256;
    private readonly IDeviceFingerprintProvider _fingerprintProvider;
    private readonly TimeProvider _timeProvider;

    public WindowsDevicePostureCollector(
        Guid deviceId,
        string bindingManifestPath,
        IMachineTunnelCertificateSource certificateSource,
        FailClosedNetworkPolicy networkPolicy,
        WfpProtectionState wfpState,
        IServiceTunnelController tunnel,
        ProtectedDnsRuntimeState protectedDnsState,
        WindowsProtectedDnsConfiguration protectedDnsConfiguration,
        IReadOnlyList<ExecutableInventoryEntry> executableInventory,
        IDeviceFingerprintProvider fingerprintProvider,
        TimeProvider? timeProvider = null)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required.",
                nameof(deviceId));
        }

        _deviceId = deviceId;
        _bindingManifestPath = Path.GetFullPath(
            bindingManifestPath ??
            throw new ArgumentNullException(nameof(bindingManifestPath)));
        _certificateSource = certificateSource ??
            throw new ArgumentNullException(nameof(certificateSource));
        _networkPolicy = networkPolicy ??
            throw new ArgumentNullException(nameof(networkPolicy));
        _wfpState = wfpState ?? throw new ArgumentNullException(nameof(wfpState));
        _tunnel = tunnel ?? throw new ArgumentNullException(nameof(tunnel));
        _protectedDnsState = protectedDnsState ??
            throw new ArgumentNullException(nameof(protectedDnsState));
        _protectedDnsConfiguration = protectedDnsConfiguration ??
            throw new ArgumentNullException(nameof(protectedDnsConfiguration));
        _fingerprintProvider = fingerprintProvider ??
            throw new ArgumentNullException(nameof(fingerprintProvider));
        ArgumentNullException.ThrowIfNull(executableInventory);
        var clientEntries = executableInventory
            .Where(entry => entry.Role == KillSwitchApplicationRole.ClientService)
            .ToArray();
        if (clientEntries.Length != 1)
        {
            throw new SecurityException(
                "The commissioned client executable inventory is invalid.");
        }

        _clientExecutablePath = Path.GetFullPath(clientEntries[0].ExecutablePath);
        _clientVersion = BoundedClientVersion();
        _wfpPolicySha256 = HashNetworkPolicy(_networkPolicy);
        _protectedDnsPolicySha256 = HashProtectedDnsPolicy(
            _protectedDnsConfiguration);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<DevicePostureCheckIn> CollectAsync(
        long generation,
        string nonce,
        DateTimeOffset observedAt,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Windows posture collection requires Windows.");
        }

        var manifest = DeviceInstallationBindingVerifier.Load(
            _bindingManifestPath);
        if (manifest.DeviceId != _deviceId)
        {
            throw new SecurityException(
                "The device installation binding belongs to another device.");
        }

        using var certificate = await _certificateSource.SelectAsync(
                _deviceId,
                cancellationToken)
            .ConfigureAwait(false);
        var proven = MachineTunnelCertificateValidator.Validate(
            certificate,
            _timeProvider.GetUtcNow());
        var wfp = _wfpState.Read();
        var fingerprints = _fingerprintProvider.Collect();
        var osVersion = Environment.OSVersion.Version;
        var architecture = RuntimeInformation.OSArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            _ => throw new SecurityException(
                "The Windows architecture is outside the commissioned posture contract."),
        };
        var measurements = new DevicePostureMeasurements(
            manifest.DigestSha256.ToLowerInvariant(),
            fingerprints.HardwareIdentityHmacSha256,
            TpmPresent:
                certificate.KeyDescriptor.IsHardwareBacked &&
                string.Equals(
                    certificate.KeyDescriptor.Provider,
                    DeviceKeyRequirements.TpmProvider,
                    StringComparison.Ordinal),
            // The demo validates that the mTLS private key is TPM/CNG-backed,
            // but it does not collect or verify a live TPM quote or raw EK.
            TpmEkPublicSha256: null,
            SecureBootEnabled: ReadSecureBootEnabled(),
            new DevicePostureOperatingSystem(
                "windows",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{osVersion.Major}.{osVersion.Minor}"),
                osVersion.Revision >= 0
                    ? string.Create(
                        CultureInfo.InvariantCulture,
                        $"{osVersion.Build}.{osVersion.Revision}")
                    : osVersion.Build.ToString(CultureInfo.InvariantCulture),
                architecture),
            new DevicePostureClientExecutable(
                _clientVersion,
                HashExecutable(_clientExecutablePath)),
            new DevicePostureControlState(
                wfp.IsActive &&
                wfp.ObservedPolicyGenerations.Contains(
                    wfp.ConfiguredPolicyGeneration),
                _wfpPolicySha256),
            new DevicePostureControlState(
                wfp.IsActive &&
                (_tunnel.State != ClientConnectionState.Connected ||
                 _protectedDnsState.IsEnforced),
                _protectedDnsPolicySha256),
            fingerprints.NetworkIdentityHmacSha256);
        var result = new DevicePostureCheckIn(
            _deviceId,
            generation,
            nonce,
            observedAt,
            proven.CertificateThumbprintSha256.ToLowerInvariant(),
            measurements);
        DevicePostureContract.ValidateCheckIn(result, _deviceId);
        return result;
    }

    private static bool ReadSecureBootEnabled()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                writable: false);
            return key?.GetValue("UEFISecureBootEnabled") is int value &&
                   value == 1;
        }
        catch (Exception exception) when (
            exception is SecurityException or UnauthorizedAccessException or
                IOException)
        {
            return false;
        }
    }

    private static string HashExecutable(string path)
    {
        var information = new FileInfo(path);
        if (!information.Exists ||
            information.Length is <= 0 or > MaximumExecutableBytes ||
            (information.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new SecurityException(
                "The client executable is unsafe for posture hashing.");
        }

        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.SequentialScan);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    private static string BoundedClientVersion()
    {
        var value = typeof(Program).Assembly.GetName().Version?.ToString(3) ??
            "1.0.0";
        var normalized = value.Split('+', 2, StringSplitOptions.None)[0];
        return Regex.IsMatch(
            normalized,
            "^[A-Za-z0-9.+_-]{1,64}$",
            RegexOptions.CultureInvariant)
            ? normalized
            : "1.0.0";
    }

    private static string HashNetworkPolicy(FailClosedNetworkPolicy policy) =>
        Convert.ToHexStringLower(
            SHA256.HashData(
                JsonSerializer.SerializeToUtf8Bytes(
                    new
                    {
                        policy_generation = policy.PolicyGeneration,
                        tunnel_gateway_endpoints = policy.TunnelGatewayEndpoints
                            .Select(endpoint => new
                            {
                                gateway_id = endpoint.GatewayId,
                                address = endpoint.Address,
                                port = endpoint.Port,
                                protocol = endpoint.Protocol.ToString(),
                            }),
                        control_endpoints = policy.ControlEndpoints
                            .Select(endpoint => new
                            {
                                role = endpoint.Role.ToString(),
                                address = endpoint.Address,
                                port = endpoint.Port,
                            }),
                        bootstrap_dns_endpoints = policy.BootstrapDnsEndpoints
                            .Select(endpoint => endpoint.Address),
                        application_paths = policy.ApplicationPaths
                            .Select(application => new
                            {
                                role = application.Role.ToString(),
                                executable_path = application.ExecutablePath,
                            }),
                        protected_networks = policy.ProtectedNetworks,
                        tunnel_interface_index = policy.TunnelInterfaceIndex,
                        protected_resolver_established =
                            policy.ProtectedResolverEstablished,
                        protected_dns_servers = policy.ProtectedDnsServers,
                    },
                    DevicePostureContract.JsonOptions)));

    private static string HashProtectedDnsPolicy(
        WindowsProtectedDnsConfiguration configuration) =>
        Convert.ToHexStringLower(
            SHA256.HashData(
                JsonSerializer.SerializeToUtf8Bytes(
                    new
                    {
                        interface_alias = configuration.InterfaceAlias,
                        protected_dns_servers =
                            configuration.ProtectedDnsServers,
                    },
                    DevicePostureContract.JsonOptions)));
}

internal sealed record DevicePostureDurableState(
    [property: JsonPropertyName("schema_version")] int SchemaVersion,
    [property: JsonPropertyName("device_id")] Guid DeviceId,
    [property: JsonPropertyName("created_at")] DateTimeOffset CreatedAt,
    [property: JsonPropertyName("last_accepted_generation")]
    long LastAcceptedGeneration,
    [property: JsonPropertyName("last_accepted_at")]
    DateTimeOffset? LastAcceptedAt,
    [property: JsonPropertyName("pending")]
    DevicePostureCheckIn? Pending,
    [property: JsonPropertyName("blocked_code")] string? BlockedCode);

internal interface IDevicePostureStateStore
{
    DevicePostureDurableState? Load(Guid expectedDeviceId);

    void Save(DevicePostureDurableState state);
}

internal sealed class InMemoryDevicePostureStateStore :
    IDevicePostureStateStore
{
    private DevicePostureDurableState? _state;

    public DevicePostureDurableState? Load(Guid expectedDeviceId)
    {
        if (_state is not null && _state.DeviceId != expectedDeviceId)
        {
            throw new SecurityException(
                "The posture state belongs to another device.");
        }

        return _state;
    }

    public void Save(DevicePostureDurableState state) =>
        _state = state ?? throw new ArgumentNullException(nameof(state));
}

internal sealed class LocalMachineDevicePostureStateStore :
    IDevicePostureStateStore
{
    private const int MaximumFileBytes = 128 * 1024;
    private readonly string _path;

    public LocalMachineDevicePostureStateStore(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path) ||
            !string.Equals(Path.GetExtension(path), ".bin", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "A fully qualified local posture-state path is required.",
                nameof(path));
        }

        _path = Path.GetFullPath(path);
        var root = Path.GetPathRoot(_path);
        if (_path.StartsWith(@"\\", StringComparison.Ordinal) ||
            root is null || root.Length != 3 ||
            _path.AsSpan(2).Contains(Path.VolumeSeparatorChar))
        {
            throw new ArgumentException(
                "The posture-state path must use a local volume.",
                nameof(path));
        }
    }

    public static string DefaultPath(Guid deviceId) =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            $"device-posture-{deviceId:N}.bin");

    public DevicePostureDurableState? Load(Guid expectedDeviceId)
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        var information = new FileInfo(_path);
        if ((information.Attributes &
             (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 ||
            information.Length is <= 0 or > MaximumFileBytes)
        {
            throw new SecurityException(
                "The protected posture state is invalid.");
        }

        var protectedBytes = File.ReadAllBytes(_path);
        byte[]? plaintext = null;
        try
        {
            plaintext = LocalMachineDataProtection.Unprotect(protectedBytes);
            using var document = JsonDocument.Parse(
                plaintext,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = DevicePostureContract.JsonOptions.MaxDepth,
                });
            ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
                document.RootElement);
            var state = JsonSerializer.Deserialize<DevicePostureDurableState>(
                plaintext,
                DevicePostureContract.JsonOptions) ??
                throw new SecurityException(
                    "The protected posture state is empty.");
            Validate(state, expectedDeviceId);
            return state;
        }
        catch (JsonException exception)
        {
            throw new SecurityException(
                "The protected posture state is invalid.",
                exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    public void Save(DevicePostureDurableState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        Validate(state, state.DeviceId);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(
            state,
            DevicePostureContract.JsonOptions);
        byte[]? protectedBytes = null;
        try
        {
            protectedBytes = LocalMachineDataProtection.Protect(plaintext);
            if (protectedBytes.Length > MaximumFileBytes)
            {
                throw new SecurityException(
                    "The protected posture state exceeded its size bound.");
            }

            WriteAtomically(protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (protectedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(protectedBytes);
            }
        }
    }

    private static void Validate(
        DevicePostureDurableState state,
        Guid expectedDeviceId)
    {
        if (state.SchemaVersion != 1 ||
            state.DeviceId == Guid.Empty ||
            state.DeviceId != expectedDeviceId ||
            state.LastAcceptedGeneration is < 0 or > 9_007_199_254_740_991 ||
            (state.LastAcceptedGeneration == 0) !=
                (state.LastAcceptedAt is null) ||
            (state.Pending is not null &&
             state.Pending.Generation != state.LastAcceptedGeneration + 1) ||
            (state.Pending is not null && state.BlockedCode is not null) ||
            (state.BlockedCode is not null &&
             !Regex.IsMatch(
                 state.BlockedCode,
                 "^[a-z][a-z0-9_]{2,95}$",
                 RegexOptions.CultureInvariant)))
        {
            throw new SecurityException(
                "The protected posture state violates its generation contract.");
        }

        if (state.Pending is not null)
        {
            DevicePostureContract.ValidateCheckIn(
                state.Pending,
                expectedDeviceId);
        }
    }

    private void WriteAtomically(byte[] protectedBytes)
    {
        var directory = Path.GetDirectoryName(_path) ??
            throw new SecurityException(
                "The posture-state directory is invalid.");
        Directory.CreateDirectory(directory);
        var directoryInformation = new DirectoryInfo(directory);
        if ((directoryInformation.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new SecurityException(
                "The posture-state directory is unsafe.");
        }

        var directorySecurity = new DirectorySecurity();
        directorySecurity.SetSecurityDescriptorSddlForm(
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        FileSystemAclExtensions.SetAccessControl(
            directoryInformation,
            directorySecurity);
        if (File.Exists(_path) &&
            (File.GetAttributes(_path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new SecurityException(
                "The posture-state file is unsafe.");
        }

        var temporaryPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var fileSecurity = new FileSecurity();
            fileSecurity.SetSecurityDescriptorSddlForm(
                "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
            var information = new FileInfo(temporaryPath);
            using (var stream = information.Create(
                       FileMode.CreateNew,
                       FileSystemRights.Read |
                       FileSystemRights.Write |
                       FileSystemRights.Delete |
                       FileSystemRights.ReadPermissions |
                       FileSystemRights.ChangePermissions,
                       FileShare.None,
                       4096,
                       FileOptions.WriteThrough,
                       fileSecurity))
            {
                stream.Write(protectedBytes);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, _path, overwrite: true);
            File.SetAttributes(_path, FileAttributes.Hidden);
        }
        finally
        {
            try
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException)
            {
                // The restricted temporary file contains only DPAPI ciphertext.
            }
        }
    }
}

internal sealed record DevicePostureRuntimeSnapshot(
    string State,
    long LastAcceptedGeneration,
    DateTimeOffset? LastAcceptedAt,
    long? PendingGeneration,
    string? LastFailureCode,
    string? LastAssessment,
    string? LastServerAction,
    bool RemoteAttestationVerified,
    bool RawIdentifiersUploaded);

internal sealed class DevicePostureRuntimeState
{
    internal static readonly TimeSpan MaximumApplicationAccessAge =
        TimeSpan.FromMinutes(15);
    private DevicePostureRuntimeSnapshot _snapshot = new(
        "starting",
        0,
        null,
        null,
        null,
        null,
        null,
        RemoteAttestationVerified: false,
        RawIdentifiersUploaded: false);

    public DevicePostureRuntimeSnapshot Read() =>
        Volatile.Read(ref _snapshot);

    public bool IsApplicationAccessCurrent(DateTimeOffset evaluatedAt)
    {
        var snapshot = Read();
        if (snapshot.LastAcceptedGeneration <= 0 ||
            snapshot.LastAcceptedAt is null ||
            evaluatedAt < snapshot.LastAcceptedAt.Value ||
            evaluatedAt - snapshot.LastAcceptedAt.Value >=
                MaximumApplicationAccessAge)
        {
            return false;
        }

        // A pending retry or short broker transport degradation may continue
        // to use the most recent accepted report until its exact age boundary.
        // Startup/reconciliation and all contained states fail closed.
        return snapshot.State is
            "healthy" or "review" or "reconciled" or "pending" or "degraded";
    }

    public void Publish(DevicePostureRuntimeSnapshot snapshot) =>
        Volatile.Write(
            ref _snapshot,
            snapshot ?? throw new ArgumentNullException(nameof(snapshot)));
}

internal interface IDevicePostureContainment
{
    Task ContainAsync(string safeCode, CancellationToken cancellationToken);
}

internal sealed class ClientDevicePostureContainment :
    IDevicePostureContainment,
    IDisposable
{
    private readonly IInteractiveOidcSessionController _authentication;
    private readonly IServiceTunnelController _tunnel;
    private readonly ClientSafetyOperationGate _operationGate;
    private readonly IServiceEventSink _events;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _contained;

    public ClientDevicePostureContainment(
        IInteractiveOidcSessionController authentication,
        IServiceTunnelController tunnel,
        ClientSafetyOperationGate operationGate,
        IServiceEventSink events)
    {
        _authentication = authentication ??
            throw new ArgumentNullException(nameof(authentication));
        _tunnel = tunnel ?? throw new ArgumentNullException(nameof(tunnel));
        _operationGate = operationGate ??
            throw new ArgumentNullException(nameof(operationGate));
        _events = events ?? throw new ArgumentNullException(nameof(events));
    }

    public async Task ContainAsync(
        string safeCode,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(safeCode);
        if (Interlocked.Exchange(ref _contained, 1) != 0)
        {
            return;
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _events.Write($"device_posture_fail_closed_{safeCode}");
            if (_tunnel is IServiceTunnelRecoveryController recovery)
            {
                recovery.InvalidateRecovery();
            }

            _operationGate.InvalidateActiveOperations();
            Task invalidation;
            try
            {
                invalidation = _authentication.InvalidateAllAsync(
                    InteractiveSessionInvalidationReason.DevicePostureRejected,
                    CancellationToken.None);
            }
            catch (Exception exception) when (IsContainedFailure(exception))
            {
                invalidation = Task.CompletedTask;
                _events.WriteFailure(
                    "device_posture_session_invalidation_failed_protected");
            }

            await _operationGate.EnterAsync(CancellationToken.None)
                .ConfigureAwait(false);
            try
            {
                try
                {
                    await _tunnel.DisconnectAsync(CancellationToken.None)
                        .ConfigureAwait(false);
                }
                catch (Exception exception) when (IsContainedFailure(exception))
                {
                    // Persistent WFP filters remain active if driver teardown
                    // fails; never remove the kill switch in this path.
                    _events.WriteFailure(
                        "device_posture_tunnel_shutdown_failed_protected");
                }
            }
            finally
            {
                _operationGate.Exit();
            }

            try
            {
                await invalidation.ConfigureAwait(false);
            }
            catch (Exception exception) when (IsContainedFailure(exception))
            {
                _events.WriteFailure(
                    "device_posture_server_revocation_deferred");
            }

            _events.Write("device_posture_admin_review_required");
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _gate.Dispose();
        GC.SuppressFinalize(this);
    }

    private static bool IsContainedFailure(Exception exception) =>
        exception is InvalidOperationException or SecurityException or
            UnauthorizedAccessException or IOException or Win32Exception or
            CryptographicException;
}

internal sealed class DevicePostureReporter : IDisposable
{
    private static readonly TimeSpan DefaultMaximumTelemetrySilence =
        TimeSpan.FromMinutes(15);
    private readonly Guid _deviceId;
    private readonly IDevicePostureTransport _transport;
    private readonly IDevicePostureCollector _collector;
    private readonly IDevicePostureStateStore _store;
    private readonly IDevicePostureContainment _containment;
    private readonly DevicePostureRuntimeState _runtimeState;
    private readonly IServiceEventSink _events;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _maximumTelemetrySilence;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DevicePostureDurableState? _state;

    public DevicePostureReporter(
        Guid deviceId,
        IDevicePostureTransport transport,
        IDevicePostureCollector collector,
        IDevicePostureStateStore store,
        IDevicePostureContainment containment,
        DevicePostureRuntimeState runtimeState,
        IServiceEventSink events,
        TimeProvider? timeProvider = null,
        TimeSpan? maximumTelemetrySilence = null)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required.",
                nameof(deviceId));
        }

        _deviceId = deviceId;
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _collector = collector ?? throw new ArgumentNullException(nameof(collector));
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _containment = containment ??
            throw new ArgumentNullException(nameof(containment));
        _runtimeState = runtimeState ??
            throw new ArgumentNullException(nameof(runtimeState));
        _events = events ?? throw new ArgumentNullException(nameof(events));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _maximumTelemetrySilence =
            maximumTelemetrySilence ?? DefaultMaximumTelemetrySilence;
        if (_maximumTelemetrySilence < TimeSpan.FromMinutes(2) ||
            _maximumTelemetrySilence > TimeSpan.FromHours(1))
        {
            throw new ArgumentOutOfRangeException(nameof(maximumTelemetrySilence));
        }
    }

    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            try
            {
                EnsureLoaded();
                if (_state!.BlockedCode is not null)
                {
                    await ContainAndPublishAsync(
                            _state.BlockedCode,
                            cancellationToken)
                        .ConfigureAwait(false);
                    return;
                }

                var cursor = await _transport.GetCursorAsync(cancellationToken)
                    .ConfigureAwait(false);
                await ProcessCursorAsync(cursor, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (DevicePostureTransportException exception)
            {
                await HandleTransportFailureAsync(exception, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception exception) when (
                exception is SecurityException or CryptographicException or
                    UnauthorizedAccessException or IOException or
                    InvalidOperationException or PlatformNotSupportedException)
            {
                await BlockAsync(
                        "posture_local_evidence_invalid",
                        cancellationToken)
                    .ConfigureAwait(false);
                _events.WriteFailure("device_posture_local_evidence_invalid");
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private void EnsureLoaded()
    {
        if (_state is not null)
        {
            return;
        }

        _state = _store.Load(_deviceId) ?? new DevicePostureDurableState(
            1,
            _deviceId,
            _timeProvider.GetUtcNow(),
            0,
            null,
            null,
            null);
        _store.Save(_state);
        Publish("synchronizing", null, null, null);
    }

    private async Task ProcessCursorAsync(
        DevicePostureServerCursor cursor,
        CancellationToken cancellationToken)
    {
        if (cursor.DeviceId != _deviceId ||
            cursor.NextGeneration != cursor.LastGeneration + 1)
        {
            await BlockAsync(
                    "posture_cursor_binding_invalid",
                    cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        if (string.Equals(
                cursor.DeviceStatus,
                "quarantined",
                StringComparison.Ordinal))
        {
            await _containment.ContainAsync(
                    "server_quarantine",
                    cancellationToken)
                .ConfigureAwait(false);
        }

        if (_state!.Pending is not null)
        {
            await ReconcileOrSubmitPendingAsync(cursor, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        if (cursor.LastGeneration < _state.LastAcceptedGeneration)
        {
            await BlockAsync(
                    "posture_server_generation_rollback",
                    cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        if (cursor.LastGeneration > _state.LastAcceptedGeneration)
        {
            _state = _state with
            {
                LastAcceptedGeneration = cursor.LastGeneration,
                LastAcceptedAt = cursor.LastReceivedAt ??
                    _timeProvider.GetUtcNow(),
            };
            _store.Save(_state);
            _events.Write("device_posture_generation_synchronized");
        }

        var nonce = DevicePostureContract.CreateNonce();
        var checkIn = await _collector.CollectAsync(
                cursor.NextGeneration,
                nonce,
                _timeProvider.GetUtcNow(),
                cancellationToken)
            .ConfigureAwait(false);
        DevicePostureContract.ValidateCheckIn(checkIn, _deviceId);
        _state = _state with { Pending = checkIn };
        // Persist the exact nonce, generation, observation, and safe hashes
        // before any bytes are sent. A timeout retries this same report.
        _store.Save(_state);
        Publish("pending", null, null, null);
        await SubmitPendingAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task ReconcileOrSubmitPendingAsync(
        DevicePostureServerCursor cursor,
        CancellationToken cancellationToken)
    {
        var pending = _state!.Pending!;
        if (cursor.LastGeneration == pending.Generation)
        {
            var pendingNonceSha256 =
                DevicePostureContract.NonceSha256(pending.Nonce);
            if (!CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(pendingNonceSha256),
                    Convert.FromHexString(cursor.LastNonceSha256 ?? string.Empty)))
            {
                await BlockAsync(
                        "posture_replay_nonce_conflict",
                        cancellationToken)
                    .ConfigureAwait(false);
                return;
            }

            AcceptPending(
                "reconciled",
                lastAssessment: null,
                lastServerAction: "response_lost_reconciled");
            _events.Write("device_posture_response_loss_reconciled");
            return;
        }

        if (cursor.LastGeneration != pending.Generation - 1 ||
            cursor.NextGeneration != pending.Generation)
        {
            await BlockAsync(
                    "posture_replay_generation_conflict",
                    cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        await SubmitPendingAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task SubmitPendingAsync(CancellationToken cancellationToken)
    {
        var pending = _state?.Pending ??
            throw new InvalidOperationException(
                "No posture report is pending.");
        try
        {
            var result = await _transport.SubmitAsync(pending, cancellationToken)
                .ConfigureAwait(false);
            AcceptPending(
                result.Assessment == "healthy" ? "healthy" : "review",
                result.Assessment,
                result.Action);
            _events.Write(
                result.Assessment == "healthy"
                    ? "device_posture_check_in_accepted"
                    : "device_posture_admin_review_required");
            if (result.DeviceStatus == "quarantined" ||
                result.Action is
                    "quarantined_and_active_tunnels_terminated" or
                    "quarantine_retained")
            {
                await _containment.ContainAsync(
                        "server_quarantine",
                        cancellationToken)
                    .ConfigureAwait(false);
                Publish(
                    "contained",
                    null,
                    result.Assessment,
                    result.Action);
            }
        }
        catch (DevicePostureTransportException exception) when (
            exception.Kind == DevicePostureTransportFailureKind.Replay)
        {
            // A 409 may mean the POST was committed and only its response was
            // lost. Re-read the mTLS-bound cursor before deciding containment.
            var cursor = await _transport.GetCursorAsync(cancellationToken)
                .ConfigureAwait(false);
            await ReconcileOrSubmitReplayAsync(cursor, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async Task ReconcileOrSubmitReplayAsync(
        DevicePostureServerCursor cursor,
        CancellationToken cancellationToken)
    {
        var pending = _state?.Pending ??
            throw new InvalidOperationException(
                "No posture report is pending.");
        var exact = cursor.LastGeneration == pending.Generation &&
            cursor.LastNonceSha256 is not null &&
            CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(
                    DevicePostureContract.NonceSha256(pending.Nonce)),
                Convert.FromHexString(cursor.LastNonceSha256));
        if (exact)
        {
            AcceptPending(
                "reconciled",
                lastAssessment: null,
                lastServerAction: "replay_response_reconciled");
            _events.Write("device_posture_replay_reconciled");
            return;
        }

        await BlockAsync(
                "posture_replay_conflict",
                cancellationToken)
            .ConfigureAwait(false);
    }

    private void AcceptPending(
        string runtimeState,
        string? lastAssessment,
        string? lastServerAction)
    {
        var pending = _state?.Pending ??
            throw new InvalidOperationException(
                "No posture report is pending.");
        _state = _state with
        {
            LastAcceptedGeneration = pending.Generation,
            LastAcceptedAt = _timeProvider.GetUtcNow(),
            Pending = null,
        };
        _store.Save(_state);
        Publish(runtimeState, null, lastAssessment, lastServerAction);
    }

    private async Task HandleTransportFailureAsync(
        DevicePostureTransportException exception,
        CancellationToken cancellationToken)
    {
        _events.WriteFailure(exception.SafeCode);
        if (exception.Kind is DevicePostureTransportFailureKind.Security or
            DevicePostureTransportFailureKind.Contract)
        {
            await BlockAsync(
                    BoundedFailureCode(exception.SafeCode),
                    cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        if (exception.Kind == DevicePostureTransportFailureKind.Replay)
        {
            await BlockAsync(
                    "posture_replay_unreconciled",
                    cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        Publish("degraded", exception.SafeCode, null, null);
        var state = _state;
        var lastContact = state?.LastAcceptedAt ?? state?.CreatedAt;
        if (lastContact.HasValue &&
            _timeProvider.GetUtcNow() - lastContact.Value >=
                _maximumTelemetrySilence)
        {
            await BlockAsync(
                    "posture_telemetry_silence_exceeded",
                    cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async Task BlockAsync(
        string safeCode,
        CancellationToken cancellationToken)
    {
        var bounded = BoundedFailureCode(safeCode);
        if (_state is not null)
        {
            _state = _state with
            {
                Pending = null,
                BlockedCode = bounded,
            };
            try
            {
                _store.Save(_state);
            }
            catch (Exception exception) when (
                exception is SecurityException or CryptographicException or
                    UnauthorizedAccessException or IOException or
                    InvalidOperationException or PlatformNotSupportedException)
            {
                // Persistence failure must never prevent local containment.
                // A later restart will encounter the same invalid/missing
                // state and fail closed again.
                _events.WriteFailure(
                    "device_posture_block_state_persistence_failed");
            }
        }

        await ContainAndPublishAsync(bounded, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task ContainAndPublishAsync(
        string safeCode,
        CancellationToken cancellationToken)
    {
        await _containment.ContainAsync(safeCode, cancellationToken)
            .ConfigureAwait(false);
        Publish("blocked", safeCode, null, null);
    }

    private void Publish(
        string state,
        string? failureCode,
        string? lastAssessment,
        string? lastServerAction)
    {
        _runtimeState.Publish(
            new DevicePostureRuntimeSnapshot(
                state,
                _state?.LastAcceptedGeneration ?? 0,
                _state?.LastAcceptedAt,
                _state?.Pending?.Generation,
                failureCode,
                lastAssessment,
                lastServerAction,
                RemoteAttestationVerified: false,
                RawIdentifiersUploaded: false));
    }

    private static string BoundedFailureCode(string safeCode)
    {
        var normalized = safeCode.ToLowerInvariant();
        return Regex.IsMatch(
            normalized,
            "^[a-z][a-z0-9_]{2,95}$",
            RegexOptions.CultureInvariant)
            ? normalized
            : "posture_security_failure";
    }

    public void Dispose()
    {
        _gate.Dispose();
        GC.SuppressFinalize(this);
    }
}

internal sealed class DevicePostureHostedService : BackgroundService
{
    private static readonly TimeSpan DefaultInterval = TimeSpan.FromMinutes(5);
    private readonly DevicePostureReporter _reporter;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _interval;

    public DevicePostureHostedService(
        DevicePostureReporter reporter,
        TimeProvider? timeProvider = null,
        TimeSpan? interval = null)
    {
        _reporter = reporter ?? throw new ArgumentNullException(nameof(reporter));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _interval = interval ?? DefaultInterval;
        if (_interval < TimeSpan.FromMinutes(1) ||
            _interval > TimeSpan.FromMinutes(10))
        {
            throw new ArgumentOutOfRangeException(nameof(interval));
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await _reporter.RunOnceAsync(stoppingToken).ConfigureAwait(false);
            await Task.Delay(_interval, _timeProvider, stoppingToken)
                .ConfigureAwait(false);
        }
    }
}
