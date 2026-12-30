using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Platform.Windows.Broker;

internal sealed class TunnelClientNonce
{
    private const int MinimumBytes = 32;
    private const int MaximumBytes = 128;

    public TunnelClientNonce(string value)
    {
        var decoded = StrictJson.Base64UrlDecode(value, MaximumBytes, "tunnel client nonce");
        if (decoded.Length is < MinimumBytes or > MaximumBytes)
        {
            throw new ArgumentException(
                "The tunnel client nonce must contain 32 to 128 random bytes.",
                nameof(value));
        }

        Value = value;
    }

    public string Value { get; }

    public static TunnelClientNonce Create() =>
        new(StrictJson.Base64UrlEncode(RandomNumberGenerator.GetBytes(MinimumBytes)));

    public override string ToString() => "TunnelClientNonce { <redacted> }";
}

internal sealed record TunnelAssertionRequest(
    Guid ApplicationId,
    Guid TunnelInstanceId,
    TunnelClientNonce ClientNonce,
    string GatewayId)
{
    private static readonly Regex GatewayPattern =
        new("^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$", RegexOptions.CultureInvariant);

    public void Validate()
    {
        if (ApplicationId == Guid.Empty ||
            TunnelInstanceId == Guid.Empty ||
            ClientNonce is null ||
            !GatewayPattern.IsMatch(GatewayId))
        {
            throw new ArgumentException(
                "A tunnel assertion request requires application and instance UUIDs, nonce, and valid gateway ID.");
        }
    }

    public override string ToString() =>
        $"TunnelAssertionRequest {{ ApplicationId = {ApplicationId}, TunnelInstanceId = {TunnelInstanceId}, GatewayId = {GatewayId}, <nonce-redacted> }}";
}

/// <summary>
/// Ephemeral authentication for the repository's current server contract:
/// st_session cookie plus its bound CSRF value and exact public origin.
/// A future server-side OIDC bridge must mint this without exposing a password
/// or OTP to the VPN client.
/// </summary>
internal sealed class BrokerSessionCredential
{
    private static readonly Regex SessionCookiePattern =
        new("^st_session_[A-Za-z0-9_-]{43}$", RegexOptions.CultureInvariant);
    private static readonly Regex CsrfTokenPattern =
        new("^[A-Za-z0-9_-]{43}$", RegexOptions.CultureInvariant);

    public BrokerSessionCredential(
        string sessionCookie,
        string csrfToken,
        Uri origin)
    {
        if (sessionCookie is null ||
            csrfToken is null ||
            !SessionCookiePattern.IsMatch(sessionCookie) ||
            !CsrfTokenPattern.IsMatch(csrfToken))
        {
            throw new ArgumentException(
                "The broker session credential is missing or malformed.");
        }

        ArgumentNullException.ThrowIfNull(origin);
        if (!origin.IsAbsoluteUri ||
            !string.Equals(origin.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal) ||
            origin.AbsolutePath != "/" ||
            !string.IsNullOrEmpty(origin.Query) ||
            !string.IsNullOrEmpty(origin.Fragment) ||
            !string.IsNullOrEmpty(origin.UserInfo))
        {
            throw new ArgumentException(
                "The broker session origin must be an exact HTTPS origin.",
                nameof(origin));
        }

        SessionCookie = sessionCookie;
        CsrfToken = csrfToken;
        Origin = origin;
    }

    public string SessionCookie { get; }

    public string CsrfToken { get; }

    public Uri Origin { get; }

    public override string ToString() => "BrokerSessionCredential { <redacted> }";
}

internal interface IOidcBrokerSessionBridge
{
    Task<BrokerSessionCredential> CreateCurrentServerSessionAsync(
        ValidatedOidcSession oidcSession,
        CancellationToken cancellationToken);

    void Invalidate(ValidatedOidcSession oidcSession);
}

internal sealed class UnavailableOidcBrokerSessionBridge : IOidcBrokerSessionBridge
{
    public Task<BrokerSessionCredential> CreateCurrentServerSessionAsync(
        ValidatedOidcSession oidcSession,
        CancellationToken cancellationToken) =>
        Task.FromException<BrokerSessionCredential>(
            new SecurityException(
                "No reviewed server-side OIDC-to-session bridge is configured; tunnel assertion issuance is denied."));

    public void Invalidate(ValidatedOidcSession oidcSession)
    {
        ArgumentNullException.ThrowIfNull(oidcSession);
    }
}

internal sealed class OidcBrokerSessionBridge : IOidcBrokerSessionBridge, IDisposable
{
    private const string CanonicalUtcTimestampFormat =
        "yyyy-MM-dd'T'HH:mm:ss.fff'Z'";
    private static readonly Regex CsrfTokenPattern =
        new("^[A-Za-z0-9_-]{43}$", RegexOptions.CultureInvariant);
    private static readonly Regex CertificateThumbprintPattern =
        new("^[A-Fa-f0-9]{64}$", RegexOptions.CultureInvariant);

    private readonly Guid _expectedDeviceId;
    private readonly TunnelBrokerConfiguration _configuration;
    private readonly Func<CancellationToken, Task<IMutualTlsHttpTransport>>
        _transportFactory;
    private readonly TimeProvider _timeProvider;
    private readonly object _cacheLock = new();
    private readonly Dictionary<ValidatedOidcSession, Task<BrokerSessionCredential>>
        _sessionCache = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<ValidatedOidcSession> _invalidatedSessions =
        new(ReferenceEqualityComparer.Instance);
    private bool _disposed;

    public OidcBrokerSessionBridge(
        Guid expectedDeviceId,
        IMachineTunnelCertificateSource certificateSource,
        TunnelBrokerConfiguration configuration,
        TimeProvider? timeProvider = null)
        : this(
            expectedDeviceId,
            configuration,
            async cancellationToken =>
                await MachineCertificateHttpTransport.CreateAsync(
                    expectedDeviceId,
                    certificateSource,
                    configuration.TlsPolicy,
                    timeProvider,
                    cancellationToken).ConfigureAwait(false),
            timeProvider)
    {
        ArgumentNullException.ThrowIfNull(certificateSource);
    }

    internal OidcBrokerSessionBridge(
        Guid expectedDeviceId,
        TunnelBrokerConfiguration configuration,
        Func<CancellationToken, Task<IMutualTlsHttpTransport>> transportFactory,
        TimeProvider? timeProvider = null)
    {
        if (expectedDeviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required for the broker session bridge.",
                nameof(expectedDeviceId));
        }

        _expectedDeviceId = expectedDeviceId;
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _transportFactory = transportFactory ??
            throw new ArgumentNullException(nameof(transportFactory));
        _configuration.Validate();
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public Task<BrokerSessionCredential> CreateCurrentServerSessionAsync(
        ValidatedOidcSession oidcSession,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(oidcSession);
        var now = _timeProvider.GetUtcNow();
        if (oidcSession.ExpiresAt <= now)
        {
            throw new SecurityException(
                "The OIDC session expired before broker session exchange.");
        }

        Task<BrokerSessionCredential> exchange;
        lock (_cacheLock)
        {
            RemoveExpiredSessions(now);
            if (_invalidatedSessions.Contains(oidcSession))
            {
                throw new SecurityException(
                    "The OIDC session was invalidated before broker session exchange.");
            }

            if (!_sessionCache.TryGetValue(oidcSession, out exchange!))
            {
                exchange = ExchangeAsync(oidcSession, CancellationToken.None);
                _sessionCache.Add(oidcSession, exchange);
            }
        }

        return AwaitCachedExchangeAsync(
            oidcSession,
            exchange,
            cancellationToken);
    }

    public void Invalidate(ValidatedOidcSession oidcSession)
    {
        ArgumentNullException.ThrowIfNull(oidcSession);
        lock (_cacheLock)
        {
            _sessionCache.Remove(oidcSession);
            _invalidatedSessions.Add(oidcSession);
        }
    }

    public void Dispose()
    {
        lock (_cacheLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _sessionCache.Clear();
            _invalidatedSessions.Clear();
        }

        GC.SuppressFinalize(this);
    }

    private async Task<BrokerSessionCredential> AwaitCachedExchangeAsync(
        ValidatedOidcSession oidcSession,
        Task<BrokerSessionCredential> exchange,
        CancellationToken cancellationToken)
    {
        try
        {
            return await exchange.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            if (exchange.IsCompleted && !exchange.IsCompletedSuccessfully)
            {
                lock (_cacheLock)
                {
                    if (_sessionCache.TryGetValue(oidcSession, out var current) &&
                        ReferenceEquals(current, exchange))
                    {
                        _sessionCache.Remove(oidcSession);
                    }
                }
            }

            throw;
        }
    }

    private async Task<BrokerSessionCredential> ExchangeAsync(
        ValidatedOidcSession oidcSession,
        CancellationToken cancellationToken)
    {

        var requestBody = SerializeExchangeRequest(oidcSession);
        using var content = new ByteArrayContent(requestBody);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8",
        };
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(_configuration.ApiBaseUri, "auth/oidc/session"))
        {
            Content = content,
        };
        PinnedHttpClientFactory.RequireExactHttp2(request);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_configuration.RequestTimeout);
        IMutualTlsHttpTransport transport;
        try
        {
            transport = await _transportFactory(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_timeout",
                "The OIDC session bridge did not respond within the configured timeout.");
        }
        catch (HttpRequestException exception)
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_transport_failed",
                $"The OIDC session bridge transport failed ({exception.HttpRequestError}).");
        }

        using (transport)
        {
            if (transport.Binding.DeviceId != _expectedDeviceId ||
                !CertificateThumbprintPattern.IsMatch(
                    transport.Binding.CertificateThumbprintSha256))
            {
                throw new SecurityException(
                    "The OIDC session bridge transport did not prove the commissioned machine-certificate binding.");
            }

        HttpResponseMessage response;
        try
        {
                response = await transport.SendAsync(request, timeout.Token)
                    .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_timeout",
                "The OIDC session bridge did not respond within the configured timeout.");
        }
        catch (HttpRequestException exception)
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_transport_failed",
                $"The OIDC session bridge transport failed ({exception.HttpRequestError}).");
        }

        using (response)
        {
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new TunnelBrokerException(
                    $"oidc_session_bridge_http_{(int)response.StatusCode}",
                    "The OIDC session bridge rejected the token exchange.");
            }

            if (!string.Equals(
                    response.Content.Headers.ContentType?.MediaType,
                    "application/json",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new TunnelBrokerException(
                    "oidc_session_bridge_content_type",
                    "The OIDC session bridge returned an unexpected content type.");
            }

            var responseBytes = await ReadBoundedResponseAsync(
                response.Content,
                timeout.Token).ConfigureAwait(false);
            var csrfToken = ParseSessionExchangeResponse(
                responseBytes,
                oidcSession,
                _timeProvider.GetUtcNow());
            var sessionCookie = ExtractSessionCookie(response);
            return new BrokerSessionCredential(
                sessionCookie,
                csrfToken,
                _configuration.Origin);
        }
        }
    }

    private void RemoveExpiredSessions(DateTimeOffset now)
    {
        foreach (var session in _sessionCache.Keys
                     .Where(session => session.ExpiresAt <= now)
                     .ToArray())
        {
            _sessionCache.Remove(session);
        }

        foreach (var session in _invalidatedSessions
                     .Where(session => session.ExpiresAt <= now)
                     .ToArray())
        {
            _invalidatedSessions.Remove(session);
        }
    }

    private static byte[] SerializeExchangeRequest(
        ValidatedOidcSession oidcSession)
    {
        using var stream = new MemoryStream(8 * 1024);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("access_token", oidcSession.AccessToken.Value);
            writer.WriteString("id_token", oidcSession.IdToken.Value);
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private async Task<byte[]> ReadBoundedResponseAsync(
        HttpContent content,
        CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength >
            _configuration.MaximumResponseBytes)
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_response_too_large",
                "The OIDC session bridge response exceeded the configured size limit.");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);
        using var buffer = new MemoryStream(
            Math.Min(_configuration.MaximumResponseBytes, 8 * 1024));
        var chunk = new byte[4 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > _configuration.MaximumResponseBytes)
            {
                throw new TunnelBrokerException(
                    "oidc_session_bridge_response_too_large",
                    "The OIDC session bridge response exceeded the configured size limit.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static string ParseSessionExchangeResponse(
        ReadOnlyMemory<byte> responseBytes,
        ValidatedOidcSession oidcSession,
        DateTimeOffset now)
    {
        try
        {
            using var document = StrictJson.Parse(responseBytes, maximumDepth: 8);
            var root = StrictJson.RequireObject(
                document.RootElement,
                "OIDC session bridge response");
            RequireExactProperties(
                root,
                "auth_type",
                "identity",
                "roles",
                "authentication_methods",
                "authenticated_at",
                "mfa_authenticated_at",
                "admin_device_id",
                "csrf_token",
                "expires_at");

            var authType = StrictJson.RequiredString(root, "auth_type", 32);
            var csrfToken = StrictJson.RequiredString(root, "csrf_token", 64);
            var authenticatedAtText =
                StrictJson.RequiredString(root, "authenticated_at", 64);
            var mfaAuthenticatedAtText =
                StrictJson.RequiredString(root, "mfa_authenticated_at", 64);
            var expiresAtText = StrictJson.RequiredString(root, "expires_at", 64);
            var identity = RequiredObjectProperty(
                root,
                "identity",
                "OIDC session bridge identity");
            RequireExactProperties(
                identity,
                "id",
                "username",
                "display_name",
                "kind",
                "status",
                "groups",
                "roles");

            var identityIdText = StrictJson.RequiredString(identity, "id", 64);
            var kind = StrictJson.RequiredString(identity, "kind", 16);
            var status = StrictJson.RequiredString(identity, "status", 16);
            var identityRoles = RequiredStringArray(identity, "roles", 64, 128);
            var responseRoles = RequiredStringArray(root, "roles", 64, 128);
            _ = RequiredStringArray(identity, "groups", 128, 256);
            var authenticationMethods =
                RequiredStringArray(root, "authentication_methods", 16, 64);
            ValidateNullableDisplayName(identity);
            ValidateNullableAdminDevice(root);

            if (!string.Equals(authType, "session", StringComparison.Ordinal) ||
                !CsrfTokenPattern.IsMatch(csrfToken) ||
                !TryParseCanonicalUuid(identityIdText, out var identityId) ||
                identityId != oidcSession.Subject ||
                !string.Equals(kind, "user", StringComparison.Ordinal) ||
                !string.Equals(status, "active", StringComparison.Ordinal) ||
                !StringSetsEqual(identityRoles, responseRoles) ||
                !StringSetsEqual(authenticationMethods, oidcSession.AuthenticationMethods) ||
                !TryParseCanonicalUtcTimestamp(authenticatedAtText, out var authenticatedAt) ||
                !TryParseCanonicalUtcTimestamp(mfaAuthenticatedAtText, out var mfaAuthenticatedAt) ||
                !TryParseCanonicalUtcTimestamp(expiresAtText, out var expiresAt) ||
                !IsWithinClockSkew(mfaAuthenticatedAt, oidcSession.AuthenticatedAt) ||
                authenticatedAt < oidcSession.AuthenticatedAt.Subtract(TimeSpan.FromMinutes(5)) ||
                authenticatedAt > now.AddSeconds(5) ||
                authenticatedAt >= expiresAt ||
                mfaAuthenticatedAt > now.AddSeconds(5) ||
                mfaAuthenticatedAt >= expiresAt ||
                expiresAt <= now ||
                expiresAt > oidcSession.ExpiresAt.AddSeconds(5))
            {
                throw new TunnelBrokerException(
                    "oidc_session_bridge_response_binding_invalid",
                    "The OIDC session bridge response is not bound to the validated user session.");
            }

            return csrfToken;
        }
        catch (OidcProtocolException)
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_json_invalid",
                "The OIDC session bridge response is not strict JSON.");
        }
    }

    private static string ExtractSessionCookie(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values))
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_cookie_missing",
                "The OIDC session bridge did not return a session cookie.");
        }

        string? sessionCookie = null;
        foreach (var value in values)
        {
            var parts = value.Split(
                ';',
                StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
            {
                continue;
            }

            var firstPart = parts[0];
            const string prefix = "st_session=";
            if (!firstPart.StartsWith(prefix, StringComparison.Ordinal))
            {
                continue;
            }

            if (sessionCookie is not null)
            {
                throw new TunnelBrokerException(
                    "oidc_session_bridge_cookie_ambiguous",
                    "The OIDC session bridge returned multiple session cookies.");
            }

            sessionCookie = firstPart[prefix.Length..];
            if (!HasCookieAttribute(parts, "HttpOnly") ||
                !HasCookieAttribute(parts, "Secure") ||
                !HasCookieAttribute(parts, "SameSite=Strict") ||
                !HasCookieAttribute(parts, "Path=/api/v1") ||
                HasCookieAttributePrefix(parts, "Domain="))
            {
                throw new TunnelBrokerException(
                    "oidc_session_bridge_cookie_invalid",
                    "The OIDC session bridge returned a session cookie without the required security attributes.");
            }
        }

        if (sessionCookie is null)
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_cookie_missing",
                "The OIDC session bridge did not return a session cookie.");
        }

        return sessionCookie;
    }

    private static bool HasCookieAttribute(string[] parts, string expected) =>
        parts.Skip(1).Any(part =>
            string.Equals(part, expected, StringComparison.OrdinalIgnoreCase));

    private static bool HasCookieAttributePrefix(string[] parts, string prefix) =>
        parts.Skip(1).Any(part =>
            part.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));

    private static JsonElement RequiredObjectProperty(
        JsonElement element,
        string propertyName,
        string description)
    {
        if (!element.TryGetProperty(propertyName, out var property))
        {
            throw new OidcProtocolException(
                "json_object_required",
                $"{description} is missing.");
        }

        return StrictJson.RequireObject(property, description);
    }

    private static string[] RequiredStringArray(
        JsonElement element,
        string propertyName,
        int maximumItems,
        int maximumItemLength)
    {
        if (!element.TryGetProperty(propertyName, out var property) ||
            property.ValueKind != JsonValueKind.Array ||
            property.GetArrayLength() > maximumItems)
        {
            throw new OidcProtocolException(
                "json_array_required",
                $"Required property {propertyName} is missing or invalid.");
        }

        var values = new string[property.GetArrayLength()];
        var index = 0;
        foreach (var item in property.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                throw new OidcProtocolException(
                    "json_array_string_required",
                    $"Required property {propertyName} contains a non-string value.");
            }

            var value = item.GetString();
            if (string.IsNullOrWhiteSpace(value) ||
                value.Length > maximumItemLength ||
                value.Any(char.IsControl))
            {
                throw new OidcProtocolException(
                    "json_array_string_invalid",
                    $"Required property {propertyName} contains an invalid string value.");
            }

            values[index++] = value;
        }

        if (values.Length != values.Distinct(StringComparer.Ordinal).Count())
        {
            throw new OidcProtocolException(
                "json_array_duplicate",
                $"Required property {propertyName} contains duplicate values.");
        }

        return values;
    }

    private static void ValidateNullableDisplayName(JsonElement identity)
    {
        if (!identity.TryGetProperty("display_name", out var displayName) ||
            displayName.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
        {
            throw new OidcProtocolException(
                "json_string_required",
                "Identity display_name is missing or invalid.");
        }

        if (displayName.ValueKind == JsonValueKind.String)
        {
            var value = displayName.GetString();
            if (value is null || value.Length > 256 || value.Any(char.IsControl))
            {
                throw new OidcProtocolException(
                    "json_string_invalid",
                    "Identity display_name is oversized or invalid.");
            }
        }
    }

    private static void ValidateNullableAdminDevice(JsonElement root)
    {
        if (!root.TryGetProperty("admin_device_id", out var adminDevice) ||
            adminDevice.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
        {
            throw new OidcProtocolException(
                "json_string_required",
                "admin_device_id is missing or invalid.");
        }

        if (adminDevice.ValueKind == JsonValueKind.String &&
            (!TryParseCanonicalUuid(adminDevice.GetString(), out var deviceId) ||
             deviceId == Guid.Empty))
        {
            throw new TunnelBrokerException(
                "oidc_session_bridge_response_binding_invalid",
                "The OIDC session bridge returned an invalid administrator-device binding.");
        }
    }

    private static bool TryParseCanonicalUuid(string? value, out Guid parsed) =>
        Guid.TryParseExact(value, "D", out parsed);

    private static void RequireExactProperties(
        JsonElement element,
        params string[] required)
    {
        var expected = required.ToHashSet(StringComparer.Ordinal);
        if (element.EnumerateObject().Any(property =>
                !expected.Remove(property.Name)) ||
            expected.Count != 0)
        {
            throw new OidcProtocolException(
                "json_unexpected_member",
                "The JSON object contained unexpected or missing members.");
        }
    }

    private static bool TryParseCanonicalUtcTimestamp(
        string value,
        out DateTimeOffset timestamp)
    {
        timestamp = default;
        if (!DateTimeOffset.TryParseExact(
                value,
                CanonicalUtcTimestampFormat,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var parsed))
        {
            return false;
        }

        parsed = parsed.ToUniversalTime();
        if (!string.Equals(
                parsed.ToString(
                    CanonicalUtcTimestampFormat,
                    CultureInfo.InvariantCulture),
                value,
                StringComparison.Ordinal))
        {
            return false;
        }

        timestamp = parsed;
        return true;
    }

    private static bool StringSetsEqual(string[] left, string[] right) =>
        left.Length == right.Length &&
        left.ToHashSet(StringComparer.Ordinal).SetEquals(right);

    private static bool StringSetsEqual(
        string[] left,
        IReadOnlyCollection<string> right) =>
        left.Length == right.Count &&
        left.ToHashSet(StringComparer.Ordinal).SetEquals(right);

    private static bool IsWithinClockSkew(
        DateTimeOffset actual,
        DateTimeOffset expected) =>
        actual >= expected.Subtract(TimeSpan.FromSeconds(5)) &&
        actual <= expected.AddSeconds(5);
}

internal enum MachineCertificateAssuranceMode
{
    RaVerified,
    DemoLocalCaHardwareKey,
}

internal static class MachineCertificateAssurance
{
    public static bool IsValid(
        MachineCertificateAssuranceMode mode,
        bool enrollmentAttestationVerified) =>
        mode switch
        {
            MachineCertificateAssuranceMode.RaVerified =>
                enrollmentAttestationVerified,
            MachineCertificateAssuranceMode.DemoLocalCaHardwareKey =>
                !enrollmentAttestationVerified,
            _ => false,
        };
}

internal sealed class MachineTunnelCertificateBinding : IDisposable
{
    public MachineTunnelCertificateBinding(
        Guid deviceId,
        X509Certificate2 certificate,
        DeviceKeyDescriptor keyDescriptor,
        bool enrollmentAttestationVerified,
        MachineCertificateAssuranceMode assuranceMode =
            MachineCertificateAssuranceMode.RaVerified,
        string ikeIdentity = "")
    {
        DeviceId = deviceId;
        Certificate = certificate;
        KeyDescriptor = keyDescriptor;
        EnrollmentAttestationVerified = enrollmentAttestationVerified;
        AssuranceMode = assuranceMode;
        IkeIdentity = ikeIdentity;
    }

    public Guid DeviceId { get; }

    public X509Certificate2 Certificate { get; }

    public DeviceKeyDescriptor KeyDescriptor { get; }

    public bool EnrollmentAttestationVerified { get; }

    public MachineCertificateAssuranceMode AssuranceMode { get; }

    public string IkeIdentity { get; }

    public void Dispose()
    {
        Certificate.Dispose();
        GC.SuppressFinalize(this);
    }
}

internal interface IMachineTunnelCertificateSource
{
    Task<MachineTunnelCertificateBinding> SelectAsync(
        Guid expectedDeviceId,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableMachineTunnelCertificateSource
    : IMachineTunnelCertificateSource
{
    public Task<MachineTunnelCertificateBinding> SelectAsync(
        Guid expectedDeviceId,
        CancellationToken cancellationToken) =>
        Task.FromException<MachineTunnelCertificateBinding>(
            new SecurityException(
                "No TPM-attested local-machine client-certificate selector is configured; mTLS is denied."));
}

internal sealed record MachineTunnelCertificateSelectorConfiguration(
    StoreName StoreName,
    StoreLocation StoreLocation,
    string CertificateThumbprintSha256,
    string CngKeyName,
    bool EnrollmentAttestationVerified,
    MachineCertificateAssuranceMode AssuranceMode =
        MachineCertificateAssuranceMode.RaVerified,
    string IkeIdentity = "")
{
    private static readonly Regex Sha256ThumbprintPattern =
        new(
            "^[A-Fa-f0-9]{64}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex DeviceKeyNamePattern =
        new(
            "^SecureTransmission\\.Device\\.([0-9a-f]{32})\\.[A-F0-9]{16}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public void Validate(Guid? expectedDeviceId = null)
    {
        var keyName = CngKeyName ?? string.Empty;
        var match = DeviceKeyNamePattern.Match(keyName);
        var keyDeviceId = Guid.Empty;
        var keyDeviceIdValid = match.Success && Guid.TryParseExact(
            match.Groups[1].Value,
            "N",
            out keyDeviceId);
        if (StoreName != StoreName.My ||
            StoreLocation != StoreLocation.LocalMachine ||
            !Sha256ThumbprintPattern.IsMatch(
                CertificateThumbprintSha256 ?? string.Empty) ||
            !MachineCertificateAssurance.IsValid(
                AssuranceMode,
                EnrollmentAttestationVerified) ||
            !keyDeviceIdValid ||
            (expectedDeviceId.HasValue &&
             keyDeviceId != expectedDeviceId.Value) ||
            !DeviceIkeIdentity.IsCanonicalForDevice(
                IkeIdentity,
                keyDeviceId))
        {
            throw new SecurityException(
                "The commissioned machine tunnel certificate selector is invalid.");
        }
    }

    public string NormalizedThumbprintSha256 =>
        CertificateThumbprintSha256.ToUpperInvariant();

    public DeviceKeyDescriptor CreateKeyDescriptor() =>
        new(
            CngKeyName,
            DeviceKeyRequirements.TpmProvider,
            DeviceKeyRequirements.Algorithm,
            IsMachineKey: true,
            IsHardwareBacked: true,
            IsExportable: false);
}

internal sealed class LocalMachineTunnelCertificateSource
    : IMachineTunnelCertificateSource
{
    private readonly MachineTunnelCertificateSelectorConfiguration _configuration;
    private readonly Func<StoreName, StoreLocation, IReadOnlyList<X509Certificate2>>
        _certificateReader;

    public LocalMachineTunnelCertificateSource(
        MachineTunnelCertificateSelectorConfiguration configuration)
        : this(configuration, ReadCertificates)
    {
    }

    internal LocalMachineTunnelCertificateSource(
        MachineTunnelCertificateSelectorConfiguration configuration,
        Func<StoreName, StoreLocation, IReadOnlyList<X509Certificate2>>
            certificateReader)
    {
        _configuration = configuration ??
                         throw new ArgumentNullException(nameof(configuration));
        _certificateReader = certificateReader ??
                             throw new ArgumentNullException(nameof(certificateReader));
        _configuration.Validate();
    }

    public Task<MachineTunnelCertificateBinding> SelectAsync(
        Guid expectedDeviceId,
        CancellationToken cancellationToken)
    {
        if (expectedDeviceId == Guid.Empty)
        {
            throw new SecurityException(
                "A commissioned machine tunnel certificate must be bound to a device.");
        }

        _configuration.Validate(expectedDeviceId);
        cancellationToken.ThrowIfCancellationRequested();
        var certificates = _certificateReader(
            _configuration.StoreName,
            _configuration.StoreLocation);
        try
        {
            X509Certificate2? selected = null;
            foreach (var certificate in certificates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!string.Equals(
                        certificate.GetCertHashString(HashAlgorithmName.SHA256),
                        _configuration.NormalizedThumbprintSha256,
                        StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (selected is not null)
                {
                    throw new SecurityException(
                        "The commissioned machine tunnel certificate selector matched multiple certificates.");
                }

                selected = certificate;
            }

            if (selected is null)
            {
                throw new SecurityException(
                    "The commissioned machine tunnel certificate was not found in the local-machine store.");
            }

            foreach (var certificate in certificates)
            {
                if (!ReferenceEquals(certificate, selected))
                {
                    certificate.Dispose();
                }
            }

            return Task.FromResult(
                new MachineTunnelCertificateBinding(
                    expectedDeviceId,
                    selected,
                    _configuration.CreateKeyDescriptor(),
                    enrollmentAttestationVerified:
                        _configuration.EnrollmentAttestationVerified,
                    assuranceMode: _configuration.AssuranceMode,
                    ikeIdentity: _configuration.IkeIdentity));
        }
        catch
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }

            throw;
        }
    }

    private static IReadOnlyList<X509Certificate2> ReadCertificates(
        StoreName storeName,
        StoreLocation storeLocation)
    {
        using var store = new X509Store(storeName, storeLocation);
        store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
        return store.Certificates
            .Cast<X509Certificate2>()
            .Select(certificate => new X509Certificate2(certificate))
            .ToArray();
    }
}

internal sealed record ProvenMachineCertificate(
    Guid DeviceId,
    string CertificateThumbprintSha256);

internal static class MachineTunnelCertificateValidator
{
    private const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";

    public static ProvenMachineCertificate Validate(
        MachineTunnelCertificateBinding binding,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (binding.DeviceId == Guid.Empty ||
            !MachineCertificateAssurance.IsValid(
                binding.AssuranceMode,
                binding.EnrollmentAttestationVerified))
        {
            throw new SecurityException(
                "The selected mTLS certificate does not satisfy its commissioned device assurance profile.");
        }

        DeviceKeyRequirements.Validate(binding.KeyDescriptor);
        var certificate = binding.Certificate;
        if (!certificate.HasPrivateKey ||
            now < certificate.NotBefore.ToUniversalTime() ||
            now >= certificate.NotAfter.ToUniversalTime() ||
            !HasClientAuthenticationEku(certificate) ||
            !HasDigitalSignatureUsage(certificate))
        {
            throw new SecurityException(
                "The selected mTLS certificate is missing a valid client-authentication binding.");
        }


        DeviceIkeIdentity.ValidateCertificateProfile(
            binding.DeviceId,
            certificate,
            binding.IkeIdentity);

        using var privateKey = certificate.GetRSAPrivateKey();
        if (privateKey is not RSACng cng)
        {
            throw new SecurityException(
                "The selected mTLS private key is not the expected non-exportable TPM/CNG machine key.");
        }

        var cngKey = cng.Key;
        if (cng.KeySize < 2048 ||
            cngKey.Provider is null ||
            !string.Equals(
                cngKey.Provider.Provider,
                DeviceKeyRequirements.TpmProvider,
                StringComparison.Ordinal) ||
            !cngKey.IsMachineKey ||
            cngKey.ExportPolicy != CngExportPolicies.None ||
            !string.Equals(
                cngKey.KeyName,
                binding.KeyDescriptor.KeyName,
                StringComparison.Ordinal))
        {
            throw new SecurityException(
                "The selected mTLS private key is not the expected non-exportable TPM/CNG machine key.");
        }

        using var publicKey = certificate.GetRSAPublicKey();
        if (publicKey is null)
        {
            throw new SecurityException(
                "The selected mTLS certificate has no RSA public key.");
        }

        var publicParameters = publicKey.ExportParameters(includePrivateParameters: false);
        var privatePublicParameters = cng.ExportParameters(includePrivateParameters: false);
        if (publicParameters.Modulus is null ||
            publicParameters.Exponent is null ||
            privatePublicParameters.Modulus is null ||
            privatePublicParameters.Exponent is null ||
            !CryptographicOperations.FixedTimeEquals(
                publicParameters.Modulus,
                privatePublicParameters.Modulus) ||
            !CryptographicOperations.FixedTimeEquals(
                publicParameters.Exponent,
                privatePublicParameters.Exponent))
        {
            throw new SecurityException(
                "The selected mTLS certificate does not match the TPM/CNG private key.");
        }

        return new ProvenMachineCertificate(
            binding.DeviceId,
            certificate.GetCertHashString(HashAlgorithmName.SHA256));
    }

    private static bool HasClientAuthenticationEku(X509Certificate2 certificate)
    {
        var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
        return eku.Length == 1 &&
               eku[0].EnhancedKeyUsages
                   .Cast<Oid>()
                   .Any(oid => oid.Value == ClientAuthenticationOid);
    }

    private static bool HasDigitalSignatureUsage(X509Certificate2 certificate)
    {
        var usages = certificate.Extensions.OfType<X509KeyUsageExtension>().ToArray();
        return usages.Length == 0 ||
               (usages.Length == 1 &&
                (usages[0].KeyUsages & X509KeyUsageFlags.DigitalSignature) != 0);
    }
}

internal interface IMutualTlsHttpTransport : IDisposable
{
    ProvenMachineCertificate Binding { get; }

    Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken);
}

internal sealed class MachineCertificateHttpTransport : IMutualTlsHttpTransport
{
    private readonly MachineTunnelCertificateBinding _certificateBinding;
    private readonly HttpClient _httpClient;

    private MachineCertificateHttpTransport(
        MachineTunnelCertificateBinding certificateBinding,
        ProvenMachineCertificate binding,
        HttpClient httpClient)
    {
        _certificateBinding = certificateBinding;
        Binding = binding;
        _httpClient = httpClient;
    }

    public ProvenMachineCertificate Binding { get; }

    public static async Task<MachineCertificateHttpTransport> CreateAsync(
        Guid expectedDeviceId,
        IMachineTunnelCertificateSource source,
        PinnedTlsPolicy tlsPolicy,
        TimeProvider? timeProvider,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        var selected = await source.SelectAsync(expectedDeviceId, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            if (selected.DeviceId != expectedDeviceId)
            {
                throw new SecurityException(
                    "The selected mTLS certificate belongs to a different device.");
            }

            var binding = MachineTunnelCertificateValidator.Validate(
                selected,
                (timeProvider ?? TimeProvider.System).GetUtcNow());
            var client = PinnedHttpClientFactory.CreateClient(
                tlsPolicy,
                selected.Certificate);
            return new MachineCertificateHttpTransport(selected, binding, client);
        }
        catch
        {
            selected.Dispose();
            throw;
        }
    }

    public Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken) =>
        _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);

    public void Dispose()
    {
        _httpClient.Dispose();
        _certificateBinding.Dispose();
    }
}

internal sealed record TunnelBrokerConfiguration(
    Uri ApiBaseUri,
    PinnedTlsPolicy TlsPolicy,
    TimeSpan RequestTimeout,
    int MaximumResponseBytes)
{
    public Uri AssertionEndpoint => new(ApiBaseUri, "tunnel/assertions");

    public Uri EndpointDiscoveryEndpoint => new(ApiBaseUri, "tunnel/endpoints");

    public Uri ApplicationCatalogEndpoint =>
        new(ApiBaseUri, "client/applications");

    public Uri PortalLaunchEndpoint =>
        new(ApiBaseUri, "client/portal-launch");

    public Uri SessionSignOutEndpoint =>
        new(ApiBaseUri, "client/session/signout");

    public Uri Origin => new(ApiBaseUri.GetLeftPart(UriPartial.Authority) + "/", UriKind.Absolute);

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(TlsPolicy);
        ArgumentNullException.ThrowIfNull(ApiBaseUri);
        TlsPolicy.ValidateEndpoint(ApiBaseUri, nameof(ApiBaseUri));
        if (!string.Equals(ApiBaseUri.AbsolutePath, "/api/v1/", StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(ApiBaseUri.Query) ||
            RequestTimeout < TimeSpan.FromSeconds(2) ||
            RequestTimeout > TimeSpan.FromSeconds(30) ||
            MaximumResponseBytes is < 1024 or > 64 * 1024)
        {
            throw new ArgumentException(
                "The tunnel broker configuration is outside the supported security bounds.");
        }

        TlsPolicy.ValidateEndpoint(AssertionEndpoint, nameof(AssertionEndpoint));
        TlsPolicy.ValidateEndpoint(
            EndpointDiscoveryEndpoint,
            nameof(EndpointDiscoveryEndpoint));
    }
}

internal sealed record TunnelGatewayEndpointCandidate(
    TunnelGatewayEndpoint Endpoint,
    ushort? NatTraversalPort,
    IReadOnlyList<string> SecurityProfiles,
    int ActiveSessions,
    int MaximumSessions,
    long PolicyGeneration,
    DateTimeOffset LeaseExpiresAt);

internal sealed record TunnelGatewayEndpointDiscovery(
    DateTimeOffset GeneratedAt,
    Guid DeviceId,
    IReadOnlyList<TunnelGatewayEndpointCandidate> Items);

internal sealed class TunnelAssertionRedemption : IDisposable
{
    private byte[]? _assertion;
    private int _boundForDriver;

    public TunnelAssertionRedemption(
        byte[] assertion,
        Guid applicationId,
        Guid tunnelInstanceId,
        TunnelClientNonce clientNonce,
        Guid deviceId,
        string certificateThumbprintSha256,
        string gatewayId,
        IReadOnlyList<string> protectedNetworks,
        IReadOnlyList<string> protectedDnsServers)
    {
        _assertion = assertion;
        ApplicationId = applicationId;
        TunnelInstanceId = tunnelInstanceId;
        ClientNonce = clientNonce;
        DeviceId = deviceId;
        CertificateThumbprintSha256 = certificateThumbprintSha256;
        GatewayId = gatewayId;
        ProtectedNetworks = Array.AsReadOnly(protectedNetworks.ToArray());
        ProtectedDnsServers = Array.AsReadOnly(protectedDnsServers.ToArray());
    }

    public ReadOnlyMemory<byte> Assertion =>
        _assertion ??
        throw new ObjectDisposedException(nameof(TunnelAssertionRedemption));

    public Guid TunnelInstanceId { get; }

    public Guid ApplicationId { get; }

    public TunnelClientNonce ClientNonce { get; }

    public Guid DeviceId { get; }

    public string CertificateThumbprintSha256 { get; }

    public string GatewayId { get; }

    public IReadOnlyList<string> ProtectedNetworks { get; }

    public IReadOnlyList<string> ProtectedDnsServers { get; }

    public BoundTunnelAssertion BindForTunnelDriver()
    {
        if (Interlocked.Exchange(ref _boundForDriver, 1) != 0)
        {
            throw new SecurityException(
                "The tunnel assertion was already bound to a tunnel driver plan.");
        }

        return new BoundTunnelAssertion(
            TunnelInstanceId,
            ApplicationId,
            GatewayId,
            ClientNonce.Value,
            DeviceId,
            CertificateThumbprintSha256,
            Assertion,
            ProtectedNetworks,
            ProtectedDnsServers);
    }

    public void Dispose()
    {
        var assertion = Interlocked.Exchange(ref _assertion, null);
        if (assertion is not null)
        {
            CryptographicOperations.ZeroMemory(assertion);
        }

        GC.SuppressFinalize(this);
    }

    public override string ToString() =>
        $"TunnelAssertionRedemption {{ ApplicationId = {ApplicationId}, TunnelInstanceId = {TunnelInstanceId}, DeviceId = {DeviceId}, GatewayId = {GatewayId}, <assertion-and-nonce-redacted> }}";
}

internal sealed class TunnelBrokerAssertion : IDisposable
{
    private byte[]? _assertion;

    public TunnelBrokerAssertion(
        byte[] assertion,
        Guid assertionId,
        Guid deviceId,
        string certificateThumbprintSha256,
        Guid applicationId,
        Guid tunnelInstanceId,
        TunnelClientNonce clientNonce,
        string gatewayId,
        long policyGeneration,
        DateTimeOffset expiresAt,
        IReadOnlyList<string> protectedNetworks,
        IReadOnlyList<string> protectedDnsServers)
    {
        _assertion = assertion;
        AssertionId = assertionId;
        DeviceId = deviceId;
        CertificateThumbprintSha256 = certificateThumbprintSha256;
        ApplicationId = applicationId;
        TunnelInstanceId = tunnelInstanceId;
        ClientNonce = clientNonce;
        GatewayId = gatewayId;
        PolicyGeneration = policyGeneration;
        ExpiresAt = expiresAt;
        ProtectedNetworks = Array.AsReadOnly(protectedNetworks.ToArray());
        ProtectedDnsServers = Array.AsReadOnly(protectedDnsServers.ToArray());
    }

    public Guid AssertionId { get; }

    public Guid DeviceId { get; }

    public string CertificateThumbprintSha256 { get; }

    public Guid ApplicationId { get; }

    public Guid TunnelInstanceId { get; }

    public TunnelClientNonce ClientNonce { get; }

    public string GatewayId { get; }

    public long PolicyGeneration { get; }

    public DateTimeOffset ExpiresAt { get; }

    public IReadOnlyList<string> ProtectedNetworks { get; }

    public IReadOnlyList<string> ProtectedDnsServers { get; }

    public TunnelAssertionRedemption ConsumeOnce()
    {
        var assertion = Interlocked.Exchange(ref _assertion, null);
        if (assertion is null)
        {
            throw new SecurityException("The tunnel assertion was already consumed.");
        }

        return new TunnelAssertionRedemption(
            assertion,
            ApplicationId,
            TunnelInstanceId,
            ClientNonce,
            DeviceId,
            CertificateThumbprintSha256,
            GatewayId,
            ProtectedNetworks,
            ProtectedDnsServers);
    }

    public void Dispose()
    {
        var assertion = Interlocked.Exchange(ref _assertion, null);
        if (assertion is not null)
        {
            CryptographicOperations.ZeroMemory(assertion);
        }

        GC.SuppressFinalize(this);
    }

    public override string ToString() =>
        $"TunnelBrokerAssertion {{ AssertionId = {AssertionId}, DeviceId = {DeviceId}, ApplicationId = {ApplicationId}, GatewayId = {GatewayId}, <assertion-redacted> }}";
}

internal sealed class TunnelBrokerException : InvalidOperationException
{
    public TunnelBrokerException(string safeCode, string message)
        : base(message)
    {
        SafeCode = safeCode;
    }

    public string SafeCode { get; }
}

internal sealed class TunnelBrokerClient : IDisposable
{
    private const string CanonicalUtcTimestampFormat =
        "yyyy-MM-dd'T'HH:mm:ss.fff'Z'";
    private const int MaximumDiscoveredGateways = 16;
    private const long MaximumSafeInteger = 9_007_199_254_740_991;
    private static readonly Regex AssertionPattern =
        new("^[A-Za-z0-9_.-]{128,32768}$", RegexOptions.CultureInvariant);
    private static readonly Regex CertificateThumbprintPattern =
        new("^[A-Fa-f0-9]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex GatewayIdPattern =
        new("^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$", RegexOptions.CultureInvariant);

    private readonly TunnelBrokerConfiguration _configuration;
    private readonly IMutualTlsHttpTransport _transport;
    private readonly TimeProvider _timeProvider;

    public TunnelBrokerClient(
        TunnelBrokerConfiguration configuration,
        IMutualTlsHttpTransport transport,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(transport);
        configuration.Validate();
        _configuration = configuration;
        _transport = transport;
        _timeProvider = timeProvider ?? TimeProvider.System;
        if (_transport.Binding.DeviceId == Guid.Empty ||
            !CertificateThumbprintPattern.IsMatch(
                _transport.Binding.CertificateThumbprintSha256))
        {
            throw new SecurityException(
                "The tunnel broker transport did not prove a machine-certificate mTLS binding.");
        }
    }

    public async Task<TunnelBrokerAssertion> IssueAssertionAsync(
        TunnelAssertionRequest assertionRequest,
        BrokerSessionCredential session,
        CancellationToken cancellationToken)
    {
        assertionRequest.Validate();
        ArgumentNullException.ThrowIfNull(session);
        if (session.Origin != _configuration.Origin)
        {
            throw new SecurityException(
                "The broker session credential is bound to a different origin.");
        }

        var requestBody = SerializeRequest(assertionRequest);
        using var content = new ByteArrayContent(requestBody);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8",
        };
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            _configuration.AssertionEndpoint)
        {
            Content = content,
        };
        PinnedHttpClientFactory.RequireExactHttp2(request);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        AddSessionHeaders(request, session, includeCsrf: true);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_configuration.RequestTimeout);
        HttpResponseMessage response;
        try
        {
            response = await _transport.SendAsync(request, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TunnelBrokerException(
                "tunnel_broker_timeout",
                "The tunnel broker did not respond within the configured timeout.");
        }
        catch (HttpRequestException exception)
        {
            throw new TunnelBrokerException(
                "tunnel_broker_transport_failed",
                $"The tunnel broker transport failed ({exception.HttpRequestError}).");
        }

        using (response)
        {
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new TunnelBrokerException(
                    $"tunnel_broker_http_{(int)response.StatusCode}",
                    "The tunnel broker rejected the assertion request.");
            }

            if (!string.Equals(
                    response.Content.Headers.ContentType?.MediaType,
                    "application/json",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new TunnelBrokerException(
                    "tunnel_broker_content_type",
                    "The tunnel broker returned an unexpected content type.");
            }

            var responseBytes = await ReadBoundedResponseAsync(
                response.Content,
                timeout.Token).ConfigureAwait(false);
            return ParseResponse(responseBytes, assertionRequest);
        }
    }

    public async Task<TunnelGatewayEndpointDiscovery> DiscoverEndpointsAsync(
        BrokerSessionCredential session,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (session.Origin != _configuration.Origin)
        {
            throw new SecurityException(
                "The broker session credential is bound to a different origin.");
        }

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            _configuration.EndpointDiscoveryEndpoint);
        PinnedHttpClientFactory.RequireExactHttp2(request);
        request.Headers.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json"));
        AddSessionHeaders(request, session, includeCsrf: false);

        using var timeout =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_configuration.RequestTimeout);
        HttpResponseMessage response;
        try
        {
            response = await _transport.SendAsync(request, timeout.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (
            !cancellationToken.IsCancellationRequested)
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_timeout",
                "The tunnel endpoint discovery request timed out.");
        }
        catch (HttpRequestException exception)
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_transport_failed",
                $"Tunnel endpoint discovery transport failed ({exception.HttpRequestError}).");
        }

        using (response)
        {
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new TunnelBrokerException(
                    $"tunnel_endpoint_discovery_http_{(int)response.StatusCode}",
                    "The tunnel broker rejected endpoint discovery.");
            }

            if (!string.Equals(
                    response.Content.Headers.ContentType?.MediaType,
                    "application/json",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new TunnelBrokerException(
                    "tunnel_endpoint_discovery_content_type",
                    "The tunnel broker returned an unexpected endpoint content type.");
            }

            var responseBytes = await ReadBoundedResponseAsync(
                response.Content,
                timeout.Token).ConfigureAwait(false);
            return ParseEndpointDiscovery(responseBytes);
        }
    }

    public void Dispose()
    {
        _transport.Dispose();
        GC.SuppressFinalize(this);
    }

    private static byte[] SerializeRequest(TunnelAssertionRequest request)
    {
        using var stream = new MemoryStream(256);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("application_id", request.ApplicationId);
            writer.WriteString("tunnel_instance_id", request.TunnelInstanceId);
            writer.WriteString("client_nonce", request.ClientNonce.Value);
            writer.WriteString("gateway_id", request.GatewayId);
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private async Task<byte[]> ReadBoundedResponseAsync(
        HttpContent content,
        CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength >
            _configuration.MaximumResponseBytes)
        {
            throw new TunnelBrokerException(
                "tunnel_broker_response_too_large",
                "The tunnel broker response exceeded the configured size limit.");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);
        using var buffer = new MemoryStream(
            Math.Min(_configuration.MaximumResponseBytes, 8 * 1024));
        var chunk = new byte[4 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > _configuration.MaximumResponseBytes)
            {
                throw new TunnelBrokerException(
                    "tunnel_broker_response_too_large",
                    "The tunnel broker response exceeded the configured size limit.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static void AddSessionHeaders(
        HttpRequestMessage request,
        BrokerSessionCredential session,
        bool includeCsrf)
    {
        request.Headers.TryAddWithoutValidation(
            "Cookie",
            $"st_session={session.SessionCookie}");
        if (includeCsrf)
        {
            request.Headers.TryAddWithoutValidation(
                "X-CSRF-Token",
                session.CsrfToken);
        }

        request.Headers.TryAddWithoutValidation(
            "Origin",
            session.Origin.GetLeftPart(UriPartial.Authority));
    }

    private TunnelGatewayEndpointDiscovery ParseEndpointDiscovery(
        ReadOnlyMemory<byte> responseBytes)
    {
        try
        {
            using var document = StrictJson.Parse(responseBytes, maximumDepth: 8);
            var root = StrictJson.RequireObject(
                document.RootElement,
                "Tunnel endpoint discovery response");
            RequireExactProperties(
                root,
                "generated_at",
                "device_id",
                "items");
            var generatedAtText =
                StrictJson.RequiredString(root, "generated_at", 64);
            var deviceIdText = StrictJson.RequiredString(root, "device_id", 64);
            if (!TryParseCanonicalUtcTimestamp(generatedAtText, out var generatedAt) ||
                !TryParseCanonicalUuid(deviceIdText, out var deviceId) ||
                deviceId != _transport.Binding.DeviceId ||
                !root.TryGetProperty("items", out var itemsElement) ||
                itemsElement.ValueKind != JsonValueKind.Array ||
                itemsElement.GetArrayLength() is < 1 or > MaximumDiscoveredGateways)
            {
                throw new TunnelBrokerException(
                    "tunnel_endpoint_discovery_binding_invalid",
                    "Tunnel endpoint discovery is malformed or bound to another device.");
            }

            var now = _timeProvider.GetUtcNow();
            if (generatedAt < now.Subtract(TimeSpan.FromSeconds(30)) ||
                generatedAt > now.AddSeconds(5))
            {
                throw new TunnelBrokerException(
                    "tunnel_endpoint_discovery_stale",
                    "Tunnel endpoint discovery is outside the accepted freshness window.");
            }

            var items = itemsElement
                .EnumerateArray()
                .Select(item => ParseEndpointCandidate(item, now))
                .ToArray();
            if (items.Select(item => item.Endpoint.GatewayId)
                    .Distinct(StringComparer.Ordinal).Count() != items.Length ||
                items.Select(item => (
                        item.Endpoint.Address,
                        item.Endpoint.Port,
                        item.Endpoint.Protocol))
                    .Distinct().Count() != items.Length)
            {
                throw new TunnelBrokerException(
                    "tunnel_endpoint_discovery_duplicate",
                    "Tunnel endpoint discovery contains duplicate identities or tuples.");
            }

            return new TunnelGatewayEndpointDiscovery(
                generatedAt,
                deviceId,
                items);
        }
        catch (TunnelBrokerException)
        {
            throw;
        }
        catch (OidcProtocolException)
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_json_invalid",
                "Tunnel endpoint discovery is not strict JSON.");
        }
    }

    private static TunnelGatewayEndpointCandidate ParseEndpointCandidate(
        JsonElement item,
        DateTimeOffset now)
    {
        item = StrictJson.RequireObject(item, "Tunnel gateway endpoint");
        RequireExactProperties(
            item,
            "gateway_id",
            "protocol",
            "host",
            "port",
            "nat_traversal_port",
            "security_profiles",
            "active_sessions",
            "maximum_sessions",
            "policy_generation",
            "lease_expires_at");
        var gatewayId = StrictJson.RequiredString(item, "gateway_id", 100);
        var protocolText = StrictJson.RequiredString(item, "protocol", 20);
        var host = StrictJson.RequiredString(item, "host", 64);
        var port = StrictJson.RequiredInteger(item, "port");
        var natTraversalPort = ParseNullableUdpPort(item, "nat_traversal_port");
        var securityProfiles = RequiredStringArray(item, "security_profiles", 8, 100);
        var activeSessions = StrictJson.RequiredInteger(item, "active_sessions");
        var maximumSessions = StrictJson.RequiredInteger(item, "maximum_sessions");
        var policyGeneration = StrictJson.RequiredInteger(
            item,
            "policy_generation");
        var leaseText = StrictJson.RequiredString(item, "lease_expires_at", 64);
        var normalizedHost = ValidateEndpointHost(host);
        if (!GatewayIdPattern.IsMatch(gatewayId) ||
            !TryParseCanonicalUtcTimestamp(leaseText, out var leaseExpiresAt) ||
            port is < 1 or > ushort.MaxValue ||
            activeSessions < 0 ||
            maximumSessions is < 1 or > 1_000_000 ||
            activeSessions >= maximumSessions ||
            policyGeneration is < 1 or > MaximumSafeInteger ||
            leaseExpiresAt <= now ||
            leaseExpiresAt > now.AddSeconds(125) ||
            protocolText is not ("ikev2" or "udp" or "tcp") ||
            (protocolText == "ikev2" && (
                port != 500 ||
                natTraversalPort != 4500 ||
                !securityProfiles.Contains(
                    "ikev2-classical-p384-aes256gcm-sha384-v1",
                    StringComparer.Ordinal) ||
                securityProfiles.Any(profile =>
                    profile.Contains("hybrid", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(
                        profile,
                        "ikev2-hybrid-mlkem768-aes256gcm-sha384-v1",
                        StringComparison.Ordinal)))) ||
            (protocolText != "ikev2" && (
                natTraversalPort is not null ||
                securityProfiles.Length != 0)))
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_item_invalid",
                "A discovered tunnel gateway endpoint is outside accepted bounds.");
        }

        return new TunnelGatewayEndpointCandidate(
            new TunnelGatewayEndpoint(
                gatewayId,
                normalizedHost,
                checked((ushort)port),
                protocolText switch
                {
                    "ikev2" => TunnelTransportProtocol.Ikev2,
                    "udp" => TunnelTransportProtocol.Udp,
                    _ => TunnelTransportProtocol.Tcp,
                }),
            natTraversalPort,
            securityProfiles,
            checked((int)activeSessions),
            checked((int)maximumSessions),
            policyGeneration,
            leaseExpiresAt);
    }

    private static string[] RequiredStringArray(
        JsonElement element,
        string propertyName,
        int maximumItems,
        int maximumItemLength)
    {
        if (!element.TryGetProperty(propertyName, out var property) ||
            property.ValueKind != JsonValueKind.Array ||
            property.GetArrayLength() > maximumItems)
        {
            throw new OidcProtocolException(
                "json_array_required",
                $"Required property {propertyName} is missing or invalid.");
        }

        var values = new string[property.GetArrayLength()];
        var index = 0;
        foreach (var item in property.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                throw new OidcProtocolException(
                    "json_array_string_required",
                    $"Required property {propertyName} contains a non-string value.");
            }

            var value = item.GetString();
            if (string.IsNullOrWhiteSpace(value) ||
                value.Length > maximumItemLength ||
                value.Any(char.IsControl))
            {
                throw new OidcProtocolException(
                    "json_array_string_invalid",
                    $"Required property {propertyName} contains an invalid string value.");
            }

            values[index++] = value;
        }

        if (values.Length != values.Distinct(StringComparer.Ordinal).Count())
        {
            throw new OidcProtocolException(
                "json_array_duplicate",
                $"Required property {propertyName} contains duplicate values.");
        }

        return values;
    }

    private static ushort? ParseNullableUdpPort(
        JsonElement item,
        string propertyName)
    {
        if (!item.TryGetProperty(propertyName, out var property))
        {
            throw new OidcProtocolException(
                "json_integer_required",
                $"Required property {propertyName} is missing.");
        }

        if (property.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (property.ValueKind != JsonValueKind.Number ||
            !property.TryGetInt32(out var value) ||
            value is < 1 or > ushort.MaxValue)
        {
            throw new OidcProtocolException(
                "json_integer_required",
                $"Required property {propertyName} is not a valid UDP port.");
        }

        return checked((ushort)value);
    }

    private static void RequireExactProperties(
        JsonElement element,
        params string[] required)
    {
        var expected = required.ToHashSet(StringComparer.Ordinal);
        if (element.EnumerateObject().Any(property =>
                !expected.Remove(property.Name)) ||
            expected.Count != 0)
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_json_invalid",
                "Tunnel endpoint discovery contains missing or unknown members.");
        }
    }

    private TunnelBrokerAssertion ParseResponse(
        ReadOnlyMemory<byte> responseBytes,
        TunnelAssertionRequest request)
    {
        try
        {
            return ParseResponseCore(responseBytes, request);
        }
        catch (OidcProtocolException)
        {
            throw new TunnelBrokerException(
                "tunnel_broker_json_invalid",
                "The tunnel broker response is not strict JSON.");
        }
    }

    private TunnelBrokerAssertion ParseResponseCore(
        ReadOnlyMemory<byte> responseBytes,
        TunnelAssertionRequest request)
    {
        using var document = StrictJson.Parse(responseBytes, maximumDepth: 8);
        {
            var root = StrictJson.RequireObject(
                document.RootElement,
                "Tunnel broker response");
            RequireExactBrokerResponseProperties(root);
            var assertion = StrictJson.RequiredString(root, "assertion", 32 * 1024);
            var assertionIdText = StrictJson.RequiredString(root, "assertion_id", 64);
            var expiresAtText = StrictJson.RequiredString(root, "expires_at", 64);
            var gatewayId = StrictJson.RequiredString(root, "gateway_id", 100);
            var deviceIdText = StrictJson.RequiredString(root, "device_id", 64);
            var applicationIdText = StrictJson.RequiredString(
                root,
                "application_id",
                64);
            var policyGeneration = StrictJson.RequiredInteger(root, "policy_generation");
            var protectedNetworks = RequiredStringArray(
                root,
                "protected_networks",
                1,
                32);
            var protectedDnsServers = RequiredStringArray(
                root,
                "protected_dns_servers",
                1,
                15);
            if (!AssertionPattern.IsMatch(assertion) ||
                !TryParseCanonicalUuid(assertionIdText, out var assertionId) ||
                assertionId == Guid.Empty ||
                !TryParseCanonicalUuid(deviceIdText, out var deviceId) ||
                deviceId != _transport.Binding.DeviceId ||
                !TryParseCanonicalUuid(applicationIdText, out var applicationId) ||
                applicationId != request.ApplicationId ||
                !GatewayIdPattern.IsMatch(gatewayId) ||
                !string.Equals(gatewayId, request.GatewayId, StringComparison.Ordinal) ||
                policyGeneration is < 1 or > MaximumSafeInteger ||
                protectedNetworks.Length != 1 ||
                !IsCanonicalProtectedIpv4Network(protectedNetworks[0]) ||
                protectedDnsServers.Length != 1 ||
                !IsUsableProtectedIpv4Address(protectedDnsServers[0]) ||
                !TryParseCanonicalUtcTimestamp(expiresAtText, out var expiresAt))
            {
                throw new TunnelBrokerException(
                    "tunnel_broker_response_binding_invalid",
                    "The tunnel broker response is malformed or bound to another request.");
            }

            var now = _timeProvider.GetUtcNow();
            if (expiresAt <= now.Subtract(TimeSpan.FromSeconds(5)) ||
                expiresAt > now.AddMinutes(2).AddSeconds(5))
            {
                throw new TunnelBrokerException(
                    "tunnel_broker_assertion_lifetime_invalid",
                    "The tunnel assertion lifetime is outside the server contract.");
            }

            return new TunnelBrokerAssertion(
                Encoding.ASCII.GetBytes(assertion),
                assertionId,
                deviceId,
                _transport.Binding.CertificateThumbprintSha256,
                applicationId,
                request.TunnelInstanceId,
                request.ClientNonce,
                gatewayId,
                policyGeneration,
                expiresAt,
                protectedNetworks,
                protectedDnsServers);
        }
    }

    private static void RequireExactBrokerResponseProperties(JsonElement root)
    {
        var expected = new HashSet<string>(
            [
                "assertion",
                "assertion_id",
                "application_id",
                "expires_at",
                "gateway_id",
                "device_id",
                "policy_generation",
                "protected_networks",
                "protected_dns_servers",
            ],
            StringComparer.Ordinal);
        if (root.EnumerateObject().Any(property =>
                !expected.Remove(property.Name)) ||
            expected.Count != 0)
        {
            throw new TunnelBrokerException(
                "tunnel_broker_json_invalid",
                "The tunnel broker response contains missing or unknown members.");
        }
    }

    private static bool IsCanonicalProtectedIpv4Network(string value)
    {
        var separator = value.IndexOf('/');
        if (separator <= 0 ||
            separator != value.LastIndexOf('/') ||
            !IPAddress.TryParse(value[..separator], out var parsed) ||
            parsed.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            !int.TryParse(
                value[(separator + 1)..],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var prefixLength) ||
            prefixLength is < 16 or > 30 ||
            !string.Equals(
                parsed.ToString(),
                value[..separator],
                StringComparison.Ordinal))
        {
            return false;
        }

        var address = parsed.GetAddressBytes();
        for (var bit = prefixLength; bit < 32; bit++)
        {
            if ((address[bit / 8] & (1 << (7 - (bit % 8)))) != 0)
            {
                return false;
            }
        }

        return IsUsableProtectedIpv4Address(parsed.ToString());
    }

    private static bool IsUsableProtectedIpv4Address(string value)
    {
        if (!IPAddress.TryParse(value, out var address) ||
            address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            !string.Equals(address.ToString(), value, StringComparison.Ordinal))
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        return !IPAddress.IsLoopback(address) &&
               !address.Equals(IPAddress.Any) &&
               !address.Equals(IPAddress.Broadcast) &&
               !address.Equals(IPAddress.None) &&
               bytes[0] is not 0 and < 224;
    }

    private static string ValidateEndpointHost(string host)
    {
        if (!IPAddress.TryParse(host, out var parsed))
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_item_invalid",
                "A discovered tunnel gateway endpoint host is not a literal IP address.");
        }

        var normalized = parsed.IsIPv4MappedToIPv6
            ? parsed.MapToIPv4()
            : parsed;
        var bytes = normalized.GetAddressBytes();
        var invalid = IPAddress.IsLoopback(normalized) ||
                      normalized.Equals(IPAddress.Any) ||
                      normalized.Equals(IPAddress.IPv6Any) ||
                      normalized.Equals(IPAddress.Broadcast) ||
                      normalized.IsIPv6Multicast ||
                      normalized.IsIPv6LinkLocal ||
                      (normalized.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 &&
                       normalized.ScopeId != 0) ||
                      (normalized.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                       (bytes[0] == 0 ||
                        bytes[0] >= 224 ||
                        (bytes[0] == 169 && bytes[1] == 254)));
        if (invalid)
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_item_invalid",
                "A discovered tunnel gateway endpoint host is not an unambiguous unicast address.");
        }

        var canonical = normalized.ToString();
        if (!string.Equals(host, canonical, StringComparison.Ordinal))
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_discovery_item_invalid",
                "A discovered tunnel gateway endpoint host is not canonical.");
        }

        return canonical;
    }

    private static bool TryParseCanonicalUtcTimestamp(
        string value,
        out DateTimeOffset timestamp)
    {
        timestamp = default;
        if (!DateTimeOffset.TryParseExact(
                value,
                CanonicalUtcTimestampFormat,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var parsed))
        {
            return false;
        }

        parsed = parsed.ToUniversalTime();
        if (!string.Equals(
                parsed.ToString(
                    CanonicalUtcTimestampFormat,
                    CultureInfo.InvariantCulture),
                value,
                StringComparison.Ordinal))
        {
            return false;
        }

        timestamp = parsed;
        return true;
    }

    private static bool TryParseCanonicalUuid(string? value, out Guid parsed) =>
        Guid.TryParseExact(value, "D", out parsed);
}
