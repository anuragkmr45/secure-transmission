using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecureTransmission.Client.Authentication;
using SecureTransmission.Client.Platform.Windows.Security;

namespace SecureTransmission.Client.Platform.Windows.Authentication;

internal sealed record OidcRelyingPartyPolicy(
    Uri Issuer,
    string ClientId,
    string AccessTokenAudience,
    Uri RedirectUri,
    IReadOnlyCollection<string> Scopes,
    IReadOnlyCollection<string> AllowedAcrValues,
    IReadOnlyCollection<string> RequiredMfaMethods,
    string SecurityEpochClaim,
    TimeSpan AuthorizationLifetime,
    TimeSpan ClockSkew,
    TimeSpan MaximumTokenLifetime,
    TimeSpan MaximumMfaAge,
    TimeSpan HttpTimeout,
    Uri? SessionSignOutEndpoint = null,
    Uri? AccessPortalUri = null)
{
    private static readonly Regex ClaimNamePattern =
        new("^[A-Za-z][A-Za-z0-9_.:-]{0,63}$", RegexOptions.CultureInvariant);
    private static readonly Regex AuthenticationMethodPattern =
        new("^[a-z0-9][a-z0-9_-]{1,31}$", RegexOptions.CultureInvariant);

    public void Validate(PinnedTlsPolicy tlsPolicy)
    {
        ArgumentNullException.ThrowIfNull(tlsPolicy);
        tlsPolicy.ValidateEndpoint(Issuer, nameof(Issuer));
        tlsPolicy.ValidateEndpoint(
            EffectiveSessionSignOutEndpoint,
            nameof(SessionSignOutEndpoint));
        tlsPolicy.ValidateEndpoint(EffectiveAccessPortalUri, nameof(AccessPortalUri));
        if (!HasSameOrigin(Issuer, EffectiveSessionSignOutEndpoint) ||
            !HasSameOrigin(Issuer, EffectiveAccessPortalUri) ||
            !string.Equals(
                EffectiveSessionSignOutEndpoint.AbsolutePath,
                "/api/v1/client/session/signout",
                StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(EffectiveSessionSignOutEndpoint.Query) ||
            !string.Equals(
                EffectiveAccessPortalUri.AbsolutePath,
                "/access/",
                StringComparison.Ordinal) ||
            !string.Equals(
                EffectiveAccessPortalUri.Query,
                "?prompt=login",
                StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "OIDC sign-out and access portal endpoints must use the commissioned origin and exact paths.");
        }
        if (!string.IsNullOrEmpty(Issuer.Query))
        {
            throw new ArgumentException("The OIDC issuer must not contain a query.");
        }

        if (string.IsNullOrWhiteSpace(ClientId) || ClientId.Length > 256 ||
            string.IsNullOrWhiteSpace(AccessTokenAudience) || AccessTokenAudience.Length > 256)
        {
            throw new ArgumentException("OIDC audiences are missing or too long.");
        }

        if (string.Equals(ClientId, AccessTokenAudience, StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "The OIDC client ID and access-token audience must be distinct.");
        }

        var flowConfiguration = new OidcClientConfiguration(
            Issuer,
            Issuer,
            ClientId,
            RedirectUri,
            Scopes,
            AuthorizationLifetime);
        flowConfiguration.Validate();
        if (Scopes.Contains("offline_access", StringComparer.Ordinal))
        {
            throw new ArgumentException(
                "The VPN client does not request refresh tokens.");
        }

        ValidateUniqueTokens(Scopes, 16, 128, nameof(Scopes));
        ValidateUniqueTokens(AllowedAcrValues, 16, 256, nameof(AllowedAcrValues));
        ValidateUniqueTokens(RequiredMfaMethods, 8, 32, nameof(RequiredMfaMethods));
        if (RequiredMfaMethods.Any(method => !AuthenticationMethodPattern.IsMatch(method)))
        {
            throw new ArgumentException(
                "A required MFA method has an invalid format.");
        }

        if (!ClaimNamePattern.IsMatch(SecurityEpochClaim))
        {
            throw new ArgumentException(
                "The security-epoch claim name is invalid.");
        }

        if (ClockSkew < TimeSpan.Zero || ClockSkew > TimeSpan.FromMinutes(2) ||
            MaximumTokenLifetime < TimeSpan.FromSeconds(30) ||
            MaximumTokenLifetime > TimeSpan.FromMinutes(10) ||
            MaximumMfaAge <= TimeSpan.Zero ||
            MaximumMfaAge > TimeSpan.FromHours(8) ||
            HttpTimeout < TimeSpan.FromSeconds(2) ||
            HttpTimeout > TimeSpan.FromSeconds(30))
        {
            throw new ArgumentException(
                "OIDC time bounds exceed the supported fail-closed limits.");
        }
    }

    public Uri EffectiveSessionSignOutEndpoint =>
        SessionSignOutEndpoint ?? RelativeToIssuerOrigin("api/v1/client/session/signout");

    public Uri EffectiveAccessPortalUri =>
        AccessPortalUri ?? RelativeToIssuerOrigin("access/?prompt=login");

    private Uri RelativeToIssuerOrigin(string relative) =>
        new(new Uri(Issuer.GetLeftPart(UriPartial.Authority) + "/"), relative);

    private static bool HasSameOrigin(Uri left, Uri right) =>
        string.Equals(left.Scheme, right.Scheme, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.IdnHost, right.IdnHost, StringComparison.OrdinalIgnoreCase) &&
        left.Port == right.Port;

    private static void ValidateUniqueTokens(
        IReadOnlyCollection<string> values,
        int maximumCount,
        int maximumLength,
        string parameterName)
    {
        ArgumentNullException.ThrowIfNull(values);
        if (values.Count is < 1 ||
            values.Count > maximumCount ||
            values.Any(value =>
                string.IsNullOrWhiteSpace(value) ||
                value.Length > maximumLength ||
                value.Any(char.IsControl)) ||
            values.Distinct(StringComparer.Ordinal).Count() != values.Count)
        {
            throw new ArgumentException(
                "The collection contains missing, duplicate, or oversized values.",
                parameterName);
        }
    }
}

internal sealed record OidcDiscoveryDocument(
    Uri Issuer,
    Uri AuthorizationEndpoint,
    Uri TokenEndpoint,
    Uri JwksUri);

/// <summary>
/// Carries the two short-lived OIDC tokens only between exchange and
/// validation. Its string representation never includes either token.
/// </summary>
internal sealed class OidcTokenEnvelope
{
    public OidcTokenEnvelope(string accessToken, string idToken, int expiresInSeconds)
    {
        AccessToken = accessToken;
        IdToken = idToken;
        ExpiresInSeconds = expiresInSeconds;
    }

    public string AccessToken { get; }

    public string IdToken { get; }

    public int ExpiresInSeconds { get; }

    public override string ToString() => "OidcTokenEnvelope { <redacted> }";
}

internal sealed class OidcProtocolException : InvalidOperationException
{
    public OidcProtocolException(string safeCode, string message)
        : base(message)
    {
        SafeCode = safeCode;
    }

    public string SafeCode { get; }
}

internal sealed class OidcProtocolClient
{
    private const int MaximumDiscoveryBytes = 64 * 1024;
    private const int MaximumJwksBytes = 256 * 1024;
    private const int MaximumTokenResponseBytes = 64 * 1024;
    private const int MaximumCompactTokenCharacters = 32 * 1024;

    private readonly HttpClient _httpClient;
    private readonly PinnedTlsPolicy _tlsPolicy;
    private readonly OidcRelyingPartyPolicy _policy;

    public OidcProtocolClient(
        HttpClient httpClient,
        PinnedTlsPolicy tlsPolicy,
        OidcRelyingPartyPolicy policy)
    {
        _httpClient = httpClient;
        _tlsPolicy = tlsPolicy;
        _policy = policy;
        _policy.Validate(_tlsPolicy);
    }

    public async Task<OidcDiscoveryDocument> GetDiscoveryAsync(
        CancellationToken cancellationToken)
    {
        var discoveryUri = new Uri(
            $"{_policy.Issuer.AbsoluteUri.TrimEnd('/')}/.well-known/openid-configuration",
            UriKind.Absolute);
        _tlsPolicy.ValidateEndpoint(discoveryUri, nameof(discoveryUri));
        using var request = new HttpRequestMessage(HttpMethod.Get, discoveryUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        var bytes = await SendForBoundedJsonAsync(
            request,
            MaximumDiscoveryBytes,
            "oidc_discovery",
            allowJwkSetMediaType: false,
            cancellationToken).ConfigureAwait(false);
        using var document = StrictJson.Parse(bytes, maximumDepth: 8);
        var root = StrictJson.RequireObject(document.RootElement, "OIDC discovery");
        var issuerText = StrictJson.RequiredString(root, "issuer", 2048);
        if (!string.Equals(issuerText, _policy.Issuer.AbsoluteUri, StringComparison.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_discovery_issuer_mismatch",
                "OIDC discovery returned an unexpected issuer.");
        }

        var issuer = StrictHttpsEndpoint(issuerText, "issuer");
        var authorizationEndpoint = StrictHttpsEndpoint(
            StrictJson.RequiredString(root, "authorization_endpoint", 2048),
            "authorization_endpoint");
        var tokenEndpoint = StrictHttpsEndpoint(
            StrictJson.RequiredString(root, "token_endpoint", 2048),
            "token_endpoint");
        var jwksUri = StrictHttpsEndpoint(
            StrictJson.RequiredString(root, "jwks_uri", 2048),
            "jwks_uri");
        return new OidcDiscoveryDocument(
            issuer,
            authorizationEndpoint,
            tokenEndpoint,
            jwksUri);
    }

    public OidcAuthorizationFlow CreateAuthorizationFlow(OidcDiscoveryDocument discovery)
    {
        ValidateDiscoveryBinding(discovery);
        return new OidcAuthorizationFlow(
            new OidcClientConfiguration(
                _policy.Issuer,
                discovery.AuthorizationEndpoint,
                _policy.ClientId,
                _policy.RedirectUri,
                _policy.Scopes,
                _policy.AuthorizationLifetime));
    }

    public async Task<OidcTokenEnvelope> ExchangeCodeAsync(
        OidcDiscoveryDocument discovery,
        AuthorizationCodeGrant grant,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ValidateDiscoveryBinding(discovery);
        if (grant.RedirectUri != _policy.RedirectUri)
        {
            throw new OidcProtocolException(
                "oidc_redirect_binding_mismatch",
                "The authorization grant is not bound to the configured redirect URI.");
        }

        using var content = new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("grant_type", "authorization_code"),
            new KeyValuePair<string, string>("client_id", _policy.ClientId),
            new KeyValuePair<string, string>("code", grant.Code),
            new KeyValuePair<string, string>("code_verifier", grant.CodeVerifier),
            new KeyValuePair<string, string>("redirect_uri", _policy.RedirectUri.AbsoluteUri),
        ]);
        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint)
        {
            Content = content,
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        var bytes = await SendForBoundedJsonAsync(
            request,
            MaximumTokenResponseBytes,
            "oidc_token",
            allowJwkSetMediaType: false,
            cancellationToken).ConfigureAwait(false);
        using var document = StrictJson.Parse(bytes, maximumDepth: 8);
        var root = StrictJson.RequireObject(document.RootElement, "OIDC token response");
        if (root.TryGetProperty("error", out _))
        {
            throw new OidcProtocolException(
                "oidc_token_rejected",
                "The OIDC provider rejected the authorization code.");
        }

        if (root.TryGetProperty("refresh_token", out _))
        {
            throw new OidcProtocolException(
                "oidc_refresh_token_forbidden",
                "The OIDC provider returned a refresh token that this client does not accept.");
        }

        var tokenType = StrictJson.RequiredString(root, "token_type", 32);
        if (!string.Equals(tokenType, "Bearer", StringComparison.OrdinalIgnoreCase))
        {
            throw new OidcProtocolException(
                "oidc_token_type_invalid",
                "The OIDC token type is not Bearer.");
        }

        var accessToken = StrictJson.RequiredString(
            root,
            "access_token",
            MaximumCompactTokenCharacters);
        var idToken = StrictJson.RequiredString(
            root,
            "id_token",
            MaximumCompactTokenCharacters);
        if (string.Equals(accessToken, idToken, StringComparison.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_token_alias_rejected",
                "The access token and ID token must be distinct.");
        }

        var expiresIn = StrictJson.RequiredInteger(root, "expires_in");
        if (expiresIn is < 30 or > 600)
        {
            throw new OidcProtocolException(
                "oidc_token_lifetime_invalid",
                "The OIDC token response lifetime is outside the accepted bounds.");
        }

        return new OidcTokenEnvelope(accessToken, idToken, checked((int)expiresIn));
    }

    public async Task<OidcKeySet> GetKeySetAsync(
        OidcDiscoveryDocument discovery,
        CancellationToken cancellationToken)
    {
        ValidateDiscoveryBinding(discovery);
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.JwksUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        var bytes = await SendForBoundedJsonAsync(
            request,
            MaximumJwksBytes,
            "oidc_jwks",
            allowJwkSetMediaType: true,
            cancellationToken).ConfigureAwait(false);
        return OidcKeySet.Parse(bytes);
    }

    private async Task<byte[]> SendForBoundedJsonAsync(
        HttpRequestMessage request,
        int maximumBytes,
        string operation,
        bool allowJwkSetMediaType,
        CancellationToken cancellationToken)
    {
        _tlsPolicy.ValidateEndpoint(request.RequestUri!, nameof(request));
        PinnedHttpClientFactory.RequireExactHttp2(request);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_policy.HttpTimeout);
        HttpResponseMessage response;
        try
        {
            response = await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new OidcProtocolException(
                $"{operation}_timeout",
                "The OIDC endpoint did not respond within the configured timeout.");
        }
        catch (HttpRequestException exception)
        {
            throw new OidcProtocolException(
                $"{operation}_transport_failed",
                $"The OIDC endpoint transport failed ({exception.HttpRequestError}).");
        }

        using (response)
        {
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new OidcProtocolException(
                    $"{operation}_http_{(int)response.StatusCode}",
                    "The OIDC endpoint returned an unsuccessful status.");
            }

            var mediaType = response.Content.Headers.ContentType?.MediaType;
            if (!string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase) &&
                !(allowJwkSetMediaType &&
                  string.Equals(
                      mediaType,
                      "application/jwk-set+json",
                      StringComparison.OrdinalIgnoreCase)))
            {
                throw new OidcProtocolException(
                    $"{operation}_content_type",
                    "The OIDC endpoint returned an unexpected content type.");
            }

            return await BoundedHttpContent.ReadAsync(
                response.Content,
                maximumBytes,
                operation,
                timeout.Token).ConfigureAwait(false);
        }
    }

    private Uri StrictHttpsEndpoint(string value, string propertyName)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var endpoint))
        {
            throw new OidcProtocolException(
                "oidc_discovery_endpoint_invalid",
                $"OIDC discovery property {propertyName} is not an absolute URI.");
        }

        try
        {
            _tlsPolicy.ValidateEndpoint(endpoint, propertyName);
        }
        catch (ArgumentException)
        {
            throw new OidcProtocolException(
                "oidc_discovery_endpoint_invalid",
                $"OIDC discovery property {propertyName} is outside the pinned TLS origin.");
        }

        return endpoint;
    }

    private void ValidateDiscoveryBinding(OidcDiscoveryDocument discovery)
    {
        ArgumentNullException.ThrowIfNull(discovery);
        if (discovery.Issuer != _policy.Issuer)
        {
            throw new OidcProtocolException(
                "oidc_discovery_binding_mismatch",
                "OIDC discovery is not bound to the configured issuer.");
        }

        _tlsPolicy.ValidateEndpoint(discovery.AuthorizationEndpoint, nameof(discovery));
        _tlsPolicy.ValidateEndpoint(discovery.TokenEndpoint, nameof(discovery));
        _tlsPolicy.ValidateEndpoint(discovery.JwksUri, nameof(discovery));
    }
}

internal static class BoundedHttpContent
{
    public static async Task<byte[]> ReadAsync(
        HttpContent content,
        int maximumBytes,
        string operation,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBytes);

        if (content.Headers.ContentLength is > 0 &&
            content.Headers.ContentLength > maximumBytes)
        {
            throw new OidcProtocolException(
                $"{operation}_response_too_large",
                "The endpoint response exceeded the configured size limit.");
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream(Math.Min(maximumBytes, 16 * 1024));
        var chunk = new byte[8 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > maximumBytes)
            {
                throw new OidcProtocolException(
                    $"{operation}_response_too_large",
                    "The endpoint response exceeded the configured size limit.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}

internal static class StrictJson
{
    public static JsonDocument Parse(ReadOnlyMemory<byte> utf8Json, int maximumDepth)
    {
        try
        {
            var document = JsonDocument.Parse(
                utf8Json,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = maximumDepth,
                });
            EnsureNoDuplicateProperties(document.RootElement);
            return document;
        }
        catch (JsonException exception)
        {
            throw new OidcProtocolException(
                "json_invalid",
                $"The security protocol returned invalid JSON ({exception.GetType().Name}).");
        }
    }

    public static JsonElement RequireObject(JsonElement element, string description)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new OidcProtocolException(
                "json_object_required",
                $"{description} must be a JSON object.");
        }

        return element;
    }

    public static string RequiredString(JsonElement element, string propertyName, int maximumLength)
    {
        if (!element.TryGetProperty(propertyName, out var property) ||
            property.ValueKind != JsonValueKind.String)
        {
            throw new OidcProtocolException(
                "json_string_required",
                $"Required property {propertyName} is missing or invalid.");
        }

        var value = property.GetString();
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > maximumLength ||
            value.Any(char.IsControl))
        {
            throw new OidcProtocolException(
                "json_string_invalid",
                $"Required property {propertyName} is empty or oversized.");
        }

        return value;
    }

    public static long RequiredInteger(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var property) ||
            property.ValueKind != JsonValueKind.Number ||
            !property.TryGetInt64(out var value))
        {
            throw new OidcProtocolException(
                "json_integer_required",
                $"Required property {propertyName} is missing or invalid.");
        }

        return value;
    }

    public static byte[] Base64UrlDecode(string encoded, int maximumBytes, string description)
    {
        if (string.IsNullOrEmpty(encoded) ||
            encoded.Length > checked(maximumBytes * 2) ||
            encoded.Any(character =>
                !char.IsAsciiLetterOrDigit(character) &&
                character is not ('-' or '_')))
        {
            throw new OidcProtocolException(
                "base64url_invalid",
                $"{description} is not canonical base64url.");
        }

        try
        {
            var padding = (encoded.Length % 4) switch
            {
                0 => string.Empty,
                2 => "==",
                3 => "=",
                _ => throw new FormatException(),
            };
            var decoded = Convert.FromBase64String(
                encoded.Replace('-', '+').Replace('_', '/') + padding);
            if (decoded.Length > maximumBytes ||
                !string.Equals(Base64UrlEncode(decoded), encoded, StringComparison.Ordinal))
            {
                throw new FormatException();
            }

            return decoded;
        }
        catch (FormatException)
        {
            throw new OidcProtocolException(
                "base64url_invalid",
                $"{description} is not canonical base64url.");
        }
    }

    public static string Base64UrlEncode(ReadOnlySpan<byte> value) =>
        Convert.ToBase64String(value)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static void EnsureNoDuplicateProperties(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name))
                    {
                        throw new JsonException("Duplicate JSON member.");
                    }

                    EnsureNoDuplicateProperties(property.Value);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    EnsureNoDuplicateProperties(item);
                }

                break;
        }
    }
}
