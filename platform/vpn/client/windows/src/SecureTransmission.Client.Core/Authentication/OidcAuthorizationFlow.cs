using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace SecureTransmission.Client.Authentication;

internal sealed record OidcClientConfiguration(
    Uri Issuer,
    Uri AuthorizationEndpoint,
    string ClientId,
    Uri RedirectUri,
    IReadOnlyCollection<string> Scopes,
    TimeSpan AuthorizationLifetime)
{
    public void Validate()
    {
        RequireHttpsAbsoluteUri(Issuer, nameof(Issuer));
        RequireHttpsAbsoluteUri(AuthorizationEndpoint, nameof(AuthorizationEndpoint));

        if (string.IsNullOrWhiteSpace(ClientId) || ClientId.Length > 256)
        {
            throw new ArgumentException("The OIDC client ID is missing or too long.", nameof(ClientId));
        }

        if (!RedirectUri.IsAbsoluteUri ||
            !RedirectUri.IsLoopback ||
            !System.Net.IPAddress.TryParse(RedirectUri.Host, out var redirectAddress) ||
            !System.Net.IPAddress.IsLoopback(redirectAddress) ||
            !string.Equals(RedirectUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(RedirectUri.Query) ||
            !string.IsNullOrEmpty(RedirectUri.Fragment) ||
            !string.IsNullOrEmpty(RedirectUri.UserInfo))
        {
            throw new ArgumentException(
                "The native-client redirect URI must be an exact HTTP loopback URI without query, fragment, or user information.",
                nameof(RedirectUri));
        }

        if (AuthorizationLifetime <= TimeSpan.Zero || AuthorizationLifetime > TimeSpan.FromMinutes(10))
        {
            throw new ArgumentOutOfRangeException(
                nameof(AuthorizationLifetime),
                "Authorization state must expire within ten minutes.");
        }

        if (!Scopes.Contains("openid", StringComparer.Ordinal) ||
            Scopes.Count == 0 ||
            Scopes.Any(scope => string.IsNullOrWhiteSpace(scope) || scope.Any(char.IsWhiteSpace)))
        {
            throw new ArgumentException(
                "OIDC scopes must include 'openid' and each scope must be a single non-empty token.",
                nameof(Scopes));
        }
    }

    private static void RequireHttpsAbsoluteUri(Uri uri, string parameterName)
    {
        if (!uri.IsAbsoluteUri ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new ArgumentException($"{parameterName} must be an absolute HTTPS URI.", parameterName);
        }
    }
}

internal sealed record AuthorizationRequest(Uri AuthorizationUri, DateTimeOffset ExpiresAt);

/// <summary>
/// A short-lived, one-use authorization-code grant. ToString deliberately
/// redacts both secrets; callers must never log its properties.
/// </summary>
internal sealed class AuthorizationCodeGrant
{
    internal AuthorizationCodeGrant(
        string code,
        string codeVerifier,
        string nonce,
        Uri redirectUri)
    {
        Code = code;
        CodeVerifier = codeVerifier;
        Nonce = nonce;
        RedirectUri = redirectUri;
    }

    public string Code { get; }

    public string CodeVerifier { get; }

    public string Nonce { get; }

    public Uri RedirectUri { get; }

    public override string ToString() => "AuthorizationCodeGrant { <redacted> }";
}

/// <summary>
/// Owns PKCE verifier, state, and nonce inside the privileged process. The UI
/// receives only the authorization URI and opens it in the system browser.
/// </summary>
internal sealed class OidcAuthorizationFlow
{
    private const int StateBytes = 32;
    private const int NonceBytes = 32;
    private const int VerifierBytes = 64;
    private const int MaximumOutstandingSessions = 32;

    private readonly OidcClientConfiguration _configuration;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, PendingAuthorization> _pending =
        new(StringComparer.Ordinal);

    public OidcAuthorizationFlow(
        OidcClientConfiguration configuration,
        TimeProvider? timeProvider = null)
    {
        configuration.Validate();
        _configuration = configuration;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public AuthorizationRequest Begin()
    {
        PruneExpired();
        if (_pending.Count >= MaximumOutstandingSessions)
        {
            throw new InvalidOperationException("Too many interactive sign-in attempts are outstanding.");
        }

        var state = Base64Url(RandomNumberGenerator.GetBytes(StateBytes));
        var nonce = Base64Url(RandomNumberGenerator.GetBytes(NonceBytes));
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(VerifierBytes));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var expiresAt = _timeProvider.GetUtcNow().Add(_configuration.AuthorizationLifetime);

        if (!_pending.TryAdd(state, new PendingAuthorization(verifier, nonce, expiresAt)))
        {
            throw new CryptographicException("A cryptographically random OIDC state collision occurred.");
        }

        var parameters = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["response_type"] = "code",
            ["response_mode"] = "query",
            ["client_id"] = _configuration.ClientId,
            ["redirect_uri"] = _configuration.RedirectUri.AbsoluteUri,
            ["scope"] = string.Join(' ', _configuration.Scopes),
            ["state"] = state,
            ["nonce"] = nonce,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
        };

        return new AuthorizationRequest(
            AppendQuery(_configuration.AuthorizationEndpoint, parameters),
            expiresAt);
    }

    public AuthorizationCodeGrant Complete(Uri callbackUri)
    {
        ArgumentNullException.ThrowIfNull(callbackUri);
        EnsureExactRedirect(callbackUri);

        var query = ParseQuery(callbackUri.Query);
        if (!query.TryGetValue("state", out var state) || string.IsNullOrWhiteSpace(state))
        {
            throw new InvalidOperationException("The OIDC callback did not contain state.");
        }

        if (!_pending.TryRemove(state, out var pending))
        {
            throw new InvalidOperationException("The OIDC callback state is unknown, expired, or already used.");
        }

        if (pending.ExpiresAt <= _timeProvider.GetUtcNow())
        {
            throw new InvalidOperationException("The OIDC callback state has expired.");
        }

        if (query.TryGetValue("error", out var error))
        {
            var safeError = error is "access_denied" or "login_required" or "interaction_required"
                ? error
                : "authorization_failed";
            throw new InvalidOperationException($"OIDC authorization failed: {safeError}.");
        }

        if (!query.TryGetValue("code", out var code) ||
            string.IsNullOrWhiteSpace(code) ||
            code.Length > 4096)
        {
            throw new InvalidOperationException("The OIDC callback did not contain a valid authorization code.");
        }

        return new AuthorizationCodeGrant(
            code,
            pending.CodeVerifier,
            pending.Nonce,
            _configuration.RedirectUri);
    }

    internal int OutstandingSessionCount => _pending.Count;

    private void PruneExpired()
    {
        var now = _timeProvider.GetUtcNow();
        foreach (var pair in _pending)
        {
            if (pair.Value.ExpiresAt <= now)
            {
                _pending.TryRemove(pair.Key, out _);
            }
        }
    }

    private void EnsureExactRedirect(Uri callback)
    {
        if (!callback.IsAbsoluteUri ||
            !string.Equals(callback.Scheme, _configuration.RedirectUri.Scheme, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(callback.Host, _configuration.RedirectUri.Host, StringComparison.OrdinalIgnoreCase) ||
            callback.Port != _configuration.RedirectUri.Port ||
            !string.Equals(callback.AbsolutePath, _configuration.RedirectUri.AbsolutePath, StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(callback.Fragment) ||
            !string.IsNullOrEmpty(callback.UserInfo))
        {
            throw new InvalidOperationException("The OIDC callback URI did not match the registered redirect URI.");
        }
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var component in query.TrimStart('?').Split(
                     '&',
                     StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var separator = component.IndexOf('=');
            var encodedName = separator < 0 ? component : component[..separator];
            var encodedValue = separator < 0 ? string.Empty : component[(separator + 1)..];
            var name = Uri.UnescapeDataString(encodedName.Replace("+", "%20", StringComparison.Ordinal));
            var value = Uri.UnescapeDataString(encodedValue.Replace("+", "%20", StringComparison.Ordinal));
            if (!values.TryAdd(name, value))
            {
                throw new InvalidOperationException("The OIDC callback contained a duplicate query parameter.");
            }
        }

        return values;
    }

    private static Uri AppendQuery(Uri baseUri, IReadOnlyDictionary<string, string> parameters)
    {
        var encoded = string.Join(
            '&',
            parameters.Select(pair =>
                $"{Uri.EscapeDataString(pair.Key)}={Uri.EscapeDataString(pair.Value)}"));
        var builder = new UriBuilder(baseUri)
        {
            Query = string.IsNullOrEmpty(baseUri.Query)
                ? encoded
                : $"{baseUri.Query.TrimStart('?')}&{encoded}",
        };
        return builder.Uri;
    }

    private static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private sealed record PendingAuthorization(
        string CodeVerifier,
        string Nonce,
        DateTimeOffset ExpiresAt);
}
