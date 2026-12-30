using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using SecureTransmission.Client.Platform.Windows.Security;

namespace SecureTransmission.Client.Platform.Windows.Authentication;

internal enum OidcKeyKind
{
    Unsupported,
    Rsa,
    Ed25519,
}

internal sealed record OidcVerificationKey(
    string KeyId,
    string Algorithm,
    OidcKeyKind Kind,
    byte[] PrimaryMaterial,
    byte[] SecondaryMaterial);

internal sealed class OidcKeySet
{
    private const int MaximumKeys = 64;
    private static readonly Regex KeyIdPattern =
        new("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", RegexOptions.CultureInvariant);

    private readonly IReadOnlyDictionary<string, OidcVerificationKey> _keys;

    private OidcKeySet(IReadOnlyDictionary<string, OidcVerificationKey> keys)
    {
        _keys = keys;
    }

    public static OidcKeySet Parse(ReadOnlyMemory<byte> utf8Json)
    {
        using var document = StrictJson.Parse(utf8Json, maximumDepth: 12);
        var root = StrictJson.RequireObject(document.RootElement, "OIDC JWKS");
        if (!root.TryGetProperty("keys", out var keysElement) ||
            keysElement.ValueKind != JsonValueKind.Array)
        {
            throw new OidcProtocolException(
                "oidc_jwks_keys_missing",
                "The OIDC JWKS does not contain a keys array.");
        }

        var values = keysElement.EnumerateArray().ToArray();
        if (values.Length is < 1 or > MaximumKeys)
        {
            throw new OidcProtocolException(
                "oidc_jwks_key_count",
                "The OIDC JWKS key count is outside the accepted bounds.");
        }

        var keys = new Dictionary<string, OidcVerificationKey>(StringComparer.Ordinal);
        foreach (var element in values)
        {
            var keyObject = StrictJson.RequireObject(element, "OIDC JWK");
            var keyId = StrictJson.RequiredString(keyObject, "kid", 128);
            if (!KeyIdPattern.IsMatch(keyId) || keys.ContainsKey(keyId))
            {
                throw new OidcProtocolException(
                    "oidc_jwks_duplicate_or_invalid_kid",
                    "The OIDC JWKS contains a duplicate or invalid key identifier.");
            }

            var algorithm = StrictJson.RequiredString(keyObject, "alg", 16);
            var keyType = StrictJson.RequiredString(keyObject, "kty", 16);
            ValidateKeyPurpose(keyObject);
            var key = algorithm switch
            {
                "RS256" => ParseRsa(keyObject, keyId, keyType),
                "EdDSA" => ParseEd25519(keyObject, keyId, keyType),
                _ => new OidcVerificationKey(
                    keyId,
                    algorithm,
                    OidcKeyKind.Unsupported,
                    [],
                    []),
            };
            keys.Add(keyId, key);
        }

        return new OidcKeySet(keys);
    }

    public OidcVerificationKey GetRequired(string keyId, string algorithm)
    {
        if (!_keys.TryGetValue(keyId, out var key))
        {
            throw new OidcProtocolException(
                "oidc_token_unknown_kid",
                "The OIDC token references an unknown signing key.");
        }

        var expectedKind = algorithm switch
        {
            "RS256" => OidcKeyKind.Rsa,
            "EdDSA" => OidcKeyKind.Ed25519,
            _ => OidcKeyKind.Unsupported,
        };
        if (!string.Equals(key.Algorithm, algorithm, StringComparison.Ordinal) ||
            key.Kind != expectedKind)
        {
            throw new OidcProtocolException(
                "oidc_token_algorithm_key_mismatch",
                "The OIDC signing algorithm does not match the selected key.");
        }

        return key;
    }

    private static OidcVerificationKey ParseRsa(
        JsonElement element,
        string keyId,
        string keyType)
    {
        if (!string.Equals(keyType, "RSA", StringComparison.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_jwks_rsa_type_mismatch",
                "An RS256 key does not use the RSA key type.");
        }

        var modulus = StrictJson.Base64UrlDecode(
            StrictJson.RequiredString(element, "n", 2048),
            1024,
            "RSA modulus");
        var exponent = StrictJson.Base64UrlDecode(
            StrictJson.RequiredString(element, "e", 16),
            8,
            "RSA exponent");
        if (modulus.Length is < 256 or > 1024 ||
            modulus[0] == 0 ||
            exponent.Length is < 1 or > 4)
        {
            throw new OidcProtocolException(
                "oidc_jwks_rsa_parameters_invalid",
                "The OIDC RSA key parameters are outside accepted bounds.");
        }

        var exponentValue = exponent.Aggregate(
            0UL,
            (current, value) => checked((current << 8) | value));
        if (exponentValue < 3 || exponentValue % 2 == 0)
        {
            throw new OidcProtocolException(
                "oidc_jwks_rsa_exponent_invalid",
                "The OIDC RSA exponent is invalid.");
        }

        return new OidcVerificationKey(
            keyId,
            "RS256",
            OidcKeyKind.Rsa,
            modulus,
            exponent);
    }

    private static OidcVerificationKey ParseEd25519(
        JsonElement element,
        string keyId,
        string keyType)
    {
        if (!string.Equals(keyType, "OKP", StringComparison.Ordinal) ||
            !string.Equals(
                StrictJson.RequiredString(element, "crv", 32),
                "Ed25519",
                StringComparison.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_jwks_eddsa_type_mismatch",
                "An EdDSA key must be an Ed25519 OKP key.");
        }

        var publicKey = StrictJson.Base64UrlDecode(
            StrictJson.RequiredString(element, "x", 128),
            64,
            "Ed25519 public key");
        if (publicKey.Length != Ed25519PublicKeyParameters.KeySize)
        {
            throw new OidcProtocolException(
                "oidc_jwks_eddsa_key_invalid",
                "The Ed25519 public key has an invalid size.");
        }

        return new OidcVerificationKey(
            keyId,
            "EdDSA",
            OidcKeyKind.Ed25519,
            publicKey,
            []);
    }

    private static void ValidateKeyPurpose(JsonElement element)
    {
        if (element.TryGetProperty("use", out var use) &&
            (use.ValueKind != JsonValueKind.String ||
             !string.Equals(use.GetString(), "sig", StringComparison.Ordinal)))
        {
            throw new OidcProtocolException(
                "oidc_jwks_key_use_invalid",
                "An OIDC verification key is not restricted to signatures.");
        }

        if (!element.TryGetProperty("key_ops", out var operations))
        {
            return;
        }

        if (operations.ValueKind != JsonValueKind.Array)
        {
            throw new OidcProtocolException(
                "oidc_jwks_key_ops_invalid",
                "OIDC key operations must be an array.");
        }

        var values = operations
            .EnumerateArray()
            .Select(value => value.ValueKind == JsonValueKind.String ? value.GetString() : null)
            .ToArray();
        if (values.Length == 0 ||
            values.Any(value => value is null) ||
            values.Distinct(StringComparer.Ordinal).Count() != values.Length ||
            !values.Contains("verify", StringComparer.Ordinal) ||
            values.Contains("sign", StringComparer.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_jwks_key_ops_invalid",
                "An OIDC verification key has unsafe key operations.");
        }
    }
}

/// <summary>
/// A short-lived bearer retained only in service memory. ToString never
/// reveals the token.
/// </summary>
internal sealed class OidcAccessToken
{
    public OidcAccessToken(string value)
    {
        Value = value;
    }

    public string Value { get; }

    public override string ToString() => "OidcAccessToken { <redacted> }";
}

internal sealed class OidcIdToken
{
    public OidcIdToken(string value)
    {
        Value = value;
    }

    public string Value { get; }

    public override string ToString() => "OidcIdToken { <redacted> }";
}

internal sealed record ValidatedOidcSession(
    Guid Subject,
    long SecurityEpoch,
    DateTimeOffset AuthenticatedAt,
    DateTimeOffset ExpiresAt,
    string AuthenticationContext,
    IReadOnlyCollection<string> AuthenticationMethods,
    OidcAccessToken AccessToken,
    OidcIdToken IdToken)
{
    public override string ToString() =>
        $"ValidatedOidcSession {{ Subject = {Subject}, SecurityEpoch = {SecurityEpoch}, <token-redacted> }}";
}

internal sealed class OidcTokenValidator
{
    private const int MaximumHeaderBytes = 8 * 1024;
    private const int MaximumPayloadBytes = 24 * 1024;
    private const int MaximumSignatureBytes = 1024;
    private const long MaximumSafeInteger = 9_007_199_254_740_991;
    private static readonly Regex KeyIdPattern =
        new("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", RegexOptions.CultureInvariant);
    private static readonly Regex SubjectUuidPattern =
        new("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$", RegexOptions.CultureInvariant);
    private static readonly Regex AuthenticationMethodPattern =
        new("^[a-z0-9][a-z0-9_-]{1,31}$", RegexOptions.CultureInvariant);

    private readonly OidcRelyingPartyPolicy _policy;
    private readonly TimeProvider _timeProvider;

    public OidcTokenValidator(
        OidcRelyingPartyPolicy policy,
        PinnedTlsPolicy tlsPolicy,
        TimeProvider? timeProvider = null)
    {
        policy.Validate(tlsPolicy);
        _policy = policy;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public ValidatedOidcSession Validate(
        OidcTokenEnvelope tokens,
        OidcKeySet keySet,
        string expectedNonce)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        ArgumentNullException.ThrowIfNull(keySet);
        if (string.IsNullOrWhiteSpace(expectedNonce) || expectedNonce.Length > 512)
        {
            throw new ArgumentException("The expected OIDC nonce is invalid.", nameof(expectedNonce));
        }

        var idClaims = ValidateToken(
            tokens.IdToken,
            keySet,
            TokenKind.Id,
            _policy.ClientId,
            expectedNonce);
        var accessClaims = ValidateToken(
            tokens.AccessToken,
            keySet,
            TokenKind.Access,
            _policy.AccessTokenAudience,
            expectedNonce: null);

        if (idClaims.Subject != accessClaims.Subject ||
            idClaims.SecurityEpoch != accessClaims.SecurityEpoch ||
            idClaims.AuthenticatedAt != accessClaims.AuthenticatedAt ||
            !string.Equals(
                idClaims.AuthenticationContext,
                accessClaims.AuthenticationContext,
                StringComparison.Ordinal) ||
            !idClaims.AuthenticationMethods.SequenceEqual(
                accessClaims.AuthenticationMethods,
                StringComparer.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_token_pair_binding_mismatch",
                "The OIDC access and ID token identity evidence does not match.");
        }

        var expiresAt = idClaims.ExpiresAt <= accessClaims.ExpiresAt
            ? idClaims.ExpiresAt
            : accessClaims.ExpiresAt;
        var now = _timeProvider.GetUtcNow();
        if (expiresAt > now.AddSeconds(tokens.ExpiresInSeconds).Add(_policy.ClockSkew))
        {
            throw new OidcProtocolException(
                "oidc_token_response_lifetime_mismatch",
                "The OIDC token response lifetime does not match the signed tokens.");
        }

        return new ValidatedOidcSession(
            idClaims.Subject,
            idClaims.SecurityEpoch,
            idClaims.AuthenticatedAt,
            expiresAt,
            idClaims.AuthenticationContext,
            idClaims.AuthenticationMethods,
            new OidcAccessToken(tokens.AccessToken),
            new OidcIdToken(tokens.IdToken));
    }

    private ValidatedClaims ValidateToken(
        string compactToken,
        OidcKeySet keySet,
        TokenKind kind,
        string expectedAudience,
        string? expectedNonce)
    {
        var parsed = ParseCompactToken(compactToken, kind);
        var key = keySet.GetRequired(parsed.KeyId, parsed.Algorithm);
        if (!VerifySignature(parsed, key))
        {
            throw new OidcProtocolException(
                "oidc_token_signature_invalid",
                "The OIDC token signature is invalid.");
        }

        using var payloadDocument = StrictJson.Parse(parsed.Payload, maximumDepth: 12);
        var payload = StrictJson.RequireObject(payloadDocument.RootElement, "OIDC token payload");
        return ValidateClaims(payload, kind, expectedAudience, expectedNonce);
    }

    private static ParsedCompactToken ParseCompactToken(string token, TokenKind kind)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 32 * 1024)
        {
            throw new OidcProtocolException(
                "oidc_token_compact_invalid",
                "The OIDC token is missing or oversized.");
        }

        var segments = token.Split('.');
        if (segments.Length != 3 || segments.Any(string.IsNullOrEmpty))
        {
            throw new OidcProtocolException(
                "oidc_token_compact_invalid",
                "The OIDC token is not a compact signed JWT.");
        }

        var headerBytes = StrictJson.Base64UrlDecode(
            segments[0],
            MaximumHeaderBytes,
            "JWT header");
        var payloadBytes = StrictJson.Base64UrlDecode(
            segments[1],
            MaximumPayloadBytes,
            "JWT payload");
        var signature = StrictJson.Base64UrlDecode(
            segments[2],
            MaximumSignatureBytes,
            "JWT signature");
        using var headerDocument = StrictJson.Parse(headerBytes, maximumDepth: 6);
        var header = StrictJson.RequireObject(headerDocument.RootElement, "OIDC token header");
        var algorithm = StrictJson.RequiredString(header, "alg", 16);
        if (algorithm is not ("RS256" or "EdDSA"))
        {
            throw new OidcProtocolException(
                "oidc_token_algorithm_rejected",
                "The OIDC token signing algorithm is not allowed.");
        }

        var keyId = StrictJson.RequiredString(header, "kid", 128);
        if (!KeyIdPattern.IsMatch(keyId))
        {
            throw new OidcProtocolException(
                "oidc_token_kid_invalid",
                "The OIDC token key identifier is invalid.");
        }

        foreach (var prohibited in new[]
                 {
                     "crit",
                     "jku",
                     "jwk",
                     "x5u",
                     "x5c",
                     "x5t",
                     "x5t#S256",
                     "b64",
                     "enc",
                     "cty",
                     "zip",
                 })
        {
            if (header.TryGetProperty(prohibited, out _))
            {
                throw new OidcProtocolException(
                    "oidc_token_header_rejected",
                    "The OIDC token contains a prohibited JOSE header.");
            }
        }

        if (!header.TryGetProperty("typ", out var type))
        {
            throw new OidcProtocolException(
                "oidc_token_type_invalid",
                "The OIDC token type header is required.");
        }

        if (type.ValueKind != JsonValueKind.String)
        {
            throw new OidcProtocolException(
                "oidc_token_type_invalid",
                "The OIDC token type header is invalid.");
        }

        var value = type.GetString();
        var valid = kind == TokenKind.Id
            ? string.Equals(value, "JWT", StringComparison.Ordinal)
            : string.Equals(value, "at+jwt", StringComparison.Ordinal);
        if (!valid)
        {
            throw new OidcProtocolException(
                "oidc_token_type_invalid",
                "The OIDC token type header is not allowed.");
        }

        return new ParsedCompactToken(
            algorithm,
            keyId,
            Encoding.ASCII.GetBytes($"{segments[0]}.{segments[1]}"),
            payloadBytes,
            signature);
    }

    private static bool VerifySignature(
        ParsedCompactToken token,
        OidcVerificationKey key)
    {
        switch (key.Kind)
        {
            case OidcKeyKind.Rsa:
                if (token.Signature.Length != key.PrimaryMaterial.Length)
                {
                    return false;
                }

                using (var rsa = RSA.Create())
                {
                    rsa.ImportParameters(new RSAParameters
                    {
                        Modulus = key.PrimaryMaterial,
                        Exponent = key.SecondaryMaterial,
                    });
                    return rsa.VerifyData(
                        token.SigningInput,
                        token.Signature,
                        HashAlgorithmName.SHA256,
                        RSASignaturePadding.Pkcs1);
                }
            case OidcKeyKind.Ed25519:
                if (token.Signature.Length != 64)
                {
                    return false;
                }

                var signer = new Ed25519Signer();
                signer.Init(
                    forSigning: false,
                    new Ed25519PublicKeyParameters(key.PrimaryMaterial, 0));
                signer.BlockUpdate(token.SigningInput, 0, token.SigningInput.Length);
                return signer.VerifySignature(token.Signature);
            default:
                return false;
        }
    }

    private ValidatedClaims ValidateClaims(
        JsonElement payload,
        TokenKind kind,
        string expectedAudience,
        string? expectedNonce)
    {
        var issuer = StrictJson.RequiredString(payload, "iss", 2048);
        if (!string.Equals(issuer, _policy.Issuer.AbsoluteUri, StringComparison.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_token_issuer_invalid",
                "The OIDC token issuer does not match the configured issuer.");
        }

        var audiences = ReadAudiences(payload);
        if (!audiences.Contains(expectedAudience, StringComparer.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_token_audience_invalid",
                "The OIDC token audience does not include the expected audience.");
        }

        var forbiddenAudience = kind == TokenKind.Id
            ? _policy.AccessTokenAudience
            : _policy.ClientId;
        if (audiences.Contains(forbiddenAudience, StringComparer.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_token_audience_confusion",
                "The OIDC token audience crosses the ID-token and access-token boundary.");
        }

        var hasAuthorizedParty = payload.TryGetProperty("azp", out var authorizedParty);
        if (hasAuthorizedParty &&
            (authorizedParty.ValueKind != JsonValueKind.String ||
             !string.Equals(
                 authorizedParty.GetString(),
                 _policy.ClientId,
                 StringComparison.Ordinal)))
        {
            throw new OidcProtocolException(
                "oidc_token_authorized_party_invalid",
                "The OIDC token authorized party is not bound to this client.");
        }

        if (audiences.Length > 1 && !hasAuthorizedParty)
        {
            throw new OidcProtocolException(
                "oidc_token_authorized_party_invalid",
                "A multi-audience OIDC token is not bound to this client.");
        }

        var subjectText = StrictJson.RequiredString(payload, "sub", 128);
        if (!SubjectUuidPattern.IsMatch(subjectText) ||
            !Guid.TryParseExact(subjectText, "D", out var subject) ||
            subject == Guid.Empty)
        {
            throw new OidcProtocolException(
                "oidc_token_subject_invalid",
                "The OIDC subject is not a valid non-empty identity UUID.");
        }

        var securityEpoch = StrictJson.RequiredInteger(payload, _policy.SecurityEpochClaim);
        if (securityEpoch is <= 0 or > MaximumSafeInteger)
        {
            throw new OidcProtocolException(
                "oidc_token_security_epoch_invalid",
                "The OIDC security epoch is invalid.");
        }

        var expiration = StrictJson.RequiredInteger(payload, "exp");
        var issuedAt = StrictJson.RequiredInteger(payload, "iat");
        var authenticatedAt = StrictJson.RequiredInteger(payload, "auth_time");
        ValidateTimes(payload, issuedAt, expiration, authenticatedAt);

        if (kind == TokenKind.Id)
        {
            var nonce = StrictJson.RequiredString(payload, "nonce", 512);
            if (!FixedTimeEquals(nonce, expectedNonce!))
            {
                throw new OidcProtocolException(
                    "oidc_token_nonce_invalid",
                    "The OIDC ID token nonce does not match the authorization request.");
            }
        }
        else if (payload.TryGetProperty("nonce", out _))
        {
            throw new OidcProtocolException(
                "oidc_token_nonce_forbidden",
                "The OIDC access token contains an ID-token-only nonce claim.");
        }

        var authenticationContext = StrictJson.RequiredString(payload, "acr", 256);
        if (!_policy.AllowedAcrValues.Contains(authenticationContext, StringComparer.Ordinal))
        {
            throw new OidcProtocolException(
                "oidc_token_acr_invalid",
                "The OIDC authentication context is not approved.");
        }

        var methods = ReadAuthenticationMethods(payload);
        if (!methods.Any(method =>
                _policy.RequiredMfaMethods.Contains(method, StringComparer.Ordinal)))
        {
            throw new OidcProtocolException(
                "oidc_token_mfa_required",
                "The OIDC token does not prove an approved MFA method.");
        }

        return new ValidatedClaims(
            subject,
            securityEpoch,
            DateTimeOffset.FromUnixTimeSeconds(authenticatedAt),
            DateTimeOffset.FromUnixTimeSeconds(expiration),
            authenticationContext,
            methods);
    }

    private void ValidateTimes(
        JsonElement payload,
        long issuedAt,
        long expiration,
        long authenticatedAt)
    {
        var now = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var skew = checked((long)_policy.ClockSkew.TotalSeconds);
        var maximumLifetime = checked((long)_policy.MaximumTokenLifetime.TotalSeconds);
        var maximumMfaAge = checked((long)_policy.MaximumMfaAge.TotalSeconds);
        if (issuedAt > now + skew ||
            issuedAt < now - maximumLifetime - skew ||
            expiration <= now - skew ||
            expiration <= issuedAt ||
            expiration - issuedAt > maximumLifetime ||
            expiration > now + maximumLifetime + skew ||
            authenticatedAt > now + skew ||
            authenticatedAt > issuedAt + skew ||
            authenticatedAt < now - maximumMfaAge - skew)
        {
            throw new OidcProtocolException(
                "oidc_token_time_invalid",
                "The OIDC token time claims are expired, future-dated, or outside policy.");
        }

        if (payload.TryGetProperty("nbf", out var notBefore) &&
            (notBefore.ValueKind != JsonValueKind.Number ||
             !notBefore.TryGetInt64(out var notBeforeValue) ||
             notBeforeValue > now + skew ||
             notBeforeValue < issuedAt - skew ||
             notBeforeValue >= expiration))
        {
            throw new OidcProtocolException(
                "oidc_token_not_before_invalid",
                "The OIDC token not-before claim is invalid.");
        }
    }

    private static string[] ReadAudiences(JsonElement payload)
    {
        if (!payload.TryGetProperty("aud", out var audience))
        {
            throw new OidcProtocolException(
                "oidc_token_audience_missing",
                "The OIDC token audience is missing.");
        }

        string[] values;
        if (audience.ValueKind == JsonValueKind.String)
        {
            values = [audience.GetString()!];
        }
        else if (audience.ValueKind == JsonValueKind.Array)
        {
            values = audience
                .EnumerateArray()
                .Select(item =>
                    item.ValueKind == JsonValueKind.String ? item.GetString() : null)
                .Where(value => value is not null)
                .Cast<string>()
                .ToArray();
            if (values.Length != audience.GetArrayLength())
            {
                throw new OidcProtocolException(
                    "oidc_token_audience_invalid",
                    "The OIDC token audience contains a non-string value.");
            }
        }
        else
        {
            throw new OidcProtocolException(
                "oidc_token_audience_invalid",
                "The OIDC token audience has an invalid type.");
        }

        if (values.Length is < 1 or > 8 ||
            values.Any(value => string.IsNullOrWhiteSpace(value) || value.Length > 256) ||
            values.Distinct(StringComparer.Ordinal).Count() != values.Length)
        {
            throw new OidcProtocolException(
                "oidc_token_audience_invalid",
                "The OIDC token audience is empty, duplicate, or oversized.");
        }

        return values;
    }

    private static string[] ReadAuthenticationMethods(JsonElement payload)
    {
        if (!payload.TryGetProperty("amr", out var methods) ||
            methods.ValueKind != JsonValueKind.Array)
        {
            throw new OidcProtocolException(
                "oidc_token_amr_missing",
                "The OIDC authentication-methods claim is missing.");
        }

        var values = methods
            .EnumerateArray()
            .Select(item => item.ValueKind == JsonValueKind.String ? item.GetString() : null)
            .ToArray();
        if (values.Length is < 1 or > 8 ||
            values.Any(value => value is null || !AuthenticationMethodPattern.IsMatch(value)) ||
            values.Distinct(StringComparer.Ordinal).Count() != values.Length)
        {
            throw new OidcProtocolException(
                "oidc_token_amr_invalid",
                "The OIDC authentication-methods claim is invalid.");
        }

        return values
            .Cast<string>()
            .Order(StringComparer.Ordinal)
            .ToArray();
    }

    private static bool FixedTimeEquals(string actual, string expected)
    {
        var actualBytes = Encoding.UTF8.GetBytes(actual);
        var expectedBytes = Encoding.UTF8.GetBytes(expected);
        try
        {
            return actualBytes.Length == expectedBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actualBytes);
            CryptographicOperations.ZeroMemory(expectedBytes);
        }
    }

    private enum TokenKind
    {
        Id,
        Access,
    }

    private sealed record ParsedCompactToken(
        string Algorithm,
        string KeyId,
        byte[] SigningInput,
        byte[] Payload,
        byte[] Signature);

    private sealed record ValidatedClaims(
        Guid Subject,
        long SecurityEpoch,
        DateTimeOffset AuthenticatedAt,
        DateTimeOffset ExpiresAt,
        string AuthenticationContext,
        IReadOnlyList<string> AuthenticationMethods);
}
