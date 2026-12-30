using System.Text.Json;
using SecureTransmission.Client.Platform.Windows.Authentication;

namespace SecureTransmission.Client.Tests;

public sealed class OidcTokenValidatorFixture : IDisposable
{
    internal TestCertificateChain Certificates { get; } =
        TestCertificateChain.Create("identity.example.test");

    internal TestSigningKey Rsa { get; } = TestSigningKey.CreateRsa();

    internal TestSigningKey Ed25519 { get; } = TestSigningKey.CreateEd25519();

    public void Dispose()
    {
        Rsa.Dispose();
        Ed25519.Dispose();
        Certificates.Dispose();
    }
}

public sealed class OidcTokenValidatorTests(OidcTokenValidatorFixture fixture)
    : IClassFixture<OidcTokenValidatorFixture>
{
    private static readonly string[] PasswordOnlyAmr = ["pwd"];

    private const string Nonce =
        "q83XG9uYq_l4w2PXaAN4ofM0iqK8xqN1Fh6xvU1TtiA";

    [Fact]
    public void Validate_AcceptsBoundRs256TokenPair()
    {
        var session = Validate(fixture.Rsa);

        Assert.Equal(SecurityProtocolTestFixtures.Subject, session.Subject);
        Assert.Equal(7, session.SecurityEpoch);
        Assert.Contains("totp", session.AuthenticationMethods);
        Assert.Equal(
            SecurityProtocolTestFixtures.Now.AddMinutes(5),
            session.ExpiresAt);
    }

    [Fact]
    public void Validate_AcceptsBoundEdDsaTokenPair()
    {
        var session = Validate(fixture.Ed25519);

        Assert.Equal(SecurityProtocolTestFixtures.Subject, session.Subject);
        Assert.Equal(7, session.SecurityEpoch);
    }

    [Fact]
    public void Validate_RejectsWrongIssuer()
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["iss"] = "https://attacker.example/issuer");

        AssertCode("oidc_token_issuer_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsWrongAudience()
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateAccess: claims => claims["aud"] = "another-api");

        AssertCode("oidc_token_audience_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Validate_RejectsCrossAudienceTokenBoundary(bool mutateIdToken)
    {
        var tls = fixture.Certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        var tokens = mutateIdToken
            ? Tokens(
                fixture.Rsa,
                mutateId: claims =>
                {
                    claims["aud"] = new[] { policy.ClientId, policy.AccessTokenAudience };
                    claims["azp"] = policy.ClientId;
                })
            : Tokens(
                fixture.Rsa,
                mutateAccess: claims =>
                {
                    claims["aud"] = new[] { policy.AccessTokenAudience, policy.ClientId };
                    claims["azp"] = policy.ClientId;
                });

        AssertCode("oidc_token_audience_confusion", () => Validate(fixture.Rsa, tokens));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Validate_RejectsWrongAuthorizedParty(bool mutateIdToken)
    {
        var tokens = mutateIdToken
            ? Tokens(fixture.Rsa, mutateId: claims => claims["azp"] = "other-client")
            : Tokens(fixture.Rsa, mutateAccess: claims => claims["azp"] = "other-client");

        AssertCode(
            "oidc_token_authorized_party_invalid",
            () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsWrongNonce()
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["nonce"] = "different-nonce");

        AssertCode("oidc_token_nonce_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsAccessTokenNonce()
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateAccess: claims => claims["nonce"] = Nonce);

        AssertCode("oidc_token_nonce_forbidden", () => Validate(fixture.Rsa, tokens));
    }

    [Theory]
    [InlineData("{d11be1cc-a10d-407b-9784-b76e0fe0cb9d}")]
    [InlineData("d11be1cca10d407b9784b76e0fe0cb9d")]
    [InlineData("d11be1cc-a10d-907b-9784-b76e0fe0cb9d")]
    [InlineData("d11be1cc-a10d-407b-7784-b76e0fe0cb9d")]
    public void Validate_RejectsNoncanonicalSubjectUuid(string subject)
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["sub"] = subject,
            mutateAccess: claims => claims["sub"] = subject);

        AssertCode("oidc_token_subject_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_AcceptsUppercaseCanonicalSubjectUuid()
    {
        var subject = SecurityProtocolTestFixtures.Subject
            .ToString("D")
            .ToUpperInvariant();
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["sub"] = subject,
            mutateAccess: claims => claims["sub"] = subject);

        var session = Validate(fixture.Rsa, tokens);

        Assert.Equal(SecurityProtocolTestFixtures.Subject, session.Subject);
    }

    [Fact]
    public void Validate_RejectsPasswordOnlyAuthenticationMethods()
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["amr"] = PasswordOnlyAmr,
            mutateAccess: claims => claims["amr"] = PasswordOnlyAmr);

        AssertCode("oidc_token_mfa_required", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsUnapprovedAuthenticationContext()
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["acr"] = "urn:example:acr:password",
            mutateAccess: claims => claims["acr"] = "urn:example:acr:password");

        AssertCode("oidc_token_acr_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsExpiredTokens()
    {
        var expired = SecurityProtocolTestFixtures.Now.AddMinutes(-1).ToUnixTimeSeconds();
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["exp"] = expired,
            mutateAccess: claims => claims["exp"] = expired);

        AssertCode("oidc_token_time_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsFutureIssuedAt()
    {
        var future = SecurityProtocolTestFixtures.Now.AddMinutes(2).ToUnixTimeSeconds();
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["iat"] = future,
            mutateAccess: claims => claims["iat"] = future);

        AssertCode("oidc_token_time_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsStaleAuthenticationTime()
    {
        var stale = SecurityProtocolTestFixtures.Now.AddHours(-9).ToUnixTimeSeconds();
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["auth_time"] = stale,
            mutateAccess: claims => claims["auth_time"] = stale);

        AssertCode("oidc_token_time_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsAlgorithmOutsideAllowlist()
    {
        var tokens = Tokens(fixture.Rsa, idAlgorithm: "HS256");

        AssertCode("oidc_token_algorithm_rejected", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsUnknownKeyId()
    {
        var tokens = Tokens(fixture.Rsa, idKeyId: "unknown-key");

        AssertCode("oidc_token_unknown_kid", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void Validate_RejectsAlgorithmAndKeyTypeConfusion()
    {
        var tokens = Tokens(fixture.Rsa, idAlgorithm: "EdDSA");

        AssertCode(
            "oidc_token_algorithm_key_mismatch",
            () => Validate(fixture.Rsa, tokens));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Validate_RejectsMissingTokenTypeHeader(bool mutateIdToken)
    {
        var tokens = mutateIdToken
            ? Tokens(fixture.Rsa, mutateIdHeader: header => header.Remove("typ"))
            : Tokens(fixture.Rsa, mutateAccessHeader: header => header.Remove("typ"));

        AssertCode("oidc_token_type_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Validate_RejectsSwappedTokenTypeHeader(bool mutateIdToken)
    {
        var tokens = mutateIdToken
            ? Tokens(fixture.Rsa, mutateIdHeader: header => header["typ"] = "at+jwt")
            : Tokens(fixture.Rsa, mutateAccessHeader: header => header["typ"] = "JWT");

        AssertCode("oidc_token_type_invalid", () => Validate(fixture.Rsa, tokens));
    }

    [Theory]
    [InlineData("x5t")]
    [InlineData("x5t#S256")]
    [InlineData("cty")]
    [InlineData("zip")]
    public void Validate_RejectsUnsafeJoseHeaderHints(string headerName)
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateIdHeader: header => header[headerName] = "unsafe-hint");

        AssertCode("oidc_token_header_rejected", () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void KeySet_RejectsDuplicateKid()
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(
            new Dictionary<string, object>
            {
                ["keys"] = new[] { fixture.Rsa.Jwk, fixture.Rsa.Jwk },
            });

        AssertCode(
            "oidc_jwks_duplicate_or_invalid_kid",
            () => OidcKeySet.Parse(bytes));
    }

    [Fact]
    public void Validate_RejectsMismatchedSecurityEpochAcrossTokenPair()
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateAccess: claims => claims["auth_epoch"] = 8L);

        AssertCode(
            "oidc_token_pair_binding_mismatch",
            () => Validate(fixture.Rsa, tokens));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(9_007_199_254_740_992L)]
    public void Validate_RejectsUnsafeSecurityEpoch(long securityEpoch)
    {
        var tokens = Tokens(
            fixture.Rsa,
            mutateId: claims => claims["auth_epoch"] = securityEpoch,
            mutateAccess: claims => claims["auth_epoch"] = securityEpoch);

        AssertCode(
            "oidc_token_security_epoch_invalid",
            () => Validate(fixture.Rsa, tokens));
    }

    [Fact]
    public void SecretTypes_RedactTokensAndNonce()
    {
        var tokens = Tokens(fixture.Rsa);
        var session = Validate(fixture.Rsa, tokens);

        Assert.DoesNotContain(tokens.AccessToken, tokens.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(tokens.IdToken, tokens.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(
            tokens.AccessToken,
            session.AccessToken.ToString(),
            StringComparison.Ordinal);
        Assert.DoesNotContain(
            tokens.IdToken,
            session.IdToken.ToString(),
            StringComparison.Ordinal);
        Assert.DoesNotContain(
            tokens.AccessToken,
            session.ToString(),
            StringComparison.Ordinal);
        Assert.DoesNotContain(
            tokens.IdToken,
            session.ToString(),
            StringComparison.Ordinal);
    }

    private ValidatedOidcSession Validate(TestSigningKey key) =>
        Validate(key, Tokens(key));

    private ValidatedOidcSession Validate(
        TestSigningKey key,
        OidcTokenEnvelope tokens)
    {
        var tls = fixture.Certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        var validator = new OidcTokenValidator(
            policy,
            tls,
            new FixedTimeProvider(SecurityProtocolTestFixtures.Now));
        return validator.Validate(tokens, OidcKeySet.Parse(key.Jwks()), Nonce);
    }

    private OidcTokenEnvelope Tokens(
        TestSigningKey key,
        Action<Dictionary<string, object>>? mutateId = null,
        Action<Dictionary<string, object>>? mutateAccess = null,
        string? idAlgorithm = null,
        string? accessAlgorithm = null,
        string? idKeyId = null,
        string? accessKeyId = null,
        Action<Dictionary<string, object>>? mutateIdHeader = null,
        Action<Dictionary<string, object>>? mutateAccessHeader = null)
    {
        var tls = fixture.Certificates.CreatePolicy();
        var policy = SecurityProtocolTestFixtures.Policy(tls);
        return SecurityProtocolTestFixtures.TokenPair(
            policy,
            key,
            Nonce,
            mutateId,
            mutateAccess,
            idAlgorithm,
            accessAlgorithm,
            idKeyId,
            accessKeyId,
            mutateIdHeader,
            mutateAccessHeader);
    }

    private static void AssertCode(string expected, Action action)
    {
        var exception = Assert.Throws<OidcProtocolException>(action);
        Assert.Equal(expected, exception.SafeCode);
    }
}
