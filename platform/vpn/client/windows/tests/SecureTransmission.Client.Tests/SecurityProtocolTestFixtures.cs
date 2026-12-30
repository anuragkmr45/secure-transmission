using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Security;

namespace SecureTransmission.Client.Tests;

internal static class SecurityProtocolTestFixtures
{
    public static readonly DateTimeOffset Now =
        new(2026, 7, 23, 12, 0, 0, TimeSpan.Zero);
    public static readonly Guid Subject =
        Guid.Parse("d11be1cc-a10d-407b-9784-b76e0fe0cb9d");

    public static OidcRelyingPartyPolicy Policy(
        PinnedTlsPolicy tlsPolicy,
        Uri? redirectUri = null) =>
        new(
            new Uri($"https://{tlsPolicy.ExpectedServerName}/realms/on-prem"),
            "secure-transmission-windows",
            "secure-transmission-tunnel-broker",
            redirectUri ?? new Uri("http://127.0.0.1:48731/callback"),
            ["openid", "profile", "groups"],
            ["urn:secure-transmission:acr:mfa"],
            ["otp", "totp", "webauthn", "smartcard"],
            "auth_epoch",
            TimeSpan.FromMinutes(5),
            TimeSpan.FromSeconds(30),
            TimeSpan.FromMinutes(5),
            TimeSpan.FromHours(8),
            TimeSpan.FromSeconds(5));

    public static Dictionary<string, object> Claims(
        OidcRelyingPartyPolicy policy,
        string audience,
        string? nonce) =>
        new(StringComparer.Ordinal)
        {
            ["iss"] = policy.Issuer.AbsoluteUri,
            ["aud"] = audience,
            ["sub"] = Subject.ToString(),
            ["auth_epoch"] = 7L,
            ["iat"] = Now.ToUnixTimeSeconds(),
            ["exp"] = Now.AddMinutes(5).ToUnixTimeSeconds(),
            ["auth_time"] = Now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["acr"] = "urn:secure-transmission:acr:mfa",
            ["amr"] = new[] { "pwd", "totp" },
            ["nonce"] = nonce ?? "unused-on-access-token",
        };

    public static OidcTokenEnvelope TokenPair(
        OidcRelyingPartyPolicy policy,
        TestSigningKey signingKey,
        string nonce,
        Action<Dictionary<string, object>>? mutateId = null,
        Action<Dictionary<string, object>>? mutateAccess = null,
        string? idAlgorithm = null,
        string? accessAlgorithm = null,
        string? idKeyId = null,
        string? accessKeyId = null,
        Action<Dictionary<string, object>>? mutateIdHeader = null,
        Action<Dictionary<string, object>>? mutateAccessHeader = null)
    {
        var idClaims = Claims(policy, policy.ClientId, nonce);
        var accessClaims = Claims(policy, policy.AccessTokenAudience, nonce: null);
        idClaims["nonce"] = nonce;
        accessClaims.Remove("nonce");
        mutateId?.Invoke(idClaims);
        mutateAccess?.Invoke(accessClaims);
        return new OidcTokenEnvelope(
            signingKey.CreateToken(
                accessClaims,
                accessAlgorithm ?? signingKey.Algorithm,
                accessKeyId ?? signingKey.KeyId,
                "at+jwt",
                mutateAccessHeader),
            signingKey.CreateToken(
                idClaims,
                idAlgorithm ?? signingKey.Algorithm,
                idKeyId ?? signingKey.KeyId,
                "JWT",
                mutateIdHeader),
            300);
    }
}

internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

internal sealed class TestSigningKey : IDisposable
{
    private static readonly string[] VerifyKeyOperations = ["verify"];

    private readonly RSA? _rsa;
    private readonly Ed25519PrivateKeyParameters? _ed25519;

    private TestSigningKey(
        string keyId,
        string algorithm,
        RSA? rsa,
        Ed25519PrivateKeyParameters? ed25519,
        IReadOnlyDictionary<string, object> jwk)
    {
        KeyId = keyId;
        Algorithm = algorithm;
        _rsa = rsa;
        _ed25519 = ed25519;
        Jwk = jwk;
    }

    public string KeyId { get; }

    public string Algorithm { get; }

    public IReadOnlyDictionary<string, object> Jwk { get; }

    public static TestSigningKey CreateRsa(string keyId = "rsa-key-1")
    {
        var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        return new TestSigningKey(
            keyId,
            "RS256",
            rsa,
            null,
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["kid"] = keyId,
                ["kty"] = "RSA",
                ["alg"] = "RS256",
                ["use"] = "sig",
                ["key_ops"] = VerifyKeyOperations,
                ["n"] = StrictJson.Base64UrlEncode(parameters.Modulus!),
                ["e"] = StrictJson.Base64UrlEncode(parameters.Exponent!),
            });
    }

    public static TestSigningKey CreateEd25519(string keyId = "ed-key-1")
    {
        var privateKey = new Ed25519PrivateKeyParameters(
            RandomNumberGenerator.GetBytes(Ed25519PrivateKeyParameters.KeySize),
            0);
        var publicKey = privateKey.GeneratePublicKey();
        return new TestSigningKey(
            keyId,
            "EdDSA",
            null,
            privateKey,
            new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["kid"] = keyId,
                ["kty"] = "OKP",
                ["alg"] = "EdDSA",
                ["use"] = "sig",
                ["key_ops"] = VerifyKeyOperations,
                ["crv"] = "Ed25519",
                ["x"] = StrictJson.Base64UrlEncode(publicKey.GetEncoded()),
            });
    }

    public string CreateToken(
        IReadOnlyDictionary<string, object> claims,
        string algorithm,
        string keyId,
        string type,
        Action<Dictionary<string, object>>? mutateHeader = null)
    {
        var headerValues = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["alg"] = algorithm,
            ["kid"] = keyId,
            ["typ"] = type,
        };
        mutateHeader?.Invoke(headerValues);
        var headerBytes = JsonSerializer.SerializeToUtf8Bytes(headerValues);
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(claims);
        var header = StrictJson.Base64UrlEncode(headerBytes);
        var payload = StrictJson.Base64UrlEncode(payloadBytes);
        var signingInput = Encoding.ASCII.GetBytes($"{header}.{payload}");
        byte[] signature;
        if (_rsa is not null)
        {
            signature = _rsa.SignData(
                signingInput,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
        }
        else
        {
            var signer = new Ed25519Signer();
            signer.Init(forSigning: true, _ed25519);
            signer.BlockUpdate(signingInput, 0, signingInput.Length);
            signature = signer.GenerateSignature();
        }

        return $"{header}.{payload}.{StrictJson.Base64UrlEncode(signature)}";
    }

    public byte[] Jwks(params IReadOnlyDictionary<string, object>[] additionalKeys)
    {
        var keys = new List<IReadOnlyDictionary<string, object>> { Jwk };
        keys.AddRange(additionalKeys);
        return JsonSerializer.SerializeToUtf8Bytes(
            new Dictionary<string, object>
            {
                ["keys"] = keys,
            });
    }

    public void Dispose()
    {
        _rsa?.Dispose();
    }
}

internal sealed class TestCertificateChain : IDisposable
{
    private readonly RSA _rootKey;
    private readonly RSA _leafKey;

    private TestCertificateChain(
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
        CertificateRevocationList = certificateRevocationList;
    }

    public X509Certificate2 Root { get; }

    public X509Certificate2 Leaf { get; }

    public byte[]? CertificateRevocationList { get; }

    public static TestCertificateChain Create(
        string dnsName,
        Uri? certificateRevocationListUri = null)
    {
        var now = DateTimeOffset.UtcNow;
        var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest(
            "CN=Secure Transmission Test Root",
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
            new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        var root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

        var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest(
            $"CN={dnsName}",
            leafKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var eku = new OidCollection
        {
            new("1.3.6.1.5.5.7.3.1"),
        };
        leafRequest.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(eku, true));
        if (certificateRevocationListUri is not null)
        {
            leafRequest.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(
                    [certificateRevocationListUri.AbsoluteUri],
                    critical: false));
        }

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(dnsName);
        leafRequest.CertificateExtensions.Add(san.Build());
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7f;
        using var publicLeaf = leafRequest.Create(
            root,
            now.AddHours(-1),
            now.AddDays(7),
            serial);
        var leaf = publicLeaf.CopyWithPrivateKey(leafKey);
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

        return new TestCertificateChain(
            rootKey,
            leafKey,
            root,
            leaf,
            certificateRevocationList);
    }

    public PinnedTlsPolicy CreatePolicy(
        X509RevocationMode revocationMode = X509RevocationMode.Offline) =>
        new(
            Leaf.GetNameInfo(X509NameType.DnsName, forIssuer: false),
            [Root.RawDataMemory],
            revocationMode);

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
        _leafKey.Dispose();
        _rootKey.Dispose();
    }
}

internal sealed class DelegateHttpMessageHandler(
    Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> callback)
    : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken) =>
        callback(request, cancellationToken);
}
