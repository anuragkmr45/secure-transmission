using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SecureTransmission.Client.Platform.Windows.Security;

internal sealed class PinnedTlsPolicy
{
    private const int MaximumTrustAnchors = 8;
    private const int MaximumCertificateBytes = 64 * 1024;
    private static readonly Oid ServerAuthentication =
        new("1.3.6.1.5.5.7.3.1");

    private readonly byte[][] _trustAnchors;
    private readonly HashSet<string> _trustAnchorHashes;

    public PinnedTlsPolicy(
        string expectedServerName,
        IReadOnlyCollection<ReadOnlyMemory<byte>> trustAnchorCertificatesDer,
        X509RevocationMode revocationMode = X509RevocationMode.Offline)
    {
        if (Uri.CheckHostName(expectedServerName) != UriHostNameType.Dns ||
            expectedServerName.Contains('*', StringComparison.Ordinal) ||
            expectedServerName.Length > 253)
        {
            throw new ArgumentException(
                "The pinned TLS server name must be one exact DNS name.",
                nameof(expectedServerName));
        }

        ArgumentNullException.ThrowIfNull(trustAnchorCertificatesDer);
        if (trustAnchorCertificatesDer.Count is < 1 or > MaximumTrustAnchors)
        {
            throw new ArgumentException(
                $"Between one and {MaximumTrustAnchors} pinned CA certificates are required.",
                nameof(trustAnchorCertificatesDer));
        }

        if (revocationMode is not (
                X509RevocationMode.Online or
                X509RevocationMode.Offline or
                X509RevocationMode.NoCheck))
        {
            throw new ArgumentException(
                "Pinned TLS requires online, offline, or explicitly disabled revocation checking.",
                nameof(revocationMode));
        }

        ExpectedServerName = expectedServerName.ToLowerInvariant();
        RevocationMode = revocationMode;
        _trustAnchors = trustAnchorCertificatesDer
            .Select(memory =>
            {
                if (memory.IsEmpty || memory.Length > MaximumCertificateBytes)
                {
                    throw new ArgumentException(
                        "A pinned CA certificate has an invalid size.",
                        nameof(trustAnchorCertificatesDer));
                }

                return memory.ToArray();
            })
            .ToArray();
        _trustAnchorHashes = new HashSet<string>(
            _trustAnchors.Select(SHA256.HashData).Select(Convert.ToHexString),
            StringComparer.Ordinal);

        if (_trustAnchorHashes.Count != _trustAnchors.Length)
        {
            throw new ArgumentException(
                "Duplicate pinned CA certificates are not allowed.",
                nameof(trustAnchorCertificatesDer));
        }

        foreach (var anchorDer in _trustAnchors)
        {
            using var anchor = X509CertificateLoader.LoadCertificate(anchorDer);
            var constraints = anchor.Extensions
                .OfType<X509BasicConstraintsExtension>()
                .SingleOrDefault();
            if (constraints is null || !constraints.CertificateAuthority)
            {
                throw new ArgumentException(
                    "Every pinned trust anchor must be a CA certificate.",
                    nameof(trustAnchorCertificatesDer));
            }
        }
    }

    public string ExpectedServerName { get; }

    public X509RevocationMode RevocationMode { get; }

    public void ValidateEndpoint(Uri endpoint, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsAbsoluteUri ||
            !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(endpoint.IdnHost, ExpectedServerName, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(endpoint.UserInfo) ||
            !string.IsNullOrEmpty(endpoint.Fragment))
        {
            throw new ArgumentException(
                "The endpoint must be HTTPS on the exact pinned server name.",
                parameterName);
        }
    }

    internal bool ValidateServerCertificate(
        HttpRequestMessage request,
        X509Certificate2? certificate,
        X509Chain? suppliedChain,
        SslPolicyErrors sslPolicyErrors)
    {
        if (request.RequestUri is null ||
            certificate is null ||
            !string.Equals(
                request.RequestUri.IdnHost,
                ExpectedServerName,
                StringComparison.OrdinalIgnoreCase) ||
            (sslPolicyErrors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0 ||
            (sslPolicyErrors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0 ||
            !certificate.MatchesHostname(
                ExpectedServerName,
                allowWildcards: false,
                allowCommonName: false))
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = RevocationMode;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(2);
        chain.ChainPolicy.ApplicationPolicy.Add(ServerAuthentication);
        var loadedAnchors = new List<X509Certificate2>(_trustAnchors.Length);
        try
        {
            foreach (var anchorDer in _trustAnchors)
            {
                var anchor = X509CertificateLoader.LoadCertificate(anchorDer);
                loadedAnchors.Add(anchor);
                chain.ChainPolicy.CustomTrustStore.Add(anchor);
            }

            if (suppliedChain is not null)
            {
                foreach (var element in suppliedChain.ChainElements.Cast<X509ChainElement>().Skip(1))
                {
                    var candidateHash = Convert.ToHexString(
                        SHA256.HashData(element.Certificate.RawDataMemory.Span));
                    if (!_trustAnchorHashes.Contains(candidateHash))
                    {
                        chain.ChainPolicy.ExtraStore.Add(element.Certificate);
                    }
                }
            }

            if (!chain.Build(certificate) || chain.ChainElements.Count == 0)
            {
                return false;
            }

            var root = chain.ChainElements[^1].Certificate;
            var rootHash = Convert.ToHexString(SHA256.HashData(root.RawDataMemory.Span));
            return _trustAnchorHashes.Contains(rootHash);
        }
        finally
        {
            foreach (var anchor in loadedAnchors)
            {
                anchor.Dispose();
            }
        }
    }
}

internal static class PinnedHttpClientFactory
{
    public static void RequireExactHttp2(HttpRequestMessage request)
    {
        ArgumentNullException.ThrowIfNull(request);
        request.Version = HttpVersion.Version20;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
    }

    public static HttpClientHandler CreateHandler(
        PinnedTlsPolicy tlsPolicy,
        X509Certificate2? clientCertificate = null)
    {
        ArgumentNullException.ThrowIfNull(tlsPolicy);
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            CheckCertificateRevocationList =
                tlsPolicy.RevocationMode != X509RevocationMode.NoCheck,
            ClientCertificateOptions = ClientCertificateOption.Manual,
            MaxConnectionsPerServer = 4,
            PreAuthenticate = false,
            SslProtocols = SslProtocols.Tls13,
            UseCookies = false,
            UseDefaultCredentials = false,
            UseProxy = false,
        };
        handler.ServerCertificateCustomValidationCallback =
            tlsPolicy.ValidateServerCertificate;
        if (clientCertificate is not null)
        {
            handler.ClientCertificates.Add(clientCertificate);
        }

        return handler;
    }

    public static HttpClient CreateClient(
        PinnedTlsPolicy tlsPolicy,
        X509Certificate2? clientCertificate = null)
    {
        var handler = CreateHandler(tlsPolicy, clientCertificate);
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = Timeout.InfiniteTimeSpan,
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
    }
}
