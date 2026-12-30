using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Security;

namespace SecureTransmission.Client.Platform.Windows.Enrollment;

internal sealed class IssuedDeviceCertificateChainValidator :
    IIssuedDeviceCertificateChainValidator
{
    private const int MaximumTrustAnchors = 8;
    private const int MaximumCertificateBytes = 64 * 1024;
    private const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";
    private const string SubjectAlternativeNameOid = "2.5.29.17";
    private readonly byte[][] _trustAnchors;
    private readonly HashSet<string> _trustAnchorHashes;
    private readonly X509RevocationMode _revocationMode;
    private readonly TimeProvider _timeProvider;

    public IssuedDeviceCertificateChainValidator(
        IReadOnlyCollection<ReadOnlyMemory<byte>> trustAnchorCertificatesDer,
        X509RevocationMode revocationMode,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(trustAnchorCertificatesDer);
        if (trustAnchorCertificatesDer.Count is < 1 or > MaximumTrustAnchors)
        {
            throw new ArgumentException(
                $"Between one and {MaximumTrustAnchors} trust anchors are required.",
                nameof(trustAnchorCertificatesDer));
        }

        if (revocationMode is not (
                X509RevocationMode.Online or
                X509RevocationMode.Offline or
                X509RevocationMode.NoCheck))
        {
            throw new ArgumentException(
                "Issued device certificate validation requires online, offline, or explicitly disabled revocation checking.",
                nameof(revocationMode));
        }

        _trustAnchors = trustAnchorCertificatesDer
            .Select(memory =>
            {
                if (memory.IsEmpty || memory.Length > MaximumCertificateBytes)
                {
                    throw new ArgumentException(
                        "A trust anchor certificate has an invalid size.",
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
                "Duplicate trust anchors are not allowed.",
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
                    "Every trust anchor must be a CA certificate.",
                    nameof(trustAnchorCertificatesDer));
            }
        }

        _revocationMode = revocationMode;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public void Validate(
        DeviceCertificateRequest request,
        IssuedCertificateChain certificateChain)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(certificateChain);

        using var leaf = X509CertificateLoader.LoadCertificate(
            certificateChain.LeafCertificateDer.Span);
        ValidateLeafIdentityAndPurpose(request, leaf);
        ValidateTrustChain(leaf, certificateChain);
    }

    private void ValidateLeafIdentityAndPurpose(
        DeviceCertificateRequest request,
        X509Certificate2 leaf)
    {
        var now = _timeProvider.GetUtcNow();
        if (leaf.NotBefore.ToUniversalTime() > now.AddMinutes(5) ||
            leaf.NotAfter.ToUniversalTime() <= now)
        {
            throw new SecurityInvariantException(
                "The issued device certificate is not currently valid.");
        }

        var constraints = leaf.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .SingleOrDefault();
        if (constraints is not null && constraints.CertificateAuthority)
        {
            throw new SecurityInvariantException(
                "The issued device certificate must not be a CA certificate.");
        }

        var keyUsage = leaf.Extensions
            .OfType<X509KeyUsageExtension>()
            .SingleOrDefault();
        if (keyUsage is null ||
            (keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
        {
            throw new SecurityInvariantException(
                "The issued device certificate is missing digital-signature key usage.");
        }

        var hasClientAuthentication = leaf.Extensions
            .OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(extension => extension.EnhancedKeyUsages.Cast<Oid>())
            .Any(oid => string.Equals(
                oid.Value,
                ClientAuthenticationOid,
                StringComparison.Ordinal));
        if (!hasClientAuthentication)
        {
            throw new SecurityInvariantException(
                "The issued device certificate is missing client-authentication EKU.");
        }

        var subjectAlternativeNames = SubjectAlternativeNames.Read(leaf);
        if (!subjectAlternativeNames.DnsNames.Contains(
                request.DeviceDnsName,
                StringComparer.OrdinalIgnoreCase) ||
            !subjectAlternativeNames.UriNames.Contains(
                $"urn:secure-transmission:device:{request.DeviceId:D}",
                StringComparer.Ordinal))
        {
            throw new SecurityInvariantException(
                "The issued device certificate SAN does not match the commissioned device identity.");
        }
    }

    private void ValidateTrustChain(
        X509Certificate2 leaf,
        IssuedCertificateChain certificateChain)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = _revocationMode;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(2);
        chain.ChainPolicy.ApplicationPolicy.Add(
            new Oid(ClientAuthenticationOid, "Client Authentication"));

        var loadedCertificates = new List<X509Certificate2>();
        try
        {
            foreach (var anchorDer in _trustAnchors)
            {
                var anchor = X509CertificateLoader.LoadCertificate(anchorDer);
                loadedCertificates.Add(anchor);
                chain.ChainPolicy.CustomTrustStore.Add(anchor);
            }

            foreach (var issuerDer in certificateChain.IssuerCertificatesDer)
            {
                if (issuerDer.IsEmpty || issuerDer.Length > MaximumCertificateBytes)
                {
                    throw new SecurityInvariantException(
                        "The issued device certificate chain contains an invalid issuer certificate.");
                }

                var issuer = X509CertificateLoader.LoadCertificate(
                    issuerDer.Span);
                loadedCertificates.Add(issuer);
                chain.ChainPolicy.ExtraStore.Add(issuer);
            }

            if (!chain.Build(leaf) || chain.ChainElements.Count == 0)
            {
                throw new SecurityInvariantException(
                    "The issued device certificate chain does not build to a commissioned trust anchor.");
            }

            var root = chain.ChainElements[^1].Certificate;
            var rootHash = Convert.ToHexString(
                SHA256.HashData(root.RawDataMemory.Span));
            if (!_trustAnchorHashes.Contains(rootHash))
            {
                throw new SecurityInvariantException(
                    "The issued device certificate chain ended at an uncommissioned trust anchor.");
            }
        }
        finally
        {
            foreach (var certificate in loadedCertificates)
            {
                certificate.Dispose();
            }
        }
    }

    private sealed record SubjectAlternativeNames(
        IReadOnlyList<string> DnsNames,
        IReadOnlyList<string> UriNames)
    {
        public static SubjectAlternativeNames Read(X509Certificate2 certificate)
        {
            var extension = certificate.Extensions
                .Cast<X509Extension>()
                .SingleOrDefault(extension =>
                    string.Equals(
                        extension.Oid?.Value,
                        SubjectAlternativeNameOid,
                        StringComparison.Ordinal));
            if (extension is null)
            {
                return new SubjectAlternativeNames([], []);
            }

            var dnsNames = new List<string>();
            var uriNames = new List<string>();
            var sequence = new AsnReader(
                extension.RawData,
                AsnEncodingRules.DER).ReadSequence();
            while (sequence.HasData)
            {
                var tag = sequence.PeekTag();
                if (tag.TagClass == TagClass.ContextSpecific &&
                    tag.TagValue == 2)
                {
                    dnsNames.Add(sequence.ReadCharacterString(
                        UniversalTagNumber.IA5String,
                        tag));
                }
                else if (tag.TagClass == TagClass.ContextSpecific &&
                         tag.TagValue == 6)
                {
                    uriNames.Add(sequence.ReadCharacterString(
                        UniversalTagNumber.IA5String,
                        tag));
                }
                else
                {
                    sequence.ReadEncodedValue();
                }
            }

            sequence.ThrowIfNotEmpty();
            return new SubjectAlternativeNames(dnsNames, uriNames);
        }
    }
}
