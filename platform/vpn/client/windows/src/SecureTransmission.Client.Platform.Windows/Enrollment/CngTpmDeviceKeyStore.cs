using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Formats.Asn1;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Security;

namespace SecureTransmission.Client.Platform.Windows.Enrollment;

/// <summary>
/// Creates persisted non-exportable machine keys in Microsoft Platform Crypto
/// Provider. Private key bytes never enter managed memory.
/// </summary>
public sealed class CngTpmDeviceKeyStore : IDeviceKeyStore
{
    private const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    public Task<DeviceKeyDescriptor> CreateAsync(
        DeviceKeyCreationRequest request,
        CancellationToken cancellationToken)
    {
        EnsureWindows();
        cancellationToken.ThrowIfCancellationRequested();
        if (request.DeviceId == Guid.Empty)
        {
            throw new ArgumentException("A non-empty device ID is required.", nameof(request));
        }

        var keyName =
            $"SecureTransmission.Device.{request.DeviceId:N}.{Convert.ToHexString(RandomNumberGenerator.GetBytes(8))}";
        var creation = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftPlatformCryptoProvider,
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            KeyUsage = CngKeyUsages.Signing,
        };
        creation.Parameters.Add(
            new CngProperty(
                "Length",
                BitConverter.GetBytes(2048),
                CngPropertyOptions.None));

        using var key = CngKey.Create(CngAlgorithm.Rsa, keyName, creation);
        var descriptor = Describe(key);
        DeviceKeyRequirements.Validate(descriptor);
        return Task.FromResult(descriptor);
    }

    public Task<ReadOnlyMemory<byte>> CreateCertificateSigningRequestAsync(
        DeviceKeyDescriptor key,
        DeviceCertificateRequest request,
        CancellationToken cancellationToken)
    {
        EnsureWindows();
        cancellationToken.ThrowIfCancellationRequested();
        DeviceKeyRequirements.Validate(key);

        using var cngKey = OpenAndValidate(key);
        using var signingKey = new RSACng(cngKey);
        var certificateRequest = new CertificateRequest(
            new X500DistinguishedName($"CN={request.DeviceId:D}"),
            signingKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        certificateRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));

        var eku = new OidCollection
        {
            new Oid(ClientAuthenticationOid, "Client Authentication"),
        };
        certificateRequest.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(eku, critical: true));

        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri($"urn:secure-transmission:device:{request.DeviceId:D}"));
        san.AddDnsName(request.DeviceDnsName);
        certificateRequest.CertificateExtensions.Add(san.Build(critical: false));

        return Task.FromResult<ReadOnlyMemory<byte>>(certificateRequest.CreateSigningRequest());
    }

    public Task<InstalledDeviceCertificate> InstallIssuedCertificateAsync(
        DeviceKeyDescriptor key,
        DeviceCertificateRequest request,
        IssuedCertificateChain certificateChain,
        CancellationToken cancellationToken)
    {
        EnsureWindows();
        cancellationToken.ThrowIfCancellationRequested();
        DeviceKeyRequirements.Validate(key);
        ArgumentNullException.ThrowIfNull(request);

        using var cngKey = OpenAndValidate(key);
        using var signingKey = new RSACng(cngKey);
        using var leaf = X509CertificateLoader.LoadCertificate(
            certificateChain.LeafCertificateDer.Span);
        ValidateIssuedLeafForInstallation(
            request,
            leaf,
            signingKey,
            certificateChain.IkeIdentity);

        using var certificateWithKey = leaf.CopyWithPrivateKey(signingKey);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(certificateWithKey);

        return Task.FromResult(new InstalledDeviceCertificate(
            Convert.ToHexString(SHA256.HashData(certificateWithKey.RawData)),
            certificateWithKey.NotAfter.ToUniversalTime(),
            key.KeyName,
            certificateChain.IkeIdentity));
    }

    public Task DeleteAsync(DeviceKeyDescriptor key, CancellationToken cancellationToken)
    {
        EnsureWindows();
        cancellationToken.ThrowIfCancellationRequested();
        DeviceKeyRequirements.Validate(key);

        if (CngKey.Exists(
                key.KeyName,
                CngProvider.MicrosoftPlatformCryptoProvider,
                CngKeyOpenOptions.MachineKey))
        {
            using var cngKey = CngKey.Open(
                key.KeyName,
                CngProvider.MicrosoftPlatformCryptoProvider,
                CngKeyOpenOptions.MachineKey);
            cngKey.Delete();
        }

        return Task.CompletedTask;
    }

    private static DeviceKeyDescriptor Describe(CngKey key) =>
        new(
            key.KeyName ?? throw new SecurityInvariantException("The TPM device key is not persisted."),
            key.Provider?.Provider ??
                throw new SecurityInvariantException("The TPM device key provider is unavailable."),
            DeviceKeyRequirements.Algorithm,
            key.IsMachineKey,
            IsMicrosoftPlatformProvider(key.Provider),
            IsExportable(key.ExportPolicy));

    private static CngKey OpenAndValidate(DeviceKeyDescriptor descriptor)
    {
        if (!CngKey.Exists(
                descriptor.KeyName,
                CngProvider.MicrosoftPlatformCryptoProvider,
                CngKeyOpenOptions.MachineKey))
        {
            throw new SecurityInvariantException("The TPM device key does not exist.");
        }

        var key = CngKey.Open(
            descriptor.KeyName,
            CngProvider.MicrosoftPlatformCryptoProvider,
            CngKeyOpenOptions.MachineKey);
        try
        {
            DeviceKeyRequirements.Validate(Describe(key));
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal static void ValidateIssuedLeafForInstallation(
        DeviceCertificateRequest request,
        X509Certificate2 leaf,
        RSA deviceKey,
        string? ikeIdentity = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(deviceKey);

        var now = DateTimeOffset.UtcNow;
        if (leaf.NotBefore.ToUniversalTime() > now.AddMinutes(5) ||
            leaf.NotAfter.ToUniversalTime() <= now)
        {
            throw new SecurityInvariantException("The issued device certificate is not currently valid.");
        }

        if (ikeIdentity is not null)
        {
            DeviceIkeIdentity.ValidateCertificateProfile(
                request.DeviceId,
                leaf,
                ikeIdentity);
        }

        var constraints = leaf.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .SingleOrDefault();
        if (constraints is null || constraints.CertificateAuthority)
        {
            throw new SecurityInvariantException(
                "The issued device certificate must be an end-entity certificate.");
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
            .Any(oid => string.Equals(oid.Value, ClientAuthenticationOid, StringComparison.Ordinal));
        if (!hasClientAuthentication)
        {
            throw new SecurityInvariantException(
                "The issued device certificate is missing the client-authentication usage.");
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

        using var certificateKey = leaf.GetRSAPublicKey()
            ?? throw new SecurityInvariantException(
                "The issued certificate does not contain an RSA public key.");
        var expected = deviceKey.ExportParameters(includePrivateParameters: false);
        var actual = certificateKey.ExportParameters(includePrivateParameters: false);
        if (expected.Modulus is null ||
            expected.Exponent is null ||
            actual.Modulus is null ||
            actual.Exponent is null ||
            !CryptographicOperations.FixedTimeEquals(
                expected.Modulus,
                actual.Modulus) ||
            !CryptographicOperations.FixedTimeEquals(
                expected.Exponent,
                actual.Exponent))
        {
            throw new SecurityInvariantException(
                "The issued certificate public key does not match the TPM key.");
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

    private static bool IsMicrosoftPlatformProvider(CngProvider provider) =>
        string.Equals(
            provider.Provider,
            CngProvider.MicrosoftPlatformCryptoProvider.Provider,
            StringComparison.Ordinal);

    private static bool IsExportable(CngExportPolicies policy) =>
        policy != CngExportPolicies.None;

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Microsoft Platform Crypto Provider requires Windows.");
        }
    }
}
