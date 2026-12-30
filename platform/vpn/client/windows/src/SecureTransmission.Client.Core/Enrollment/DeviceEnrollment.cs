using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Formats.Asn1;
using System.Text.RegularExpressions;
using SecureTransmission.Client.Security;

namespace SecureTransmission.Client.Enrollment;

public static class DeviceKeyRequirements
{
    public const string TpmProvider = "Microsoft Platform Crypto Provider";
    public const string Algorithm = "RSA_2048";

    public static void Validate(DeviceKeyDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);

        if (!string.Equals(descriptor.Provider, TpmProvider, StringComparison.Ordinal) ||
            !string.Equals(descriptor.Algorithm, Algorithm, StringComparison.Ordinal) ||
            !descriptor.IsMachineKey ||
            !descriptor.IsHardwareBacked ||
            descriptor.IsExportable)
        {
            throw new SecurityInvariantException(
                "The device key is not a non-exportable machine key backed by Microsoft Platform Crypto Provider.");
        }
    }
}

public sealed record DeviceKeyDescriptor(
    string KeyName,
    string Provider,
    string Algorithm,
    bool IsMachineKey,
    bool IsHardwareBacked,
    bool IsExportable);

public sealed record DeviceKeyCreationRequest(Guid DeviceId);

public sealed record DeviceCertificateRequest(
    Guid DeviceId,
    string DeviceDnsName,
    bool RequireTpmAttestation);

public sealed record TpmAttestationEvidence(
    string Format,
    ReadOnlyMemory<byte> Statement,
    IReadOnlyDictionary<string, string> Metadata);

/// <summary>
/// A one-use bootstrap bearer. ToString never reveals the value.
/// </summary>
public sealed class BootstrapAuthorization
{
    public BootstrapAuthorization(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 8192)
        {
            throw new ArgumentException("The bootstrap authorization is missing or too long.", nameof(value));
        }

        Value = value;
    }

    public string Value { get; }

    public override string ToString() => "BootstrapAuthorization { <redacted> }";
}

public sealed record EnrollmentSubmission(
    Guid DeviceId,
    ReadOnlyMemory<byte> CertificateSigningRequest,
    TpmAttestationEvidence? Attestation,
    BootstrapAuthorization BootstrapAuthorization);

public sealed record IssuedCertificateChain(
    ReadOnlyMemory<byte> LeafCertificateDer,
    IReadOnlyList<ReadOnlyMemory<byte>> IssuerCertificatesDer,
    EnrollmentAttestationVerification? AttestationVerification = null,
    string IkeIdentity = "");

public sealed record EnrollmentAttestationVerification(
    string Kind,
    bool Verified,
    string Verifier,
    string KeyId,
    Guid DeviceId,
    string CsrSha256,
    string PublicKeySpkiSha256);

public sealed record InstalledDeviceCertificate(
    string Thumbprint,
    DateTimeOffset NotAfter,
    string KeyName = "",
    string IkeIdentity = "");

public sealed record DeviceEnrollmentOutcome(
    InstalledDeviceCertificate Certificate,
    bool EnrollmentAttestationVerified,
    string? AttestationVerifier = null,
    string? AttestationKeyId = null);

public sealed record RenewalSubmission(
    Guid DeviceId,
    string CurrentCertificateThumbprintSha256,
    ReadOnlyMemory<byte> CertificateSigningRequest,
    TpmAttestationEvidence? Attestation);

public sealed record DeviceCertificateRevocationRequest(
    Guid DeviceId,
    string CertificateThumbprintSha256,
    string Reason);

public static partial class DeviceIkeIdentity
{
    private const string Base32Alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    private const string SubjectAlternativeNameOid = "2.5.29.17";
    private static readonly Regex IdentityPattern =
        CanonicalIdentityPattern();

    public static bool IsCanonicalForDevice(string? identity, Guid deviceId) =>
        deviceId != Guid.Empty &&
        TryGetDeviceId(identity, out var identityDeviceId) &&
        identityDeviceId == deviceId;

    public static bool TryGetDeviceId(string? identity, out Guid deviceId)
    {
        deviceId = Guid.Empty;
        var value = identity ?? string.Empty;
        return IdentityPattern.IsMatch(value) &&
               Guid.TryParseExact(
                   value.AsSpan(3, 32),
                   "N",
                   out deviceId) &&
               deviceId != Guid.Empty;
    }

    public static string FromCertificate(
        Guid deviceId,
        X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return FromSerial(deviceId, certificate.SerialNumber);
    }

    public static string FromSerial(Guid deviceId, string serialNumber)
    {
        if (deviceId == Guid.Empty ||
            string.IsNullOrWhiteSpace(serialNumber) ||
            serialNumber.Length > 32 ||
            serialNumber.Any(character => !char.IsAsciiHexDigit(character)))
        {
            throw new SecurityInvariantException(
                "The device certificate serial cannot form a canonical IKE identity.");
        }

        var serial = serialNumber
            .ToLowerInvariant()
            .PadLeft(32, '0');
        var encoded = Base32(Convert.FromHexString(serial));
        var identity = $"st-{deviceId:N}-{encoded}";
        if (!IsCanonicalForDevice(identity, deviceId))
        {
            throw new SecurityInvariantException(
                "The device certificate IKE identity is not canonical.");
        }

        return identity;
    }

    public static void ValidateCertificateProfile(
        Guid deviceId,
        X509Certificate2 certificate,
        string identity)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var expected = FromCertificate(deviceId, certificate);
        var serial = certificate.SerialNumber
            .ToLowerInvariant()
            .PadLeft(32, '0');
        var expectedDeviceUri =
            $"urn:secure-transmission:device:{deviceId:D}";
        var expectedCredentialUri =
            $"{expectedDeviceUri}:certificate:{serial}";
        if (!string.Equals(identity, expected, StringComparison.Ordinal) ||
            !string.Equals(
                certificate.Subject,
                $"CN={expected}",
                StringComparison.Ordinal))
        {
            throw new SecurityInvariantException(
                "The issued certificate subject is not bound to its generation-unique IKE identity.");
        }

        var extensions = certificate.Extensions
            .Cast<X509Extension>()
            .Where(extension => string.Equals(
                extension.Oid?.Value,
                SubjectAlternativeNameOid,
                StringComparison.Ordinal))
            .ToArray();
        if (extensions.Length != 1)
        {
            throw new SecurityInvariantException(
                "The issued certificate must contain one subject alternative name extension.");
        }

        try
        {
            var reader = new AsnReader(
                extensions[0].RawData,
                AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            if (!sequence.HasData ||
                sequence.PeekTag() != new Asn1Tag(TagClass.ContextSpecific, 2) ||
                !string.Equals(
                    sequence.ReadCharacterString(
                        UniversalTagNumber.IA5String,
                        new Asn1Tag(TagClass.ContextSpecific, 2)),
                    expected,
                    StringComparison.Ordinal))
            {
                throw new SecurityInvariantException(
                    "The first certificate SAN must be the generation-unique IKE DNS identity.");
            }

            var deviceUriFound = false;
            var credentialUriFound = false;
            while (sequence.HasData)
            {
                var tag = sequence.PeekTag();
                if (tag == new Asn1Tag(TagClass.ContextSpecific, 6))
                {
                    var uri = sequence.ReadCharacterString(
                        UniversalTagNumber.IA5String,
                        tag);
                    deviceUriFound |= string.Equals(
                        uri,
                        expectedDeviceUri,
                        StringComparison.Ordinal);
                    credentialUriFound |= string.Equals(
                        uri,
                        expectedCredentialUri,
                        StringComparison.Ordinal);
                }
                else
                {
                    sequence.ReadEncodedValue();
                }
            }

            reader.ThrowIfNotEmpty();
            if (!deviceUriFound || !credentialUriFound)
            {
                throw new SecurityInvariantException(
                    "The issued certificate URI SANs are not bound to its device and certificate generation.");
            }
        }
        catch (AsnContentException exception)
        {
            throw new SecurityInvariantException(
                "The issued certificate subject alternative name extension is invalid.",
                exception);
        }
    }

    private static string Base32(ReadOnlySpan<byte> bytes)
    {
        var output = new char[26];
        var outputIndex = 0;
        var value = 0;
        var bits = 0;
        foreach (var item in bytes)
        {
            value = (value << 8) | item;
            bits += 8;
            while (bits >= 5)
            {
                output[outputIndex++] = Base32Alphabet[
                    (value >> (bits - 5)) & 31];
                bits -= 5;
            }

            value &= bits == 0 ? 0 : (1 << bits) - 1;
        }

        if (bits > 0)
        {
            output[outputIndex++] = Base32Alphabet[(value << (5 - bits)) & 31];
        }

        return new string(output, 0, outputIndex);
    }

    [GeneratedRegex(
        "^st-[0-9a-f]{32}-[a-z2-7]{26}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex CanonicalIdentityPattern();
}

public interface IDeviceKeyStore
{
    Task<DeviceKeyDescriptor> CreateAsync(
        DeviceKeyCreationRequest request,
        CancellationToken cancellationToken);

    Task<ReadOnlyMemory<byte>> CreateCertificateSigningRequestAsync(
        DeviceKeyDescriptor key,
        DeviceCertificateRequest request,
        CancellationToken cancellationToken);

    Task<InstalledDeviceCertificate> InstallIssuedCertificateAsync(
        DeviceKeyDescriptor key,
        DeviceCertificateRequest request,
        IssuedCertificateChain certificateChain,
        CancellationToken cancellationToken);

    Task DeleteAsync(DeviceKeyDescriptor key, CancellationToken cancellationToken);
}

public interface ITpmAttestationProvider
{
    Task<TpmAttestationEvidence?> CreateEvidenceAsync(
        DeviceKeyDescriptor key,
        CancellationToken cancellationToken);
}

public interface IDeviceEnrollmentClient
{
    Task<IssuedCertificateChain> EnrollAsync(
        EnrollmentSubmission submission,
        CancellationToken cancellationToken);
}

public interface IDeviceCertificateRenewalClient
{
    Task<IssuedCertificateChain> RenewAsync(
        RenewalSubmission submission,
        CancellationToken cancellationToken);
}

public interface IDeviceCertificateRevocationClient
{
    Task RevokeAsync(
        DeviceCertificateRevocationRequest request,
        CancellationToken cancellationToken);
}

public interface IIssuedDeviceCertificateChainValidator
{
    void Validate(
        DeviceCertificateRequest request,
        IssuedCertificateChain certificateChain);
}

/// <summary>
/// Coordinates public-certificate enrollment. No API in this flow accepts or
/// returns a PFX, PKCS#12 object, private-key bytes, or export password.
/// </summary>
public sealed class DeviceEnrollmentCoordinator
{
    private const int MaximumCsrBytes = 64 * 1024;
    private const string AttestationVerificationKind =
        "secure-transmission.device-enrollment-attestation-verification.v1";
    private static readonly Regex AttestationIdentifierPattern =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private readonly IDeviceKeyStore _keyStore;
    private readonly ITpmAttestationProvider _attestationProvider;
    private readonly IDeviceEnrollmentClient _enrollmentClient;
    private readonly IIssuedDeviceCertificateChainValidator _chainValidator;
    private readonly string? _expectedAttestationKeyId;

    public DeviceEnrollmentCoordinator(
        IDeviceKeyStore keyStore,
        ITpmAttestationProvider attestationProvider,
        IDeviceEnrollmentClient enrollmentClient,
        IIssuedDeviceCertificateChainValidator chainValidator,
        string? expectedAttestationKeyId)
    {
        _keyStore = keyStore;
        _attestationProvider = attestationProvider;
        _enrollmentClient = enrollmentClient;
        _chainValidator = chainValidator;
        _expectedAttestationKeyId = expectedAttestationKeyId;
    }

    public async Task<InstalledDeviceCertificate> EnrollAsync(
        DeviceCertificateRequest request,
        BootstrapAuthorization bootstrapAuthorization,
        CancellationToken cancellationToken = default) =>
        (await EnrollWithVerificationAsync(
                request,
                bootstrapAuthorization,
                cancellationToken)
            .ConfigureAwait(false)).Certificate;

    public async Task<DeviceEnrollmentOutcome> EnrollWithVerificationAsync(
        DeviceCertificateRequest request,
        BootstrapAuthorization bootstrapAuthorization,
        CancellationToken cancellationToken = default)
    {
        ValidateRequest(request);
        ArgumentNullException.ThrowIfNull(bootstrapAuthorization);
        if (request.RequireTpmAttestation &&
            !AttestationIdentifierPattern.IsMatch(
                _expectedAttestationKeyId ?? string.Empty))
        {
            throw new SecurityInvariantException(
                "TPM attestation is required but the expected RA verifier key ID is not pinned.");
        }

        DeviceKeyDescriptor? key = null;
        var enrollmentCompleted = false;
        try
        {
            key = await _keyStore.CreateAsync(
                new DeviceKeyCreationRequest(request.DeviceId),
                cancellationToken).ConfigureAwait(false);
            DeviceKeyRequirements.Validate(key);

            var csr = await _keyStore.CreateCertificateSigningRequestAsync(
                key,
                request,
                cancellationToken).ConfigureAwait(false);
            if (csr.IsEmpty || csr.Length > MaximumCsrBytes)
            {
                throw new SecurityInvariantException("The generated certificate signing request is invalid.");
            }

            var attestation = await _attestationProvider.CreateEvidenceAsync(
                key,
                cancellationToken).ConfigureAwait(false);
            if (request.RequireTpmAttestation && attestation is null)
            {
                throw new SecurityInvariantException(
                    "TPM attestation is required by policy but the platform did not produce evidence.");
            }

            var issued = await _enrollmentClient.EnrollAsync(
                new EnrollmentSubmission(
                    request.DeviceId,
                    csr,
                    attestation,
                    bootstrapAuthorization),
                cancellationToken).ConfigureAwait(false);
            ValidateIssuedChain(issued);
            _chainValidator.Validate(request, issued);

            var attestationVerified = ValidateAttestationVerification(
                request,
                csr,
                attestation,
                issued,
                _expectedAttestationKeyId);
            if (request.RequireTpmAttestation && !attestationVerified)
            {
                throw new SecurityInvariantException(
                    "TPM attestation was required but the enrollment service did not return a device/CSR/key-bound verification receipt.");
            }

            var installed = await _keyStore.InstallIssuedCertificateAsync(
                key,
                request,
                issued,
                cancellationToken).ConfigureAwait(false);
            enrollmentCompleted = true;
            return new DeviceEnrollmentOutcome(
                installed,
                attestationVerified,
                issued.AttestationVerification?.Verifier,
                issued.AttestationVerification?.KeyId);
        }
        finally
        {
            if (!enrollmentCompleted && key is not null)
            {
                await _keyStore.DeleteAsync(key, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private static void ValidateRequest(DeviceCertificateRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.DeviceId == Guid.Empty)
        {
            throw new ArgumentException("A non-empty device ID is required.", nameof(request));
        }

        if (string.IsNullOrWhiteSpace(request.DeviceDnsName) ||
            request.DeviceDnsName.Length > 253 ||
            Uri.CheckHostName(request.DeviceDnsName) != UriHostNameType.Dns)
        {
            throw new ArgumentException("A valid device DNS name is required.", nameof(request));
        }
    }

    private static void ValidateIssuedChain(IssuedCertificateChain issued)
    {
        ArgumentNullException.ThrowIfNull(issued);
        if (issued.LeafCertificateDer.IsEmpty || issued.LeafCertificateDer.Length > MaximumCsrBytes)
        {
            throw new SecurityInvariantException("The enrollment service returned an invalid leaf certificate.");
        }

        if (issued.IssuerCertificatesDer.Any(certificate =>
                certificate.IsEmpty || certificate.Length > MaximumCsrBytes))
        {
            throw new SecurityInvariantException("The enrollment service returned an invalid issuer certificate.");
        }
    }

    private static bool ValidateAttestationVerification(
        DeviceCertificateRequest request,
        ReadOnlyMemory<byte> csr,
        TpmAttestationEvidence? submittedAttestation,
        IssuedCertificateChain issued,
        string? expectedAttestationKeyId)
    {
        var verification = issued.AttestationVerification;
        if (verification is null)
        {
            return false;
        }

        if (!verification.Verified ||
            submittedAttestation is null ||
            !string.Equals(
                verification.Kind,
                AttestationVerificationKind,
                StringComparison.Ordinal) ||
            !string.Equals(
                verification.Verifier,
                "ra-signed-verdict-v1",
                StringComparison.Ordinal) ||
            !AttestationIdentifierPattern.IsMatch(verification.KeyId ?? string.Empty) ||
            (request.RequireTpmAttestation &&
             !string.Equals(
                 verification.KeyId,
                 expectedAttestationKeyId,
                 StringComparison.Ordinal)) ||
            verification.DeviceId != request.DeviceId ||
            !IsLowerSha256(verification.CsrSha256) ||
            !IsLowerSha256(verification.PublicKeySpkiSha256) ||
            !string.Equals(
                verification.CsrSha256,
                Convert.ToHexString(SHA256.HashData(csr.Span)).ToLowerInvariant(),
                StringComparison.Ordinal))
        {
            throw new SecurityInvariantException(
                "The enrollment attestation verification receipt is invalid.");
        }

        try
        {
            using var leaf = X509CertificateLoader.LoadCertificate(
                issued.LeafCertificateDer.Span);
            var spki = leaf.PublicKey.ExportSubjectPublicKeyInfo();
            var spkiSha256 = Convert.ToHexString(SHA256.HashData(spki))
                .ToLowerInvariant();
            if (!string.Equals(
                    verification.PublicKeySpkiSha256,
                    spkiSha256,
                    StringComparison.Ordinal))
            {
                throw new SecurityInvariantException(
                    "The enrollment attestation receipt is not bound to the issued key.");
            }
        }
        catch (CryptographicException exception)
        {
            throw new SecurityInvariantException(
                "The enrollment attestation receipt certificate binding is invalid.",
                exception);
        }

        return true;
    }

    private static bool IsLowerSha256(string? value) =>
        value is { Length: 64 } &&
        value.All(character =>
            character is >= '0' and <= '9' or >= 'a' and <= 'f');
}
