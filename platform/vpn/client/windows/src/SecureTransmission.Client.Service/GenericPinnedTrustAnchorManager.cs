using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecureTransmission.Client.Service;

internal sealed record GenericTrustAnchorOwnershipReceipt(
    int SchemaVersion,
    string Kind,
    IReadOnlyList<string> PinnedAnchorSha256,
    IReadOnlyList<string> OwnedAnchorSha256)
{
    public const string ExpectedKind =
        "secure-transmission.windows-client.trust-anchor-ownership.v1";

    public void Validate()
    {
        if (SchemaVersion != 1 ||
            !string.Equals(Kind, ExpectedKind, StringComparison.Ordinal) ||
            PinnedAnchorSha256 is null ||
            PinnedAnchorSha256.Count is < 1 or > 8 ||
            OwnedAnchorSha256 is null ||
            OwnedAnchorSha256.Count > PinnedAnchorSha256.Count ||
            PinnedAnchorSha256.Any(hash => !IsSha256(hash)) ||
            OwnedAnchorSha256.Any(hash => !IsSha256(hash)) ||
            PinnedAnchorSha256.Distinct(StringComparer.Ordinal).Count() !=
                PinnedAnchorSha256.Count ||
            OwnedAnchorSha256.Distinct(StringComparer.Ordinal).Count() !=
                OwnedAnchorSha256.Count ||
            OwnedAnchorSha256.Except(
                    PinnedAnchorSha256,
                    StringComparer.Ordinal)
                .Any())
        {
            throw new ServiceConfigurationException(
                "generic_trust_ownership_invalid");
        }
    }

    private static bool IsSha256(string? value) =>
        value is not null &&
        value.Length == 64 &&
        value.All(character =>
            character is >= '0' and <= '9' or >= 'A' and <= 'F');
}

internal interface IGenericTrustAnchorStore
{
    bool Contains(string certificateSha256);

    void Add(X509Certificate2 certificate);

    void Remove(string certificateSha256);
}

internal interface IGenericTrustAnchorOwnershipReceiptStore
{
    bool Exists { get; }

    GenericTrustAnchorOwnershipReceipt Read();

    void Write(GenericTrustAnchorOwnershipReceipt receipt);

    void Delete();
}

internal sealed class GenericPinnedTrustAnchorManager
{
    private const int MaximumAnchorCharacters = 96 * 1024;
    private readonly IGenericTrustAnchorStore _trustStore;
    private readonly IGenericTrustAnchorOwnershipReceiptStore _receiptStore;

    public GenericPinnedTrustAnchorManager(
        IGenericTrustAnchorStore trustStore,
        IGenericTrustAnchorOwnershipReceiptStore receiptStore)
    {
        _trustStore = trustStore ??
            throw new ArgumentNullException(nameof(trustStore));
        _receiptStore = receiptStore ??
            throw new ArgumentNullException(nameof(receiptStore));
    }

    public static GenericPinnedTrustAnchorManager CreateDefault(string receiptPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Local-machine trust commissioning requires Windows.");
        }

        return new GenericPinnedTrustAnchorManager(
            new LocalMachineRootTrustAnchorStore(),
            new ProtectedGenericTrustAnchorOwnershipReceiptStore(receiptPath));
    }

    public void Install(IReadOnlyList<string> encodedPinnedAnchors)
    {
        var anchors = DecodeAndValidateAnchors(encodedPinnedAnchors);
        try
        {
            var pinnedHashes = anchors
                .Select(anchor => anchor.GetCertHashString(HashAlgorithmName.SHA256))
                .Order(StringComparer.Ordinal)
                .ToArray();
            var ownedHashes = new HashSet<string>(StringComparer.Ordinal);
            if (_receiptStore.Exists)
            {
                var existing = _receiptStore.Read();
                existing.Validate();
                if (!existing.PinnedAnchorSha256.SequenceEqual(
                        pinnedHashes,
                        StringComparer.Ordinal))
                {
                    throw new ServiceConfigurationException(
                        "generic_trust_ownership_anchor_mismatch");
                }

                ownedHashes.UnionWith(existing.OwnedAnchorSha256);
            }

            var addedThisAttempt = new List<string>();
            try
            {
                foreach (var anchor in anchors)
                {
                    var hash = anchor.GetCertHashString(HashAlgorithmName.SHA256);
                    if (_trustStore.Contains(hash))
                    {
                        continue;
                    }

                    _trustStore.Add(anchor);
                    if (!_trustStore.Contains(hash))
                    {
                        throw new CryptographicException(
                            "The pinned issuing trust anchor was not persisted.");
                    }

                    addedThisAttempt.Add(hash);
                    ownedHashes.Add(hash);
                }

                var receipt = new GenericTrustAnchorOwnershipReceipt(
                    1,
                    GenericTrustAnchorOwnershipReceipt.ExpectedKind,
                    pinnedHashes,
                    ownedHashes.Order(StringComparer.Ordinal).ToArray());
                receipt.Validate();
                _receiptStore.Write(receipt);
            }
            catch
            {
                foreach (var hash in addedThisAttempt)
                {
                    try
                    {
                        _trustStore.Remove(hash);
                    }
                    catch (Exception exception) when (
                        exception is CryptographicException or
                            UnauthorizedAccessException)
                    {
                    }
                }

                throw;
            }
        }
        finally
        {
            foreach (var anchor in anchors)
            {
                anchor.Dispose();
            }
        }
    }

    public int RemoveOwned()
    {
        if (!_receiptStore.Exists)
        {
            return 0;
        }

        var receipt = _receiptStore.Read();
        receipt.Validate();
        foreach (var hash in receipt.OwnedAnchorSha256)
        {
            _trustStore.Remove(hash);
        }

        _receiptStore.Delete();
        return receipt.OwnedAnchorSha256.Count;
    }

    internal static IReadOnlyList<X509Certificate2> DecodeAndValidateAnchors(
        IReadOnlyList<string> encodedPinnedAnchors)
    {
        if (encodedPinnedAnchors is null ||
            encodedPinnedAnchors.Count is < 1 or > 8)
        {
            throw new ServiceConfigurationException(
                "generic_issuing_trust_anchor_invalid");
        }

        var anchors = new List<X509Certificate2>(encodedPinnedAnchors.Count);
        try
        {
            foreach (var encoded in encodedPinnedAnchors)
            {
                if (string.IsNullOrEmpty(encoded) ||
                    encoded.Length > MaximumAnchorCharacters)
                {
                    throw new ServiceConfigurationException(
                        "generic_issuing_trust_anchor_invalid");
                }

                byte[] der;
                try
                {
                    der = Convert.FromBase64String(encoded);
                }
                catch (FormatException)
                {
                    throw new ServiceConfigurationException(
                        "generic_issuing_trust_anchor_invalid");
                }

                if (!string.Equals(
                        Convert.ToBase64String(der),
                        encoded,
                        StringComparison.Ordinal))
                {
                    throw new ServiceConfigurationException(
                        "generic_issuing_trust_anchor_invalid");
                }

                var certificate = X509CertificateLoader.LoadCertificate(der);
                ValidateRoot(certificate);
                anchors.Add(certificate);
            }

            if (anchors
                    .Select(anchor => anchor.GetCertHashString(HashAlgorithmName.SHA256))
                    .Distinct(StringComparer.Ordinal)
                    .Count() != anchors.Count)
            {
                throw new ServiceConfigurationException(
                    "generic_issuing_trust_anchor_invalid");
            }

            return anchors;
        }
        catch
        {
            foreach (var anchor in anchors)
            {
                anchor.Dispose();
            }

            throw;
        }
    }

    private static void ValidateRoot(X509Certificate2 certificate)
    {
        var constraints = certificate.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .SingleOrDefault();
        var keyUsage = certificate.Extensions
            .OfType<X509KeyUsageExtension>()
            .SingleOrDefault();
        var now = DateTimeOffset.UtcNow;
        if (certificate.HasPrivateKey ||
            constraints is null ||
            !constraints.CertificateAuthority ||
            keyUsage is null ||
            (keyUsage.KeyUsages & X509KeyUsageFlags.KeyCertSign) == 0 ||
            !certificate.SubjectName.RawData.AsSpan().SequenceEqual(
                certificate.IssuerName.RawData) ||
            now < certificate.NotBefore.ToUniversalTime() ||
            now >= certificate.NotAfter.ToUniversalTime())
        {
            certificate.Dispose();
            throw new ServiceConfigurationException(
                "generic_issuing_trust_anchor_invalid");
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(certificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        if (!chain.Build(certificate) ||
            chain.ChainElements.Count != 1 ||
            !CryptographicOperations.FixedTimeEquals(
                chain.ChainElements[0].Certificate.RawData,
                certificate.RawData))
        {
            certificate.Dispose();
            throw new ServiceConfigurationException(
                "generic_issuing_trust_anchor_invalid");
        }
    }
}

internal sealed class LocalMachineRootTrustAnchorStore
    : IGenericTrustAnchorStore
{
    public bool Contains(string certificateSha256)
    {
        using var store = Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
        var certificates = store.Certificates
            .Cast<X509Certificate2>()
            .ToArray();
        try
        {
            return certificates.Any(certificate => string.Equals(
                certificate.GetCertHashString(HashAlgorithmName.SHA256),
                certificateSha256,
                StringComparison.Ordinal));
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    public void Add(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var store = Open(OpenFlags.ReadWrite);
        store.Add(certificate);
    }

    public void Remove(string certificateSha256)
    {
        using var store = Open(OpenFlags.ReadWrite);
        var matches = store.Certificates
            .Cast<X509Certificate2>()
            .Where(certificate => string.Equals(
                certificate.GetCertHashString(HashAlgorithmName.SHA256),
                certificateSha256,
                StringComparison.Ordinal))
            .ToArray();
        try
        {
            foreach (var certificate in matches)
            {
                store.Remove(certificate);
            }
        }
        finally
        {
            foreach (var certificate in matches)
            {
                certificate.Dispose();
            }
        }
    }

    private static X509Store Open(OpenFlags flags)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Local-machine root trust requires Windows.");
        }

        var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(flags);
        return store;
    }
}

internal sealed class ProtectedGenericTrustAnchorOwnershipReceiptStore
    : IGenericTrustAnchorOwnershipReceiptStore
{
    private const int MaximumReceiptBytes = 32 * 1024;
    private static readonly JsonSerializerOptions Options =
        new(JsonSerializerDefaults.Web)
        {
            MaxDepth = 8,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };
    private readonly string _path;

    public ProtectedGenericTrustAnchorOwnershipReceiptStore(string path)
    {
        _path = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(_path) ||
            !string.Equals(
                Path.GetFileName(_path),
                "generic-trust-anchor-ownership.json",
                StringComparison.Ordinal))
        {
            throw new ServiceConfigurationException(
                "generic_trust_ownership_path_unsafe");
        }
    }

    public bool Exists => File.Exists(_path);

    public GenericTrustAnchorOwnershipReceipt Read()
    {
        EnsureSafePath(requireFile: true);
        var information = new FileInfo(_path);
        if (information.Length is <= 0 or > MaximumReceiptBytes)
        {
            throw new ServiceConfigurationException(
                "generic_trust_ownership_invalid");
        }

        try
        {
            var bytes = File.ReadAllBytes(_path);
            using var document = JsonDocument.Parse(
                bytes,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 8,
                });
            ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
                document.RootElement);
            var receipt = JsonSerializer.Deserialize<
                    GenericTrustAnchorOwnershipReceipt>(bytes, Options) ??
                throw new ServiceConfigurationException(
                    "generic_trust_ownership_invalid");
            receipt.Validate();
            return receipt;
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is JsonException or IOException or
                UnauthorizedAccessException or NotSupportedException)
        {
            throw new ServiceConfigurationException(
                "generic_trust_ownership_invalid");
        }
    }

    public void Write(GenericTrustAnchorOwnershipReceipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        receipt.Validate();
        EnsureSafePath(requireFile: false);
        var directory = Path.GetDirectoryName(_path) ??
            throw new ServiceConfigurationException(
                "generic_trust_ownership_path_unsafe");
        var directoryInfo = new DirectoryInfo(directory);
        FileSystemAclExtensions.SetAccessControl(
            directoryInfo,
            CreateDirectorySecurity());

        var bytes = Encoding.UTF8.GetBytes(
            JsonSerializer.Serialize(receipt, Options) + Environment.NewLine);
        if (bytes.Length > MaximumReceiptBytes)
        {
            throw new ServiceConfigurationException(
                "generic_trust_ownership_invalid");
        }

        var temporaryPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var information = new FileInfo(temporaryPath);
            using (var stream = information.Create(
                       FileMode.CreateNew,
                       FileSystemRights.Read | FileSystemRights.Write |
                       FileSystemRights.Delete | FileSystemRights.ReadPermissions |
                       FileSystemRights.ChangePermissions,
                       FileShare.None,
                       bufferSize: 4096,
                       FileOptions.WriteThrough,
                       CreateFileSecurity()))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, _path, overwrite: true);
            _ = Read();
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                try
                {
                    File.Delete(temporaryPath);
                }
                catch (Exception exception) when (
                    exception is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    public void Delete()
    {
        if (!File.Exists(_path))
        {
            return;
        }

        EnsureSafePath(requireFile: true);
        File.Delete(_path);
    }

    private void EnsureSafePath(bool requireFile)
    {
        var directory = Path.GetDirectoryName(_path) ??
            throw new ServiceConfigurationException(
                "generic_trust_ownership_path_unsafe");
        if (!Directory.Exists(directory) ||
            (File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0 ||
            (requireFile && !File.Exists(_path)) ||
            (File.Exists(_path) &&
             (File.GetAttributes(_path) & FileAttributes.ReparsePoint) != 0))
        {
            throw new ServiceConfigurationException(
                "generic_trust_ownership_path_unsafe");
        }
    }

    private static DirectorySecurity CreateDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm(
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        return security;
    }

    private static FileSecurity CreateFileSecurity()
    {
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm(
            "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
        return security;
    }
}
