using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SecureTransmission.Client.Service;

namespace SecureTransmission.Client.Tests;

public sealed class GenericPinnedTrustAnchorManagerTests
{
    [Fact]
    public void InstallAndRemoveOwned_TracksOnlyAnchorAddedByClient()
    {
        var encoded = CreateRootAnchor();
        var hash = Hash(encoded);
        var trust = new MemoryTrustStore();
        var receipts = new MemoryReceiptStore();
        var manager = new GenericPinnedTrustAnchorManager(trust, receipts);

        manager.Install([encoded]);
        manager.Install([encoded]);

        Assert.True(trust.Contains(hash));
        Assert.Equal(1, trust.AddCount);
        Assert.Equal([hash], receipts.Receipt!.PinnedAnchorSha256);
        Assert.Equal([hash], receipts.Receipt.OwnedAnchorSha256);
        Assert.Equal(1, manager.RemoveOwned());
        Assert.False(trust.Contains(hash));
        Assert.False(receipts.Exists);
    }

    [Fact]
    public void RemoveOwned_PreservesPreexistingPinnedAnchor()
    {
        var encoded = CreateRootAnchor();
        var hash = Hash(encoded);
        var trust = new MemoryTrustStore([hash]);
        var receipts = new MemoryReceiptStore();
        var manager = new GenericPinnedTrustAnchorManager(trust, receipts);

        manager.Install([encoded]);

        Assert.Empty(receipts.Receipt!.OwnedAnchorSha256);
        Assert.Equal(0, manager.RemoveOwned());
        Assert.True(trust.Contains(hash));
        Assert.Equal(0, trust.RemoveCount);
    }

    [Fact]
    public void Install_RollsBackAnchorWhenOwnershipReceiptCannotBePersisted()
    {
        var encoded = CreateRootAnchor();
        var hash = Hash(encoded);
        var trust = new MemoryTrustStore();
        var receipts = new MemoryReceiptStore { ThrowOnWrite = true };
        var manager = new GenericPinnedTrustAnchorManager(trust, receipts);

        Assert.Throws<IOException>(() => manager.Install([encoded]));

        Assert.False(trust.Contains(hash));
        Assert.Equal(1, trust.RemoveCount);
    }

    [Fact]
    public void Install_RejectsChangedPinnedAnchorAfterOwnershipRecorded()
    {
        var first = CreateRootAnchor("first");
        var second = CreateRootAnchor("second");
        var trust = new MemoryTrustStore();
        var receipts = new MemoryReceiptStore();
        var manager = new GenericPinnedTrustAnchorManager(trust, receipts);
        manager.Install([first]);

        var exception = Assert.Throws<ServiceConfigurationException>(() =>
            manager.Install([second]));

        Assert.Equal(
            "generic_trust_ownership_anchor_mismatch",
            exception.SafeCode);
        Assert.False(trust.Contains(Hash(second)));
    }

    [Fact]
    public void DecodeAndValidateAnchors_RejectsEndEntityCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=not-a-root",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature,
                true));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddDays(1));
        var encoded = Convert.ToBase64String(
            certificate.Export(X509ContentType.Cert));

        var exception = Assert.Throws<ServiceConfigurationException>(() =>
            GenericPinnedTrustAnchorManager.DecodeAndValidateAnchors([encoded]));

        Assert.Equal("generic_issuing_trust_anchor_invalid", exception.SafeCode);
    }

    private static string CreateRootAnchor(string commonName = "test-root")
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={commonName}",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign |
                X509KeyUsageFlags.CrlSign,
                true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddDays(1));
        return Convert.ToBase64String(certificate.Export(X509ContentType.Cert));
    }

    private static string Hash(string encoded)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(
            Convert.FromBase64String(encoded));
        return certificate.GetCertHashString(HashAlgorithmName.SHA256);
    }

    private sealed class MemoryTrustStore : IGenericTrustAnchorStore
    {
        private readonly HashSet<string> _hashes;

        public MemoryTrustStore(IEnumerable<string>? initial = null)
        {
            _hashes = new HashSet<string>(
                initial ?? [],
                StringComparer.Ordinal);
        }

        public int AddCount { get; private set; }

        public int RemoveCount { get; private set; }

        public bool Contains(string certificateSha256) =>
            _hashes.Contains(certificateSha256);

        public void Add(X509Certificate2 certificate)
        {
            AddCount++;
            _hashes.Add(
                certificate.GetCertHashString(HashAlgorithmName.SHA256));
        }

        public void Remove(string certificateSha256)
        {
            RemoveCount++;
            _hashes.Remove(certificateSha256);
        }
    }

    private sealed class MemoryReceiptStore
        : IGenericTrustAnchorOwnershipReceiptStore
    {
        public GenericTrustAnchorOwnershipReceipt? Receipt { get; private set; }

        public bool ThrowOnWrite { get; init; }

        public bool Exists => Receipt is not null;

        public GenericTrustAnchorOwnershipReceipt Read() =>
            Receipt ?? throw new InvalidOperationException();

        public void Write(GenericTrustAnchorOwnershipReceipt receipt)
        {
            if (ThrowOnWrite)
            {
                throw new IOException("receipt persistence failed");
            }

            Receipt = receipt;
        }

        public void Delete() => Receipt = null;
    }
}
