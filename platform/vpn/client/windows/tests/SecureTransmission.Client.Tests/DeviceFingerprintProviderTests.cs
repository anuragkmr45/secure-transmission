using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using SecureTransmission.Client.Service;

namespace SecureTransmission.Client.Tests;

public sealed class DeviceFingerprintProviderTests
{
    [Fact]
    public void Fingerprint_IsStableAcrossSignalOrderCaseAndDuplicates()
    {
        var key = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var first = KeyedDeviceFingerprintProvider.Fingerprint(
            key,
            "secure-transmission/hardware-identity/v1",
            ["system-product=Workstation", " bios-vendor=Example "]);
        var second = KeyedDeviceFingerprintProvider.Fingerprint(
            key,
            "secure-transmission/hardware-identity/v1",
            [
                "BIOS-VENDOR=EXAMPLE",
                "SYSTEM-PRODUCT=WORKSTATION",
                "system-product=workstation",
            ]);

        Assert.Equal(first, second);
        Assert.Matches("^[a-f0-9]{64}$", first!);
    }

    [Fact]
    public void Fingerprint_IsDomainAndKeySeparatedAndNeverContainsRawSignals()
    {
        var firstKey = Enumerable.Repeat((byte)0x31, 32).ToArray();
        var secondKey = Enumerable.Repeat((byte)0x32, 32).ToArray();
        const string rawSignal = "machine-guid=RAW-DEVICE-IDENTIFIER";

        var hardware = KeyedDeviceFingerprintProvider.Fingerprint(
            firstKey,
            "secure-transmission/hardware-identity/v1",
            [rawSignal]);
        var network = KeyedDeviceFingerprintProvider.Fingerprint(
            firstKey,
            "secure-transmission/network-identity/v1",
            [rawSignal]);
        var anotherDevice = KeyedDeviceFingerprintProvider.Fingerprint(
            secondKey,
            "secure-transmission/hardware-identity/v1",
            [rawSignal]);

        Assert.NotEqual(hardware, network);
        Assert.NotEqual(hardware, anotherDevice);
        Assert.DoesNotContain("RAW-DEVICE-IDENTIFIER", hardware, StringComparison.Ordinal);
    }

    [Fact]
    public void Provider_ReturnsNullForUnavailableOptionalSignalsAndClearsKeyCopy()
    {
        var store = new RecordingKeyStore();
        var provider = new KeyedDeviceFingerprintProvider(
            store,
            new StaticSignals([], []));

        var result = provider.Collect();

        Assert.Null(result.HardwareIdentityHmacSha256);
        Assert.Null(result.NetworkIdentityHmacSha256);
        Assert.NotNull(store.LastReturnedKey);
        Assert.All(store.LastReturnedKey!, value => Assert.Equal(0, value));
    }

    [Fact]
    public void Provider_ProducesIndependentHardwareAndNetworkMeasurements()
    {
        var provider = new KeyedDeviceFingerprintProvider(
            new RecordingKeyStore(),
            new StaticSignals(
                ["system-product=Example", "machine-guid=Local"],
                ["adapter={A}|mac=001122334455|ipv4=192.0.2.10"]));

        var result = provider.Collect();

        Assert.Matches("^[a-f0-9]{64}$", result.HardwareIdentityHmacSha256!);
        Assert.Matches("^[a-f0-9]{64}$", result.NetworkIdentityHmacSha256!);
        Assert.NotEqual(
            result.HardwareIdentityHmacSha256,
            result.NetworkIdentityHmacSha256);
    }

    [Fact]
    public void FingerprintKeyAclPolicy_AcceptsOnlyExactSystemAndAdministratorRules()
    {
        var fileSecurity = new FileSecurity();
        fileSecurity.SetSecurityDescriptorSddlForm(
            "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
        var directorySecurity = new DirectorySecurity();
        directorySecurity.SetSecurityDescriptorSddlForm(
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");

        WindowsDeviceFingerprintKeyFileSecurity.ValidateAclForTest(
            fileSecurity,
            isDirectory: false);
        WindowsDeviceFingerprintKeyFileSecurity.ValidateAclForTest(
            directorySecurity,
            isDirectory: true);
    }

    [Theory]
    [InlineData("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)")]
    [InlineData("O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("O:SYG:SYD:P(D;;FR;;;BU)(A;;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("O:SYG:SYD:P(A;ID;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")]
    [InlineData("O:SYG:SYD:P(A;;FR;;;SY)(A;;FA;;;BA)")]
    public void FingerprintKeyAclPolicy_RejectsPermissiveOrRestoredFileAcl(
        string sddl)
    {
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm(sddl);

        Assert.Throws<SecurityException>(() =>
            WindowsDeviceFingerprintKeyFileSecurity.ValidateAclForTest(
                security,
                isDirectory: false));
    }

    [Theory]
    [InlineData("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)")]
    [InlineData("O:SYG:SYD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")]
    [InlineData("O:SYG:SYD:P(A;;FA;;;SY)(A;OICI;FA;;;BA)")]
    public void FingerprintKeyAclPolicy_RejectsPermissiveOrRestoredDirectoryAcl(
        string sddl)
    {
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm(sddl);

        Assert.Throws<SecurityException>(() =>
            WindowsDeviceFingerprintKeyFileSecurity.ValidateAclForTest(
                security,
                isDirectory: true));
    }

    [Fact]
    public void FingerprintKeyStore_ValidatesAfterCreationAndBeforeEveryLoad()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var deviceId = Guid.Parse("43b469d7-d4e3-4f6f-a120-f19cd49f388d");
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"st-fingerprint-key-{Guid.NewGuid():N}");
        var path = Path.Combine(
            directory,
            $"device-fingerprint-key-{deviceId:N}.bin");
        var security = new RecordingFingerprintKeyFileSecurity(path);
        var store = new LocalMachineDeviceFingerprintKeyStore(
            deviceId,
            path,
            security);
        try
        {
            var created = store.LoadOrCreate();
            CryptographicOperations.ZeroMemory(created);

            Assert.Equal(1, security.ParentValidationCount);
            Assert.Equal([path], security.ValidatedFinalFiles);

            security.RejectFinalFile = true;
            Assert.Throws<SecurityException>(() => store.LoadOrCreate());
            Assert.Equal(2, security.ParentValidationCount);
            Assert.Equal([path, path], security.ValidatedFinalFiles);

            security.RejectFinalFile = false;
            security.RejectParentDirectory = true;
            Assert.Throws<SecurityException>(() => store.LoadOrCreate());
            Assert.Equal(3, security.ParentValidationCount);
            Assert.Equal([path, path], security.ValidatedFinalFiles);
        }
        finally
        {
            if (File.Exists(path))
            {
                File.SetAttributes(path, FileAttributes.Normal);
            }

            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [Fact]
    public void AuthorizedCleanup_RemovesOnlyExactDeviceBoundSecurityState()
    {
        var deviceId = Guid.Parse("b1e805bd-10eb-4504-9982-c82d7960cd8d");
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"st-device-security-state-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        var fingerprintPath = Path.Combine(
            directory,
            $"device-fingerprint-key-{deviceId:N}.bin");
        var posturePath = Path.Combine(
            directory,
            $"device-posture-{deviceId:N}.bin");
        File.WriteAllBytes(fingerprintPath, [1, 2, 3]);
        File.WriteAllBytes(posturePath, [4, 5, 6]);
        try
        {
            var result = LocalDeviceSecurityStateCleanup.Remove(
                deviceId,
                fingerprintPath,
                posturePath);

            Assert.True(result.IsValid);
            Assert.True(result.FingerprintKeyRemoved);
            Assert.True(result.PostureStateRemoved);
            Assert.False(File.Exists(fingerprintPath));
            Assert.False(File.Exists(posturePath));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    private sealed class RecordingKeyStore : IDeviceFingerprintKeyStore
    {
        public byte[]? LastReturnedKey { get; private set; }

        public byte[] LoadOrCreate()
        {
            LastReturnedKey = Enumerable.Range(1, 32)
                .Select(value => (byte)value)
                .ToArray();
            return LastReturnedKey;
        }
    }

    private sealed class StaticSignals(
        IReadOnlyCollection<string> hardware,
        IReadOnlyCollection<string> network) : IDeviceFingerprintSignalSource
    {
        public IReadOnlyCollection<string> HardwareSignals() => hardware;

        public IReadOnlyCollection<string> NetworkSignals() => network;
    }

    private sealed class RecordingFingerprintKeyFileSecurity(string finalPath) :
        IDeviceFingerprintKeyFileSecurity
    {
        public int ParentValidationCount { get; private set; }

        public List<string> ValidatedFinalFiles { get; } = [];

        public bool RejectFinalFile { get; set; }

        public bool RejectParentDirectory { get; set; }

        public void PrepareParentDirectory(string path) =>
            Directory.CreateDirectory(path);

        public FileStream CreateRestrictedFile(string path) =>
            new(
                path,
                FileMode.CreateNew,
                FileAccess.ReadWrite,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.WriteThrough);

        public void ValidateParentDirectory(string path)
        {
            ParentValidationCount++;
            if (RejectParentDirectory)
            {
                throw new SecurityException(
                    "Injected fingerprint-key parent ACL rejection.");
            }
        }

        public void ValidateFile(FileStream stream, string expectedPath)
        {
            if (!string.Equals(
                    expectedPath,
                    finalPath,
                    StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            ValidatedFinalFiles.Add(expectedPath);
            if (RejectFinalFile)
            {
                throw new SecurityException(
                    "Injected fingerprint-key ACL rejection.");
            }
        }
    }
}
