using System.Buffers.Binary;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SecureTransmission.Client.Service;

internal sealed record DeviceFingerprintMeasurements(
    string? HardwareIdentityHmacSha256,
    string? NetworkIdentityHmacSha256);

internal interface IDeviceFingerprintProvider
{
    DeviceFingerprintMeasurements Collect();
}

internal interface IDeviceFingerprintKeyStore
{
    byte[] LoadOrCreate();
}

internal interface IDeviceFingerprintSignalSource
{
    IReadOnlyCollection<string> HardwareSignals();

    IReadOnlyCollection<string> NetworkSignals();
}

/// <summary>
/// Produces unlinkable, device-local keyed fingerprints. Raw firmware, adapter,
/// address, and operating-system identifiers never leave this process.
/// </summary>
internal sealed class KeyedDeviceFingerprintProvider(
    IDeviceFingerprintKeyStore keyStore,
    IDeviceFingerprintSignalSource signalSource) : IDeviceFingerprintProvider
{
    private const int FingerprintKeyBytes = 32;
    private const int MaximumSignals = 128;
    private const int MaximumSignalBytes = 1024;

    public DeviceFingerprintMeasurements Collect()
    {
        var key = keyStore.LoadOrCreate();
        try
        {
            if (key.Length != FingerprintKeyBytes)
            {
                throw new SecurityException(
                    "The device fingerprint key has an invalid length.");
            }

            return new DeviceFingerprintMeasurements(
                Fingerprint(
                    key,
                    "secure-transmission/hardware-identity/v1",
                    signalSource.HardwareSignals()),
                Fingerprint(
                    key,
                    "secure-transmission/network-identity/v1",
                    signalSource.NetworkSignals()));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static string? Fingerprint(
        ReadOnlySpan<byte> key,
        string domain,
        IReadOnlyCollection<string> signals)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(domain);
        ArgumentNullException.ThrowIfNull(signals);
        if (key.Length != FingerprintKeyBytes)
        {
            throw new SecurityException(
                "The device fingerprint key has an invalid length.");
        }

        if (signals.Count > MaximumSignals)
        {
            throw new SecurityException(
                "The device fingerprint signal count is invalid.");
        }

        var normalized = signals
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value
                .Normalize(NormalizationForm.FormKC)
                .Trim()
                .ToUpperInvariant())
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();
        if (normalized.Length == 0)
        {
            return null;
        }

        using var payload = new MemoryStream();
        AppendBounded(payload, domain);
        foreach (var signal in normalized)
        {
            AppendBounded(payload, signal);
        }

        var bytes = payload.ToArray();
        byte[]? digest = null;
        try
        {
            digest = HMACSHA256.HashData(key, bytes);
            return Convert.ToHexStringLower(digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (digest is not null)
            {
                CryptographicOperations.ZeroMemory(digest);
            }
        }
    }

    private static void AppendBounded(Stream destination, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            if (bytes.Length is < 1 or > MaximumSignalBytes)
            {
                throw new SecurityException(
                    "A device fingerprint signal is outside its size bound.");
            }

            Span<byte> length = stackalloc byte[sizeof(int)];
            BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            destination.Write(length);
            destination.Write(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

internal sealed class WindowsDeviceFingerprintSignalSource :
    IDeviceFingerprintSignalSource
{
    private static readonly string[] BiosValueNames =
    [
        "BaseBoardManufacturer",
        "BaseBoardProduct",
        "BIOSVendor",
        "BIOSVersion",
        "SystemFamily",
        "SystemManufacturer",
        "SystemProductName",
        "SystemSKU",
        "SystemVersion",
    ];

    private static readonly HashSet<NetworkInterfaceType>
        PhysicalNetworkInterfaceTypes =
    [
        NetworkInterfaceType.Ethernet,
        NetworkInterfaceType.Ethernet3Megabit,
        NetworkInterfaceType.FastEthernetFx,
        NetworkInterfaceType.FastEthernetT,
        NetworkInterfaceType.GigabitEthernet,
        NetworkInterfaceType.Wireless80211,
    ];

    public IReadOnlyCollection<string> HardwareSignals()
    {
        RequireWindows();
        var values = new List<string>();
        AddRegistryValue(
            values,
            @"SOFTWARE\Microsoft\Cryptography",
            "MachineGuid",
            "windows-machine-guid");
        foreach (var name in BiosValueNames)
        {
            AddRegistryValue(
                values,
                @"HARDWARE\DESCRIPTION\System\BIOS",
                name,
                $"smbios-{name}");
        }

        AddRegistryValue(
            values,
            @"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "Identifier",
            "processor-identifier");
        return values;
    }

    public IReadOnlyCollection<string> NetworkSignals()
    {
        RequireWindows();
        var values = new List<string>();
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (!PhysicalNetworkInterfaceTypes.Contains(
                        adapter.NetworkInterfaceType))
                {
                    continue;
                }

                var address = adapter.GetPhysicalAddress().GetAddressBytes();
                try
                {
                    if (address.Length < 6 || address.All(value => value == 0))
                    {
                        continue;
                    }

                    var ipv4 = adapter.GetIPProperties().UnicastAddresses
                        .Where(item =>
                            item.Address.AddressFamily ==
                            AddressFamily.InterNetwork)
                        .Select(item => item.Address.ToString())
                        .Order(StringComparer.Ordinal)
                        .ToArray();
                    values.Add(string.Create(
                        System.Globalization.CultureInfo.InvariantCulture,
                        $"adapter={adapter.Id}|type={(int)adapter.NetworkInterfaceType}|mac={Convert.ToHexString(address)}|ipv4={string.Join(',', ipv4)}"));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(address);
                }
            }
        }
        catch (NetworkInformationException)
        {
            // A missing network signal is explicit (null) and becomes a
            // review finding if a previous accepted report had one.
        }

        return values;
    }

    private static void AddRegistryValue(
        List<string> destination,
        string keyPath,
        string valueName,
        string label)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                keyPath,
                writable: false);
            var value = key?.GetValue(
                valueName,
                null,
                RegistryValueOptions.DoNotExpandEnvironmentNames);
            var normalized = value switch
            {
                string text => text.Trim(),
                string[] items => string.Join(
                    ',',
                    items.Select(item => item.Trim())
                        .Where(item => item.Length > 0)),
                _ => string.Empty,
            };
            if (normalized.Length is > 0 and <= 768)
            {
                destination.Add($"{label}={normalized}");
            }
        }
        catch (Exception exception) when (
            exception is SecurityException or UnauthorizedAccessException or
                IOException)
        {
            // Optional raw inputs never weaken the certificate, installation,
            // WFP, or protected-DNS checks that remain mandatory.
        }
    }

    private static void RequireWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Device fingerprint collection requires Windows.");
        }
    }
}

internal interface IDeviceFingerprintKeyFileSecurity
{
    void PrepareParentDirectory(string path);

    FileStream CreateRestrictedFile(string path);

    void ValidateParentDirectory(string path);

    void ValidateFile(FileStream stream, string expectedPath);
}

internal sealed partial class WindowsDeviceFingerprintKeyFileSecurity :
    IDeviceFingerprintKeyFileSecurity
{
    private const uint FileReadAttributes = 0x00000080;
    private const uint ReadControl = 0x00020000;
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint FileShareDelete = 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const int MaximumWindowsPathCharacters = 32_767;
    private static readonly SecurityIdentifier LocalSystemSid = new(
        WellKnownSidType.LocalSystemSid,
        null);
    private static readonly SecurityIdentifier BuiltinAdministratorsSid = new(
        WellKnownSidType.BuiltinAdministratorsSid,
        null);

    public void PrepareParentDirectory(string path)
    {
        EnsureLocalPathSyntax(path);
        var existed = Directory.Exists(path);
        if (!existed)
        {
            Directory.CreateDirectory(path);
        }

        EnsureExactNonReparsePath(path, expectDirectory: true);
        var information = new DirectoryInfo(path);
        if (!existed)
        {
            var existingSecurity = GetDirectorySecurity(information);
            EnsureSystemOwner(existingSecurity);
            FileSystemAclExtensions.SetAccessControl(
                information,
                CreateDirectorySecurity());
        }

        ValidateAcl(GetDirectorySecurity(information), isDirectory: true);
    }

    public FileStream CreateRestrictedFile(string path)
    {
        EnsureLocalPathSyntax(path);
        var information = new FileInfo(path);
        var stream = information.Create(
            FileMode.CreateNew,
            FileSystemRights.Read |
            FileSystemRights.Write |
            FileSystemRights.Delete |
            FileSystemRights.ReadPermissions |
            FileSystemRights.ChangePermissions,
            FileShare.None,
            4096,
            FileOptions.WriteThrough,
            CreateFileSecurity());
        try
        {
            ValidateFile(stream, path);
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    public void ValidateParentDirectory(string path)
    {
        EnsureLocalPathSyntax(path);
        EnsureExactNonReparsePath(path, expectDirectory: true);
        ValidateAcl(
            GetDirectorySecurity(new DirectoryInfo(path)),
            isDirectory: true);
    }

    public void ValidateFile(FileStream stream, string expectedPath)
    {
        ArgumentNullException.ThrowIfNull(stream);
        EnsureLocalPathSyntax(expectedPath);
        EnsureExactNonReparseFileHandle(stream.SafeFileHandle, expectedPath);
        FileSecurity security;
        try
        {
            security = FileSystemAclExtensions.GetAccessControl(stream);
        }
        catch (Exception exception) when (
            exception is UnauthorizedAccessException or IOException or
                SystemException)
        {
            throw new SecurityException(
                "The fingerprint-key file ACL is unreadable.",
                exception);
        }

        ValidateAcl(security, isDirectory: false);
    }

    internal static void ValidateAclForTest(
        FileSystemSecurity security,
        bool isDirectory) =>
        ValidateAcl(security, isDirectory);

    private static DirectorySecurity GetDirectorySecurity(
        DirectoryInfo information)
    {
        try
        {
            return FileSystemAclExtensions.GetAccessControl(
                information,
                AccessControlSections.Access | AccessControlSections.Owner);
        }
        catch (Exception exception) when (
            exception is UnauthorizedAccessException or IOException or
                SystemException)
        {
            throw new SecurityException(
                "The fingerprint-key directory ACL is unreadable.",
                exception);
        }
    }

    private static void ValidateAcl(
        FileSystemSecurity security,
        bool isDirectory)
    {
        ArgumentNullException.ThrowIfNull(security);
        RawSecurityDescriptor descriptor;
        try
        {
            var encoded = security.GetSecurityDescriptorBinaryForm();
            descriptor = new RawSecurityDescriptor(encoded, offset: 0);
        }
        catch (Exception exception) when (
            exception is ArgumentException or SystemException)
        {
            throw new SecurityException(
                "The fingerprint-key ACL descriptor is unreadable.",
                exception);
        }

        var disallowedControlFlags =
            ControlFlags.DiscretionaryAclAutoInherited |
            ControlFlags.DiscretionaryAclAutoInheritRequired |
            ControlFlags.DiscretionaryAclDefaulted;
        if (descriptor.Owner != LocalSystemSid)
        {
            throw new SecurityException(
                "The fingerprint-key ACL owner must be LocalSystem.");
        }

        if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
            (descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 ||
            (descriptor.ControlFlags & disallowedControlFlags) != 0 ||
            descriptor.DiscretionaryAcl is not { Count: 2 } dacl)
        {
            throw new SecurityException(
                "The fingerprint-key DACL must be present, protected, and exact.");
        }

        var expectedAceFlags = isDirectory
            ? AceFlags.ContainerInherit | AceFlags.ObjectInherit
            : AceFlags.None;
        var sawSystem = false;
        var sawAdministrators = false;
        foreach (GenericAce genericAce in dacl)
        {
            if (genericAce is not CommonAce ace ||
                ace.IsCallback ||
                ace.AceQualifier != AceQualifier.AccessAllowed)
            {
                throw new SecurityException(
                    "The fingerprint-key ACL contains an unexpected access rule.");
            }

            var isSystem = ace.SecurityIdentifier == LocalSystemSid;
            var isAdministrators =
                ace.SecurityIdentifier == BuiltinAdministratorsSid;
            if (ace.AccessMask != (int)FileSystemRights.FullControl ||
                ace.AceFlags != expectedAceFlags ||
                (!isSystem && !isAdministrators) ||
                (isSystem && sawSystem) ||
                (isAdministrators && sawAdministrators))
            {
                throw new SecurityException(
                    "The fingerprint-key ACL contains an unexpected access rule.");
            }

            sawSystem |= isSystem;
            sawAdministrators |= isAdministrators;
        }

        if (!sawSystem || !sawAdministrators)
        {
            throw new SecurityException(
                "The fingerprint-key ACL is missing a required access rule.");
        }
    }

    private static void EnsureSystemOwner(FileSystemSecurity security)
    {
        SecurityIdentifier? owner;
        try
        {
            owner = security.GetOwner(typeof(SecurityIdentifier)) as
                SecurityIdentifier;
        }
        catch (Exception exception) when (
            exception is SystemException)
        {
            throw new SecurityException(
                "The fingerprint-key ACL owner is unreadable.",
                exception);
        }

        if (owner != LocalSystemSid)
        {
            throw new SecurityException(
                "The fingerprint-key ACL owner must be LocalSystem.");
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

    private static void EnsureLocalPathSyntax(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path))
        {
            throw new SecurityException(
                "The fingerprint-key path must be fully qualified.");
        }

        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath);
        if (!string.Equals(fullPath, path, StringComparison.OrdinalIgnoreCase) ||
            fullPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            root is null || root.Length != 3 ||
            !char.IsAsciiLetter(root[0]) ||
            root[1] != Path.VolumeSeparatorChar ||
            root[2] != Path.DirectorySeparatorChar ||
            fullPath.AsSpan(2).Contains(Path.VolumeSeparatorChar))
        {
            throw new SecurityException(
                "The fingerprint-key path must use its exact local path.");
        }
    }

    private static void EnsureExactNonReparsePath(
        string expectedPath,
        bool expectDirectory)
    {
        EnsureNoReparsePointAncestors(expectedPath);
        var flags = FileFlagOpenReparsePoint |
            (expectDirectory ? FileFlagBackupSemantics : 0);
        using var handle = CreateFile(
            expectedPath,
            FileReadAttributes | ReadControl,
            FileShareRead | FileShareWrite | FileShareDelete,
            IntPtr.Zero,
            OpenExisting,
            flags,
            IntPtr.Zero);
        if (handle.IsInvalid)
        {
            throw new SecurityException(
                "The fingerprint-key path cannot be opened safely.");
        }

        EnsureExactNonReparseHandle(handle, expectedPath, expectDirectory);
    }

    private static void EnsureNoReparsePointAncestors(string path)
    {
        var root = Path.GetPathRoot(path) ??
            throw new SecurityException(
                "The fingerprint-key path root is invalid.");
        var relative = Path.GetRelativePath(root, path);
        var components = relative.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);
        var current = root;
        try
        {
            for (var index = 0; index < components.Length - 1; index++)
            {
                current = Path.Combine(current, components[index]);
                var attributes = File.GetAttributes(current);
                if ((attributes & FileAttributes.Directory) == 0 ||
                    (attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new SecurityException(
                        "The fingerprint-key path contains an unsafe ancestor.");
                }
            }
        }
        catch (SecurityException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is UnauthorizedAccessException or IOException or
                SystemException)
        {
            throw new SecurityException(
                "The fingerprint-key path ancestors are unreadable.",
                exception);
        }
    }

    private static void EnsureExactNonReparseFileHandle(
        SafeFileHandle handle,
        string expectedPath) =>
        EnsureExactNonReparseHandle(handle, expectedPath, expectDirectory: false);

    private static void EnsureExactNonReparseHandle(
        SafeFileHandle handle,
        string expectedPath,
        bool expectDirectory)
    {
        if (!GetFileInformationByHandle(handle, out var information))
        {
            throw new SecurityException(
                "The fingerprint-key path metadata is unreadable.");
        }

        var isDirectory =
            (information.FileAttributes & FileAttributes.Directory) != 0;
        if ((information.FileAttributes & FileAttributes.ReparsePoint) != 0 ||
            isDirectory != expectDirectory)
        {
            throw new SecurityException(
                "The fingerprint-key path is a reparse point or has the wrong type.");
        }

        var resolvedPath = GetFinalPath(handle);
        if (!string.Equals(
                Path.GetFullPath(expectedPath),
                resolvedPath,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityException(
                "The fingerprint-key path resolved outside its exact local path.");
        }
    }

    private static string GetFinalPath(SafeFileHandle handle)
    {
        var buffer = Marshal.AllocHGlobal(
            checked(MaximumWindowsPathCharacters * sizeof(char)));
        try
        {
            var length = GetFinalPathNameByHandle(
                handle,
                buffer,
                MaximumWindowsPathCharacters,
                flags: 0);
            if (length == 0 || length >= MaximumWindowsPathCharacters)
            {
                throw new SecurityException(
                    "The fingerprint-key final path is unreadable.");
            }

            var resolved = Marshal.PtrToStringUni(buffer, checked((int)length)) ??
                throw new SecurityException(
                    "The fingerprint-key final path is unreadable.");
            const string localExtendedPrefix = @"\\?\";
            if (resolved.StartsWith(
                    localExtendedPrefix,
                    StringComparison.Ordinal))
            {
                resolved = resolved[localExtendedPrefix.Length..];
            }

            EnsureLocalPathSyntax(resolved);
            return Path.GetFullPath(resolved);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "CreateFileW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    private static partial SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(
        SafeFileHandle file,
        out ByHandleFileInformation information);

    [LibraryImport(
        "kernel32.dll",
        EntryPoint = "GetFinalPathNameByHandleW",
        SetLastError = true)]
    private static partial uint GetFinalPathNameByHandle(
        SafeFileHandle file,
        IntPtr path,
        int pathLength,
        uint flags);

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public FileAttributes FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }
}

internal sealed class LocalMachineDeviceFingerprintKeyStore :
    IDeviceFingerprintKeyStore
{
    private const int KeyBytes = 32;
    private const int PlaintextBytes = 4 + 1 + 16 + KeyBytes;
    private const int MaximumProtectedFileBytes = 16 * 1024;
    private static ReadOnlySpan<byte> Magic => "STFP"u8;
    private readonly Guid _deviceId;
    private readonly string _path;
    private readonly IDeviceFingerprintKeyFileSecurity _fileSecurity;
    private readonly object _sync = new();

    public LocalMachineDeviceFingerprintKeyStore(Guid deviceId, string path) :
        this(deviceId, path, new WindowsDeviceFingerprintKeyFileSecurity())
    {
    }

    internal LocalMachineDeviceFingerprintKeyStore(
        Guid deviceId,
        string path,
        IDeviceFingerprintKeyFileSecurity fileSecurity)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required.",
                nameof(deviceId));
        }

        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path) ||
            !string.Equals(
                Path.GetExtension(path),
                ".bin",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "A fully qualified local fingerprint-key path is required.",
                nameof(path));
        }

        _deviceId = deviceId;
        _path = Path.GetFullPath(path);
        _fileSecurity = fileSecurity ??
            throw new ArgumentNullException(nameof(fileSecurity));
        var root = Path.GetPathRoot(_path);
        if (_path.StartsWith(@"\\", StringComparison.Ordinal) ||
            root is null || root.Length != 3 ||
            _path.AsSpan(2).Contains(Path.VolumeSeparatorChar))
        {
            throw new ArgumentException(
                "The fingerprint-key path must use a local volume.",
                nameof(path));
        }
    }

    public static string DefaultPath(Guid deviceId) =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            $"device-fingerprint-key-{deviceId:N}.bin");

    public byte[] LoadOrCreate()
    {
        lock (_sync)
        {
            if (File.Exists(_path))
            {
                return Load();
            }

            var key = RandomNumberGenerator.GetBytes(KeyBytes);
            var plaintext = Encode(key);
            byte[]? protectedBytes = null;
            var returnKey = false;
            try
            {
                protectedBytes = LocalMachineDataProtection.Protect(plaintext);
                if (protectedBytes.Length > MaximumProtectedFileBytes)
                {
                    throw new SecurityException(
                        "The protected device fingerprint key is too large.");
                }

                if (!WriteNewAtomically(protectedBytes))
                {
                    return Load();
                }

                returnKey = true;
                return key;
            }
            finally
            {
                if (!returnKey)
                {
                    CryptographicOperations.ZeroMemory(key);
                }

                CryptographicOperations.ZeroMemory(plaintext);
                if (protectedBytes is not null)
                {
                    CryptographicOperations.ZeroMemory(protectedBytes);
                }
            }
        }
    }

    private byte[] Load()
    {
        using var stream = OpenValidatedStoredFile();
        var protectedBytes = new byte[checked((int)stream.Length)];
        byte[]? plaintext = null;
        try
        {
            stream.ReadExactly(protectedBytes);
            plaintext = LocalMachineDataProtection.Unprotect(protectedBytes);
            return Decode(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    private byte[] Encode(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeyBytes)
        {
            throw new SecurityException(
                "The device fingerprint key has an invalid length.");
        }

        var plaintext = new byte[PlaintextBytes];
        Magic.CopyTo(plaintext);
        plaintext[4] = 1;
        _deviceId.TryWriteBytes(plaintext.AsSpan(5, 16));
        key.CopyTo(plaintext.AsSpan(21, KeyBytes));
        return plaintext;
    }

    private byte[] Decode(ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length != PlaintextBytes ||
            !CryptographicOperations.FixedTimeEquals(
                plaintext[..4],
                Magic) ||
            plaintext[4] != 1 ||
            new Guid(plaintext.Slice(5, 16)) != _deviceId)
        {
            throw new SecurityException(
                "The protected device fingerprint key is invalid.");
        }

        return plaintext.Slice(21, KeyBytes).ToArray();
    }

    private bool WriteNewAtomically(byte[] protectedBytes)
    {
        var directory = Path.GetDirectoryName(_path) ??
            throw new SecurityException(
                "The fingerprint-key directory is invalid.");
        _fileSecurity.PrepareParentDirectory(directory);
        var temporaryPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream =
                   _fileSecurity.CreateRestrictedFile(temporaryPath))
            {
                stream.Write(protectedBytes);
                stream.Flush(flushToDisk: true);
            }

            try
            {
                File.Move(temporaryPath, _path, overwrite: false);
                File.SetAttributes(_path, FileAttributes.Hidden);
                using var validated = OpenValidatedStoredFile();
                return true;
            }
            catch (IOException) when (File.Exists(_path))
            {
                return false;
            }
        }
        finally
        {
            try
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException)
            {
                // The temporary file contains only DPAPI ciphertext.
            }
        }
    }

    private FileStream OpenValidatedStoredFile()
    {
        var directory = Path.GetDirectoryName(_path) ??
            throw new SecurityException(
                "The fingerprint-key directory is invalid.");
        _fileSecurity.ValidateParentDirectory(directory);
        FileStream stream;
        try
        {
            stream = new FileStream(
                _path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 4096,
                FileOptions.SequentialScan);
        }
        catch (Exception exception) when (
            exception is UnauthorizedAccessException or IOException or
                SystemException)
        {
            throw new SecurityException(
                "The protected device fingerprint key file is unreadable.",
                exception);
        }

        try
        {
            _fileSecurity.ValidateFile(stream, _path);
            if (stream.Length is <= 0 or > MaximumProtectedFileBytes)
            {
                throw new SecurityException(
                    "The protected device fingerprint key file is invalid.");
            }

            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }
}

internal sealed record LocalDeviceSecurityStateCleanupResult(
    bool IsValid,
    bool FingerprintKeyRemoved,
    bool PostureStateRemoved,
    string StatusCode);

internal static class LocalDeviceSecurityStateCleanup
{
    public static LocalDeviceSecurityStateCleanupResult Remove(Guid deviceId) =>
        Remove(
            deviceId,
            LocalMachineDeviceFingerprintKeyStore.DefaultPath(deviceId),
            LocalMachineDevicePostureStateStore.DefaultPath(deviceId));

    internal static LocalDeviceSecurityStateCleanupResult Remove(
        Guid deviceId,
        string fingerprintKeyPath,
        string postureStatePath)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required.",
                nameof(deviceId));
        }

        var fingerprintRemoved = RemoveExactLocalFile(
            fingerprintKeyPath,
            $"device-fingerprint-key-{deviceId:N}.bin");
        var postureRemoved = RemoveExactLocalFile(
            postureStatePath,
            $"device-posture-{deviceId:N}.bin");
        var valid = fingerprintRemoved && postureRemoved;
        return new LocalDeviceSecurityStateCleanupResult(
            valid,
            fingerprintRemoved,
            postureRemoved,
            valid ? "ok" : "uninstall_device_security_state_removal_failed");
    }

    private static bool RemoveExactLocalFile(
        string path,
        string expectedFileName)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path))
        {
            throw new SecurityException(
                "The protected device-state path is invalid.");
        }

        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath);
        if (fullPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            root is null || root.Length != 3 ||
            fullPath.AsSpan(2).Contains(Path.VolumeSeparatorChar) ||
            !string.Equals(
                Path.GetFileName(fullPath),
                expectedFileName,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new SecurityException(
                "The protected device-state path is outside its exact local binding.");
        }

        if (!File.Exists(fullPath))
        {
            return true;
        }

        var information = new FileInfo(fullPath);
        if ((information.Attributes &
             (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
        {
            throw new SecurityException(
                "The protected device-state file is unsafe for removal.");
        }

        File.SetAttributes(fullPath, FileAttributes.Normal);
        File.Delete(fullPath);
        return !File.Exists(fullPath);
    }
}
