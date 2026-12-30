using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecureTransmission.Client.Service;

internal interface IPendingBrokerSessionRevocationStore
{
    IReadOnlyDictionary<string, string> Load();

    void Save(IReadOnlyDictionary<string, string> pendingCredentials);
}

internal sealed class InMemoryPendingBrokerSessionRevocationStore :
    IPendingBrokerSessionRevocationStore
{
    private readonly object _stateLock = new();
    private Dictionary<string, string> _pending =
        new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyDictionary<string, string> Load()
    {
        lock (_stateLock)
        {
            return new Dictionary<string, string>(
                _pending,
                StringComparer.OrdinalIgnoreCase);
        }
    }

    public void Save(IReadOnlyDictionary<string, string> pendingCredentials)
    {
        ArgumentNullException.ThrowIfNull(pendingCredentials);
        lock (_stateLock)
        {
            _pending = new Dictionary<string, string>(
                pendingCredentials,
                StringComparer.OrdinalIgnoreCase);
        }
    }
}

internal sealed class LocalMachineProtectedBrokerSessionRevocationStore :
    IPendingBrokerSessionRevocationStore
{
    private const string Schema =
        "secure-transmission.pending-broker-session-revocations.v1";
    private const int MaximumEntries = 32;
    private const int MaximumFileBytes = 256 * 1024;
    private static readonly Regex AccessTokenPattern = new(
        "^[A-Za-z0-9._-]{64,4096}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private readonly string _path;

    public LocalMachineProtectedBrokerSessionRevocationStore(string path)
    {
        _path = ValidatePath(path);
    }

    public static string DefaultPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "pending-broker-session-revocations.bin");

    public IReadOnlyDictionary<string, string> Load()
    {
        if (!File.Exists(_path))
        {
            return new Dictionary<string, string>(
                StringComparer.OrdinalIgnoreCase);
        }

        var information = new FileInfo(_path);
        if ((information.Attributes &
             (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 ||
            information.Length is <= 0 or > MaximumFileBytes)
        {
            throw new SecurityException(
                "The pending broker-session revocation store is invalid.");
        }

        var protectedBytes = File.ReadAllBytes(_path);
        byte[]? plaintext = null;
        try
        {
            plaintext = LocalMachineDataProtection.Unprotect(protectedBytes);
            return Parse(plaintext);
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

    public void Save(IReadOnlyDictionary<string, string> pendingCredentials)
    {
        ArgumentNullException.ThrowIfNull(pendingCredentials);
        ValidateEntries(pendingCredentials);
        var plaintext = Serialize(pendingCredentials);
        byte[]? protectedBytes = null;
        try
        {
            protectedBytes = LocalMachineDataProtection.Protect(plaintext);
            if (protectedBytes.Length is <= 0 or > MaximumFileBytes)
            {
                throw new SecurityException(
                    "The protected broker-session revocation store exceeded its size limit.");
            }

            WriteAtomically(protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (protectedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(protectedBytes);
            }
        }
    }

    private static string ValidatePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException(
                "A fully-qualified local revocation-store path is required.",
                nameof(path));
        }

        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath);
        if (fullPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            root is null || root.Length != 3 ||
            fullPath.AsSpan(2).Contains(Path.VolumeSeparatorChar) ||
            !string.Equals(
                Path.GetExtension(fullPath),
                ".bin",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "The revocation-store path is not a supported local file.",
                nameof(path));
        }

        return fullPath;
    }

    private static Dictionary<string, string> Parse(byte[] plaintext)
    {
        try
        {
            using var document = JsonDocument.Parse(
                plaintext,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 4,
                });
            ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
                document.RootElement);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.EnumerateObject()
                    .Select(property => property.Name)
                    .ToHashSet(StringComparer.Ordinal)
                    .SetEquals(["schema", "pending"]) ||
                !root.TryGetProperty("schema", out var schema) ||
                schema.ValueKind != JsonValueKind.String ||
                !string.Equals(
                    schema.GetString(),
                    Schema,
                    StringComparison.Ordinal) ||
                !root.TryGetProperty("pending", out var pending) ||
                pending.ValueKind != JsonValueKind.Array ||
                pending.GetArrayLength() > MaximumEntries)
            {
                throw new SecurityException(
                    "The pending broker-session revocation store has an invalid shape.");
            }

            var entries = new Dictionary<string, string>(
                StringComparer.OrdinalIgnoreCase);
            foreach (var item in pending.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object ||
                    !item.EnumerateObject()
                        .Select(property => property.Name)
                        .ToHashSet(StringComparer.Ordinal)
                        .SetEquals(["state_key", "access_token"]) ||
                    !item.TryGetProperty("state_key", out var stateKey) ||
                    stateKey.ValueKind != JsonValueKind.String ||
                    !item.TryGetProperty("access_token", out var accessToken) ||
                    accessToken.ValueKind != JsonValueKind.String)
                {
                    throw new SecurityException(
                        "The pending broker-session revocation entry is invalid.");
                }

                var key = stateKey.GetString() ?? string.Empty;
                var token = accessToken.GetString() ?? string.Empty;
                ValidateEntry(key, token);
                if (!entries.TryAdd(key, token))
                {
                    throw new SecurityException(
                        "The pending broker-session revocation store contains duplicate logons.");
                }
            }

            return entries;
        }
        catch (JsonException exception)
        {
            throw new SecurityException(
                "The pending broker-session revocation store is not strict JSON.",
                exception);
        }
    }

    private static byte[] Serialize(
        IReadOnlyDictionary<string, string> pendingCredentials)
    {
        using var stream = new MemoryStream(8 * 1024);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", Schema);
            writer.WriteStartArray("pending");
            foreach (var item in pendingCredentials
                         .OrderBy(item => item.Key, StringComparer.OrdinalIgnoreCase))
            {
                writer.WriteStartObject();
                writer.WriteString("state_key", item.Key);
                writer.WriteString("access_token", item.Value);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private static void ValidateEntries(
        IReadOnlyDictionary<string, string> pendingCredentials)
    {
        if (pendingCredentials.Count > MaximumEntries)
        {
            throw new SecurityException(
                "Too many broker-session revocations are pending.");
        }

        foreach (var item in pendingCredentials)
        {
            ValidateEntry(item.Key, item.Value);
        }
    }

    private static void ValidateEntry(string stateKey, string accessToken)
    {
        if (string.IsNullOrWhiteSpace(stateKey) || stateKey.Length > 512 ||
            stateKey.Any(char.IsControl) ||
            !AccessTokenPattern.IsMatch(accessToken ?? string.Empty))
        {
            throw new SecurityException(
                "A pending broker-session revocation credential is invalid.");
        }
    }

    private void WriteAtomically(byte[] protectedBytes)
    {
        var directory = Path.GetDirectoryName(_path) ??
            throw new SecurityException(
                "The pending broker-session revocation directory is invalid.");
        Directory.CreateDirectory(directory);
        var directoryInformation = new DirectoryInfo(directory);
        if ((directoryInformation.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new SecurityException(
                "The pending broker-session revocation directory is unsafe.");
        }

        FileSystemAclExtensions.SetAccessControl(
            directoryInformation,
            CreateDirectorySecurity());
        if (File.Exists(_path) &&
            (File.GetAttributes(_path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new SecurityException(
                "The pending broker-session revocation store is unsafe.");
        }

        var temporaryPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var information = new FileInfo(temporaryPath);
            using (var stream = information.Create(
                       FileMode.CreateNew,
                       FileSystemRights.Read |
                       FileSystemRights.Write |
                       FileSystemRights.Delete |
                       FileSystemRights.ReadPermissions |
                       FileSystemRights.ChangePermissions,
                       FileShare.None,
                       bufferSize: 4096,
                       FileOptions.WriteThrough,
                       CreateFileSecurity()))
            {
                stream.Write(protectedBytes);
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, _path, overwrite: true);
            File.SetAttributes(_path, FileAttributes.Hidden);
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
            catch (IOException)
            {
                // The restricted temporary file contains only DPAPI ciphertext.
            }
            catch (UnauthorizedAccessException)
            {
                // The restricted temporary file contains only DPAPI ciphertext.
            }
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

internal static partial class LocalMachineDataProtection
{
    private const uint CryptProtectUiForbidden = 0x1;
    private const uint CryptProtectLocalMachine = 0x4;
    private const int MaximumPlaintextBytes = 192 * 1024;
    private static readonly byte[] OptionalEntropy = SHA256.HashData(
        "Secure Transmission pending broker revocations v1"u8);

    public static byte[] Protect(ReadOnlySpan<byte> plaintext) =>
        Transform(plaintext, protect: true);

    public static byte[] Unprotect(ReadOnlySpan<byte> protectedBytes) =>
        Transform(protectedBytes, protect: false);

    private static unsafe byte[] Transform(
        ReadOnlySpan<byte> value,
        bool protect)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Local-machine data protection requires Windows.");
        }

        if (value.IsEmpty || value.Length > MaximumPlaintextBytes)
        {
            throw new SecurityException(
                "The local-machine protected payload is outside its size bound.");
        }

        var input = value.ToArray();
        try
        {
            fixed (byte* inputPointer = input)
            fixed (byte* entropyPointer = OptionalEntropy)
            {
                var inputBlob = new DataBlob(input.Length, (IntPtr)inputPointer);
                var entropyBlob = new DataBlob(
                    OptionalEntropy.Length,
                    (IntPtr)entropyPointer);
                DataBlob outputBlob;
                var succeeded = protect
                    ? CryptProtectData(
                        ref inputBlob,
                        IntPtr.Zero,
                        ref entropyBlob,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        CryptProtectUiForbidden | CryptProtectLocalMachine,
                        out outputBlob)
                    : CryptUnprotectData(
                        ref inputBlob,
                        IntPtr.Zero,
                        ref entropyBlob,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        CryptProtectUiForbidden,
                        out outputBlob);
                if (succeeded == 0)
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }

                try
                {
                    if (outputBlob.Length is <= 0 or > MaximumPlaintextBytes ||
                        outputBlob.Data == IntPtr.Zero)
                    {
                        throw new SecurityException(
                            "The local-machine data-protection result is invalid.");
                    }

                    var output = new byte[outputBlob.Length];
                    Marshal.Copy(outputBlob.Data, output, 0, output.Length);
                    return output;
                }
                finally
                {
                    _ = LocalFree(outputBlob.Data);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    [LibraryImport("crypt32.dll", SetLastError = true)]
    private static partial int CryptProtectData(
        ref DataBlob dataIn,
        IntPtr description,
        ref DataBlob optionalEntropy,
        IntPtr reserved,
        IntPtr prompt,
        uint flags,
        out DataBlob dataOut);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    private static partial int CryptUnprotectData(
        ref DataBlob dataIn,
        IntPtr description,
        ref DataBlob optionalEntropy,
        IntPtr reserved,
        IntPtr prompt,
        uint flags,
        out DataBlob dataOut);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr LocalFree(IntPtr memory);

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DataBlob(int length, IntPtr data)
    {
        public readonly int Length = length;
        public readonly IntPtr Data = data;
    }
}
