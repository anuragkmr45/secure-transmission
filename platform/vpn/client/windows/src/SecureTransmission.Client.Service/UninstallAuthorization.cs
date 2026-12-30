using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SecureTransmission.Client.Service;

internal sealed record UninstallAuthorizationManifest(
    int SchemaVersion,
    string Kind,
    Guid DeviceId,
    string Format,
    int Iterations,
    string SaltBase64Url,
    string VerifierBase64Url,
    int Version);

internal sealed record UninstallAuthorizationResult(
    bool IsAuthorized,
    Guid DeviceId,
    string StatusCode);

internal sealed record UninstallAuthorizationReceipt(
    int SchemaVersion,
    string Kind,
    Guid DeviceId,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string NonceBase64Url,
    string MacBase64Url);

internal sealed record UninstallAttemptState(
    int SchemaVersion,
    DateTimeOffset WindowStartedAtUtc,
    int FailedAttempts,
    DateTimeOffset? LockedUntilUtc);

internal sealed record UninstallAuditEvent(
    int SchemaVersion,
    string Kind,
    DateTimeOffset TimestampUtc,
    Guid DeviceId,
    string Action,
    string Result,
    string StatusCode);

internal static class UninstallAuthorizationWorkflow
{
    internal const string ExpectedManifestKind =
        "secure-transmission.windows-client.uninstall-authorization.v1";
    internal const string ExpectedFormat = "pbkdf2-sha256.v1";
    internal const int RequiredIterations = 310_000;
    internal const int MaximumFailures = 5;
    internal static readonly TimeSpan AttemptWindow = TimeSpan.FromMinutes(15);
    internal static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);
    internal static readonly TimeSpan ReceiptLifetime = TimeSpan.FromMinutes(10);
    private const string ReceiptKind =
        "secure-transmission.windows-client.uninstall-receipt.v1";
    private const string AuditKind =
        "secure-transmission.windows-client.uninstall-audit.v1";
    private const int MaximumJsonBytes = 16 * 1024;
    private static readonly Regex SixDigitKeyPattern = new(
        "^[0-9]{6}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex KeyInputFileNamePattern = new(
        "^uninstall-key-[a-f0-9]{32}\\.input$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly JsonSerializerOptions JsonOptions =
        new(JsonSerializerDefaults.Web)
        {
            MaxDepth = 8,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };
    private static readonly object FileGate = new();

    public static UninstallAuthorizationResult AuthorizeFromKeyFile(
        string keyFilePath,
        string authorizationManifestPath,
        string deviceBindingManifestPath,
        string statePath,
        string receiptPath,
        string auditPath) =>
        AuthorizeFromKeyFile(
            keyFilePath,
            authorizationManifestPath,
            deviceBindingManifestPath,
            statePath,
            receiptPath,
            auditPath,
            DateTimeOffset.UtcNow);

    internal static UninstallAuthorizationResult AuthorizeFromKeyFile(
        string keyFilePath,
        string authorizationManifestPath,
        string deviceBindingManifestPath,
        string statePath,
        string receiptPath,
        string auditPath,
        DateTimeOffset now)
    {
        lock (FileGate)
        {
            var manifest = LoadManifest(authorizationManifestPath);
            EnsureDeviceBinding(manifest, deviceBindingManifestPath);
            byte[] keyBytes = [];
            try
            {
                keyBytes = ConsumeKeyFile(keyFilePath, authorizationManifestPath);
                var state = LoadAttemptState(statePath, now);
                if (state.LockedUntilUtc is { } lockedUntil && lockedUntil > now)
                {
                    AppendAudit(
                        auditPath,
                        manifest.DeviceId,
                        "authorize",
                        "denied",
                        "uninstall_key_locked",
                        now);
                    return new UninstallAuthorizationResult(
                        false,
                        manifest.DeviceId,
                        "uninstall_key_locked");
                }

                if (!VerifyKey(manifest, keyBytes))
                {
                    var failedAttempts = checked(state.FailedAttempts + 1);
                    var locked = failedAttempts >= MaximumFailures
                        ? now.Add(LockoutDuration)
                        : (DateTimeOffset?)null;
                    WriteJsonAtomic(
                        statePath,
                        new UninstallAttemptState(
                            1,
                            state.WindowStartedAtUtc,
                            failedAttempts,
                            locked));
                    var code = locked is null
                        ? "uninstall_key_invalid"
                        : "uninstall_key_locked";
                    AppendAudit(
                        auditPath,
                        manifest.DeviceId,
                        "authorize",
                        "denied",
                        code,
                        now);
                    return new UninstallAuthorizationResult(
                        false,
                        manifest.DeviceId,
                        code);
                }

                DeleteIfPresent(statePath);
                var receipt = CreateReceipt(manifest, now);
                WriteJsonAtomic(receiptPath, receipt);
                AppendAudit(
                    auditPath,
                    manifest.DeviceId,
                    "authorize",
                    "allowed",
                    "ok",
                    now);
                return new UninstallAuthorizationResult(
                    true,
                    manifest.DeviceId,
                    "ok");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyBytes);
            }
        }
    }

    public static UninstallAuthorizationResult ValidateCleanupReceipt(
        string authorizationManifestPath,
        string deviceBindingManifestPath,
        string receiptPath,
        string auditPath) =>
        ValidateCleanupReceipt(
            authorizationManifestPath,
            deviceBindingManifestPath,
            receiptPath,
            auditPath,
            DateTimeOffset.UtcNow);

    internal static UninstallAuthorizationResult ValidateCleanupReceipt(
        string authorizationManifestPath,
        string deviceBindingManifestPath,
        string receiptPath,
        string auditPath,
        DateTimeOffset now)
    {
        lock (FileGate)
        {
            var manifest = LoadManifest(authorizationManifestPath);
            EnsureDeviceBinding(manifest, deviceBindingManifestPath);
            try
            {
                var receipt = ReadJson<UninstallAuthorizationReceipt>(receiptPath);
                if (!ReceiptIsValid(manifest, receipt, now))
                {
                    throw new ServiceConfigurationException(
                        "uninstall_authorization_receipt_invalid");
                }

                AppendAudit(
                    auditPath,
                    manifest.DeviceId,
                    "cleanup",
                    "started",
                    "ok",
                    now);
                return new UninstallAuthorizationResult(
                    true,
                    manifest.DeviceId,
                    "ok");
            }
            catch (ServiceConfigurationException exception)
            {
                AppendAudit(
                    auditPath,
                    manifest.DeviceId,
                    "cleanup",
                    "denied",
                    exception.SafeCode,
                    now);
                return new UninstallAuthorizationResult(
                    false,
                    manifest.DeviceId,
                    exception.SafeCode);
            }
        }
    }

    public static void CompleteCleanup(
        string receiptPath,
        string auditPath,
        Guid deviceId,
        bool succeeded,
        string statusCode)
    {
        lock (FileGate)
        {
            AppendAudit(
                auditPath,
                deviceId,
                "cleanup",
                succeeded ? "completed" : "failed",
                statusCode,
                DateTimeOffset.UtcNow);
            if (succeeded)
            {
                DeleteIfPresent(receiptPath);
            }
        }
    }

    public static void AppendBreakGlassAudit(
        string auditPath,
        bool succeeded,
        string statusCode) =>
        AppendAudit(
            auditPath,
            Guid.Empty,
            "break_glass_wfp_cleanup",
            succeeded ? "completed" : "failed",
            statusCode,
            DateTimeOffset.UtcNow);

    internal static bool VerifyKey(
        UninstallAuthorizationManifest manifest,
        ReadOnlySpan<byte> keyBytes)
    {
        ValidateManifest(manifest);
        if (!IsSixDigitKey(keyBytes))
        {
            return false;
        }

        var salt = DecodeBase64Url(manifest.SaltBase64Url, 16);
        var expected = DecodeBase64Url(manifest.VerifierBase64Url, 32);
        var actual = new byte[32];
        var bindingPrefix = Encoding.UTF8.GetBytes(
            $"secure-transmission.device-uninstall.v1\0{manifest.DeviceId:D}\0");
        var password = new byte[bindingPrefix.Length + keyBytes.Length];
        try
        {
            bindingPrefix.CopyTo(password, 0);
            keyBytes.CopyTo(password.AsSpan(bindingPrefix.Length));
            Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                actual,
                manifest.Iterations,
                HashAlgorithmName.SHA256);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(expected);
            CryptographicOperations.ZeroMemory(actual);
            CryptographicOperations.ZeroMemory(bindingPrefix);
            CryptographicOperations.ZeroMemory(password);
        }
    }

    internal static UninstallAttemptState LoadAttemptState(
        string path,
        DateTimeOffset now)
    {
        if (!File.Exists(path))
        {
            return new UninstallAttemptState(1, now, 0, null);
        }

        try
        {
            var state = ReadJson<UninstallAttemptState>(path);
            if (state.SchemaVersion != 1 ||
                state.FailedAttempts is < 0 or > MaximumFailures ||
                state.WindowStartedAtUtc > now.AddMinutes(1) ||
                state.LockedUntilUtc > now.Add(LockoutDuration).AddMinutes(1))
            {
                throw new ServiceConfigurationException(
                    "uninstall_attempt_state_invalid");
            }

            return now - state.WindowStartedAtUtc >= AttemptWindow ||
                   state.LockedUntilUtc is { } lockedUntil && lockedUntil <= now
                ? new UninstallAttemptState(1, now, 0, null)
                : state;
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                JsonException or NotSupportedException or InvalidOperationException)
        {
            throw new ServiceConfigurationException(
                "uninstall_attempt_state_invalid");
        }
    }

    internal static UninstallAuthorizationManifest LoadManifest(string path)
    {
        var manifest = ReadJson<UninstallAuthorizationManifest>(path);
        ValidateManifest(manifest);
        return manifest;
    }

    private static void ValidateManifest(UninstallAuthorizationManifest manifest)
    {
        if (manifest.SchemaVersion != 1 ||
            !string.Equals(
                manifest.Kind,
                ExpectedManifestKind,
                StringComparison.Ordinal) ||
            manifest.DeviceId == Guid.Empty ||
            !string.Equals(
                manifest.Format,
                ExpectedFormat,
                StringComparison.Ordinal) ||
            manifest.Iterations != RequiredIterations ||
            manifest.Version <= 0)
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_manifest_invalid");
        }

        var salt = DecodeBase64Url(manifest.SaltBase64Url, 16);
        var verifier = DecodeBase64Url(manifest.VerifierBase64Url, 32);
        CryptographicOperations.ZeroMemory(salt);
        CryptographicOperations.ZeroMemory(verifier);
    }

    private static void EnsureDeviceBinding(
        UninstallAuthorizationManifest authorization,
        string bindingPath)
    {
        var binding = DeviceInstallationBindingVerifier.Load(bindingPath);
        if (binding.DeviceId != authorization.DeviceId)
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_device_mismatch");
        }
    }

    private static byte[] ConsumeKeyFile(
        string keyFilePath,
        string authorizationManifestPath)
    {
        var authorizationDirectory =
            Path.GetDirectoryName(Path.GetFullPath(authorizationManifestPath)) ??
            throw new ServiceConfigurationException(
                "uninstall_key_file_invalid");
        var inputDirectory = Path.Combine(authorizationDirectory, "Uninstall Input");
        var fullPath = Path.GetFullPath(keyFilePath ?? string.Empty);
        var expectedPrefix = Path.GetFullPath(inputDirectory)
            .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(
                expectedPrefix,
                StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(
                Path.GetDirectoryName(fullPath),
                Path.GetFullPath(inputDirectory),
                StringComparison.OrdinalIgnoreCase) ||
            !KeyInputFileNamePattern.IsMatch(Path.GetFileName(fullPath)) ||
            !File.Exists(fullPath))
        {
            throw new ServiceConfigurationException(
                "uninstall_key_file_invalid");
        }

        var bytes = new byte[6];
        try
        {
            var information = new FileInfo(fullPath);
            if (information.Length != 6 ||
                (information.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new ServiceConfigurationException(
                    "uninstall_key_file_invalid");
            }

            using (var stream = new FileStream(
                       fullPath,
                       FileMode.Open,
                       FileAccess.Read,
                       FileShare.None,
                       6,
                       FileOptions.DeleteOnClose |
                       FileOptions.SequentialScan))
            {
                stream.ReadExactly(bytes);
                if (stream.ReadByte() != -1 ||
                    !SixDigitKeyPattern.IsMatch(
                        Encoding.ASCII.GetString(bytes)))
                {
                    throw new ServiceConfigurationException(
                        "uninstall_key_file_invalid");
                }
            }

            EnsureKeyInputDeleted(fullPath);
            return bytes;
        }
        catch (ServiceConfigurationException)
        {
            CryptographicOperations.ZeroMemory(bytes);
            EnsureKeyInputDeleted(fullPath);
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                ArgumentException or NotSupportedException)
        {
            CryptographicOperations.ZeroMemory(bytes);
            try
            {
                EnsureKeyInputDeleted(fullPath);
            }
            catch (ServiceConfigurationException)
            {
                throw;
            }

            throw new ServiceConfigurationException(
                "uninstall_key_file_invalid");
        }
    }

    private static UninstallAuthorizationReceipt CreateReceipt(
        UninstallAuthorizationManifest manifest,
        DateTimeOffset now)
    {
        var nonce = RandomNumberGenerator.GetBytes(24);
        try
        {
            var unsigned = new UninstallAuthorizationReceipt(
                1,
                ReceiptKind,
                manifest.DeviceId,
                now,
                now.Add(ReceiptLifetime),
                EncodeBase64Url(nonce),
                string.Empty);
            return unsigned with
            {
                MacBase64Url = ComputeReceiptMac(manifest, unsigned),
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    private static bool ReceiptIsValid(
        UninstallAuthorizationManifest manifest,
        UninstallAuthorizationReceipt receipt,
        DateTimeOffset now)
    {
        if (receipt.SchemaVersion != 1 ||
            !string.Equals(receipt.Kind, ReceiptKind, StringComparison.Ordinal) ||
            receipt.DeviceId != manifest.DeviceId ||
            receipt.IssuedAtUtc > now.AddMinutes(1) ||
            receipt.ExpiresAtUtc <= now ||
            receipt.ExpiresAtUtc - receipt.IssuedAtUtc != ReceiptLifetime)
        {
            return false;
        }

        byte[] expected;
        byte[] actual;
        try
        {
            expected = DecodeBase64Url(ComputeReceiptMac(manifest, receipt), 32);
            actual = DecodeBase64Url(receipt.MacBase64Url, 32);
        }
        catch (ServiceConfigurationException)
        {
            return false;
        }

        try
        {
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    private static string ComputeReceiptMac(
        UninstallAuthorizationManifest manifest,
        UninstallAuthorizationReceipt receipt)
    {
        var verifier = DecodeBase64Url(manifest.VerifierBase64Url, 32);
        var payload = Encoding.UTF8.GetBytes(string.Join(
            "|",
            receipt.SchemaVersion.ToString(CultureInfo.InvariantCulture),
            receipt.Kind,
            receipt.DeviceId.ToString("D", CultureInfo.InvariantCulture),
            receipt.IssuedAtUtc.ToString("O", CultureInfo.InvariantCulture),
            receipt.ExpiresAtUtc.ToString("O", CultureInfo.InvariantCulture),
            receipt.NonceBase64Url));
        try
        {
            return EncodeBase64Url(HMACSHA256.HashData(verifier, payload));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(verifier);
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static T ReadJson<T>(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path) ||
            !File.Exists(path))
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_file_invalid");
        }

        var information = new FileInfo(path);
        if (information.Length is <= 0 or > MaximumJsonBytes ||
            (information.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_file_invalid");
        }

        try
        {
            var bytes = File.ReadAllBytes(path);
            using var document = JsonDocument.Parse(
                bytes,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = JsonOptions.MaxDepth,
                });
            ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
                document.RootElement);
            return JsonSerializer.Deserialize<T>(bytes, JsonOptions) ??
                   throw new ServiceConfigurationException(
                       "uninstall_authorization_file_invalid");
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                JsonException or NotSupportedException or
                ArgumentException or InvalidOperationException)
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_file_invalid");
        }
    }

    private static void WriteJsonAtomic<T>(string path, T value)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath) ??
                        throw new ServiceConfigurationException(
                            "uninstall_authorization_file_invalid");
        Directory.CreateDirectory(directory);
        var temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllBytes(
                temporaryPath,
                JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions));
            File.Move(temporaryPath, fullPath, overwrite: true);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                ArgumentException or NotSupportedException)
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_file_write_failed");
        }
        finally
        {
            DeleteIfPresent(temporaryPath);
        }
    }

    private static void AppendAudit(
        string path,
        Guid deviceId,
        string action,
        string result,
        string statusCode,
        DateTimeOffset now)
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(
            new UninstallAuditEvent(
                1,
                AuditKind,
                now,
                deviceId,
                action,
                result,
                statusCode),
            JsonOptions);
        var line = new byte[encoded.Length + 1];
        encoded.CopyTo(line, 0);
        line[^1] = (byte)'\n';
        try
        {
            var directory = Path.GetDirectoryName(Path.GetFullPath(path)) ??
                            throw new IOException();
            Directory.CreateDirectory(directory);
            using var stream = new FileStream(
                path,
                FileMode.Append,
                FileAccess.Write,
                FileShare.Read,
                4096,
                FileOptions.WriteThrough);
            stream.Write(line);
            stream.Flush(flushToDisk: true);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                ArgumentException or NotSupportedException)
        {
            throw new ServiceConfigurationException(
                "uninstall_audit_write_failed");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            CryptographicOperations.ZeroMemory(line);
        }
    }

    private static byte[] DecodeBase64Url(string? encoded, int expectedLength)
    {
        if (string.IsNullOrWhiteSpace(encoded) ||
            encoded.Contains('=') ||
            encoded.Any(value =>
                !(char.IsAsciiLetterOrDigit(value) || value is '-' or '_')))
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_manifest_invalid");
        }

        var padded = encoded.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch
        {
            0 => string.Empty,
            2 => "==",
            3 => "=",
            _ => throw new ServiceConfigurationException(
                "uninstall_authorization_manifest_invalid"),
        };
        try
        {
            var decoded = Convert.FromBase64String(padded);
            if (decoded.Length != expectedLength ||
                !string.Equals(
                    EncodeBase64Url(decoded),
                    encoded,
                    StringComparison.Ordinal))
            {
                CryptographicOperations.ZeroMemory(decoded);
                throw new ServiceConfigurationException(
                    "uninstall_authorization_manifest_invalid");
            }

            return decoded;
        }
        catch (FormatException)
        {
            throw new ServiceConfigurationException(
                "uninstall_authorization_manifest_invalid");
        }
    }

    private static string EncodeBase64Url(ReadOnlySpan<byte> value) =>
        Convert.ToBase64String(value)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static bool IsSixDigitKey(ReadOnlySpan<byte> keyBytes)
    {
        if (keyBytes.Length != 6)
        {
            return false;
        }

        foreach (var value in keyBytes)
        {
            if (value is < (byte)'0' or > (byte)'9')
            {
                return false;
            }
        }

        return true;
    }

    private static void DeleteIfPresent(string path)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                ArgumentException or NotSupportedException)
        {
        }
    }

    private static void EnsureKeyInputDeleted(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }

            if (File.Exists(path))
            {
                throw new IOException("The uninstall key input still exists.");
            }
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or
                ArgumentException or NotSupportedException)
        {
            throw new ServiceConfigurationException(
                "uninstall_key_file_delete_failed");
        }
    }
}
