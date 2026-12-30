using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Service;

internal sealed record WindowsInstallerEvidenceManifest(
    int SchemaVersion,
    string ProductName,
    string ProductVersion,
    string PackageSha256,
    string PackagePublisherSha256Thumbprint,
    IReadOnlyList<ExecutableInventoryEntry> ExecutableInventory,
    InstallerServiceEvidence Service,
    InstallerConfigurationFileEvidence ConfigurationFile,
    InstallerWfpEvidence Wfp,
    InstallerUpdateEvidence Update,
    InstallerUninstallEvidence Uninstall)
{
    public InstallerManifestValidationResult ValidateAgainst(
        ClientServiceConfiguration serviceConfiguration,
        string commissionedConfigurationPath)
    {
        ArgumentNullException.ThrowIfNull(serviceConfiguration);
        var failures = new List<string>();

        if (SchemaVersion != 1)
        {
            failures.Add("installer_manifest_schema_invalid");
        }

        if (!string.Equals(
                ProductName,
                InstallerManifestVerifier.ProductName,
                StringComparison.Ordinal))
        {
            failures.Add("installer_manifest_product_invalid");
        }

        if (!InstallerManifestVerifier.IsProductVersion(ProductVersion) ||
            !InstallerManifestVerifier.IsSha256Hex(PackageSha256) ||
            !InstallerManifestVerifier.IsSha256Hex(PackagePublisherSha256Thumbprint))
        {
            failures.Add("installer_manifest_release_identity_invalid");
        }

        ValidateExecutableInventory(serviceConfiguration, failures);
        ValidateService(serviceConfiguration, failures);
        ValidateConfigurationFile(commissionedConfigurationPath, failures);
        ValidateWfp(failures);
        ValidateUpdate(failures);
        ValidateUninstall(failures);

        return new InstallerManifestValidationResult(
            failures.Count == 0,
            failures.Count == 0 ? "ok" : failures[0],
            failures);
    }

    private void ValidateExecutableInventory(
        ClientServiceConfiguration serviceConfiguration,
        List<string> failures)
    {
        if (ExecutableInventory is null ||
            ExecutableInventory.Count != serviceConfiguration.ExecutableInventory.Count)
        {
            failures.Add("installer_manifest_executable_inventory_mismatch");
            return;
        }

        var manifestEntries = ExecutableInventory
            .Select(InstallerManifestVerifier.NormalizeExecutableInventoryEntry)
            .OrderBy(entry => entry.Role)
            .ThenBy(entry => entry.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var commissionedEntries = serviceConfiguration.ExecutableInventory
            .Select(InstallerManifestVerifier.NormalizeExecutableInventoryEntry)
            .OrderBy(entry => entry.Role)
            .ThenBy(entry => entry.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (manifestEntries.Length != commissionedEntries.Length ||
            manifestEntries
                .Zip(commissionedEntries)
                .Any(pair => !InstallerManifestVerifier.InventoryEntriesEqual(
                    pair.First,
                    pair.Second)))
        {
            failures.Add("installer_manifest_executable_inventory_mismatch");
        }
    }

    private void ValidateService(
        ClientServiceConfiguration serviceConfiguration,
        List<string> failures)
    {
        var servicePath = serviceConfiguration.ExecutableInventory
            .SingleOrDefault(entry => entry.Role == KillSwitchApplicationRole.ClientService)
            ?.ExecutablePath;
        if (Service is null ||
            !string.Equals(
                Service.ServiceName,
                InstallerManifestVerifier.ProductName,
                StringComparison.Ordinal) ||
            !string.Equals(Service.Account, "LocalSystem", StringComparison.Ordinal) ||
            !string.Equals(Service.StartType, "Automatic", StringComparison.Ordinal) ||
            !Service.RunsInSessionZero ||
            !Service.FailureActionsConfigured ||
            !InstallerManifestVerifier.PathsEqual(Service.ImagePath, servicePath))
        {
            failures.Add("installer_manifest_service_lifecycle_unsafe");
        }
    }

    private void ValidateConfigurationFile(
        string commissionedConfigurationPath,
        List<string> failures)
    {
        if (ConfigurationFile is null ||
            !InstallerManifestVerifier.PathsEqual(
                ConfigurationFile.Path,
                commissionedConfigurationPath) ||
            !ConfigurationFile.InheritanceDisabled ||
            !ConfigurationFile.OwnerRestrictedToSystemOrAdministrators ||
            !ConfigurationFile.MutatingAccessRestrictedToSystemAndAdministrators ||
            !ConfigurationFile.RejectsReparsePointsAndAlternateStreams)
        {
            failures.Add("installer_manifest_configuration_acl_unsafe");
        }
    }

    private void ValidateWfp(List<string> failures)
    {
        if (Wfp is null ||
            !Wfp.PersistentProviderAndSublayerCreatedBeforeIpcReadiness ||
            !Wfp.ProviderAndSublayerAclProtected ||
            !Wfp.FilterAclProtected ||
            !Wfp.ReconcilesBeforeIpcReady ||
            !Wfp.LeavesDefaultBlockDuringRepairAndFailedUpdate ||
            !Wfp.RemovesManagedObjectsOnlyOnSignedElevatedUninstall)
        {
            failures.Add("installer_manifest_wfp_lifecycle_unsafe");
        }
    }

    private void ValidateUpdate(List<string> failures)
    {
        if (Update is null ||
            !Update.PackageSignatureRequired ||
            !Update.ManifestSignatureRequired ||
            !Update.RequiresAdminApproval ||
            !Update.ReplacesExecutableInventoryAtomically ||
            !Update.RollbackSupported ||
            !Update.RollbackKeepsFailClosedUntilPreviousPolicyVerified)
        {
            failures.Add("installer_manifest_update_lifecycle_unsafe");
        }
    }

    private void ValidateUninstall(List<string> failures)
    {
        if (Uninstall is null ||
            !Uninstall.RequiresElevatedSignedUninstaller ||
            !Uninstall.RequiresPerDeviceSixDigitAdministratorKey ||
            !Uninstall.StoresOnlySaltedUninstallKeyVerifier ||
            !Uninstall.ValidatesKeyBeforeStoppingService ||
            !Uninstall.RateLimitsFailedKeyAttempts ||
            !Uninstall.RevokesTunnelAndClosesIpcBeforeRemovingFilters ||
            !Uninstall.ResetsIpv4AndIpv6DnsToDhcp ||
            !Uninstall.RemovesManagedIkev2ProfileAndProcesses ||
            !Uninstall.VerifiesNoManagedWfpObjectsRemain ||
            !Uninstall.RemovesCertificatesKeysAndConfigOnlyAfterTunnelStopped ||
            !Uninstall.LeavesAuditEvidence ||
            !Uninstall.FailsClosedOnPartialFailure)
        {
            failures.Add("installer_manifest_uninstall_lifecycle_unsafe");
        }
    }
}

internal sealed record InstallerServiceEvidence(
    string ServiceName,
    string Account,
    string StartType,
    string ImagePath,
    bool RunsInSessionZero,
    bool FailureActionsConfigured);

internal sealed record InstallerConfigurationFileEvidence(
    string Path,
    bool InheritanceDisabled,
    bool OwnerRestrictedToSystemOrAdministrators,
    bool MutatingAccessRestrictedToSystemAndAdministrators,
    bool RejectsReparsePointsAndAlternateStreams);

internal sealed record InstallerWfpEvidence(
    bool PersistentProviderAndSublayerCreatedBeforeIpcReadiness,
    bool ProviderAndSublayerAclProtected,
    bool FilterAclProtected,
    bool ReconcilesBeforeIpcReady,
    bool LeavesDefaultBlockDuringRepairAndFailedUpdate,
    bool RemovesManagedObjectsOnlyOnSignedElevatedUninstall);

internal sealed record InstallerUpdateEvidence(
    bool PackageSignatureRequired,
    bool ManifestSignatureRequired,
    bool RequiresAdminApproval,
    bool ReplacesExecutableInventoryAtomically,
    bool RollbackSupported,
    bool RollbackKeepsFailClosedUntilPreviousPolicyVerified);

internal sealed record InstallerUninstallEvidence(
    bool RequiresElevatedSignedUninstaller,
    bool RequiresPerDeviceSixDigitAdministratorKey,
    bool StoresOnlySaltedUninstallKeyVerifier,
    bool ValidatesKeyBeforeStoppingService,
    bool RateLimitsFailedKeyAttempts,
    bool RevokesTunnelAndClosesIpcBeforeRemovingFilters,
    bool ResetsIpv4AndIpv6DnsToDhcp,
    bool RemovesManagedIkev2ProfileAndProcesses,
    bool VerifiesNoManagedWfpObjectsRemain,
    bool RemovesCertificatesKeysAndConfigOnlyAfterTunnelStopped,
    bool LeavesAuditEvidence,
    bool FailsClosedOnPartialFailure);

internal sealed record InstallerManifestValidationResult(
    bool IsValid,
    string StatusCode,
    IReadOnlyList<string> Failures);

internal static partial class InstallerManifestVerifier
{
    public const string ProductName = "Secure Transmission VPN Client";
    private const int MaximumManifestBytes = 256 * 1024;
    private static readonly Regex ProductVersionPattern =
        new(
            "^[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][A-Za-z0-9][A-Za-z0-9._-]{0,63})?$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web)
        {
            MaxDepth = 32,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            Converters =
            {
                new JsonStringEnumConverter(
                    JsonNamingPolicy.CamelCase,
                    allowIntegerValues: false),
            },
        };

    public static InstallerManifestValidationResult ValidateFile(
        string manifestPath,
        ValidatedClientServiceConfiguration serviceConfiguration,
        string commissionedConfigurationPath)
    {
        if (string.IsNullOrWhiteSpace(manifestPath) ||
            !File.Exists(manifestPath))
        {
            throw new ServiceConfigurationException(
                "installer_manifest_file_invalid");
        }

        var information = new FileInfo(manifestPath);
        if (information.Length is <= 0 or > MaximumManifestBytes)
        {
            throw new ServiceConfigurationException(
                "installer_manifest_file_invalid");
        }

        var encoded = File.ReadAllBytes(manifestPath);
        return ParseAndValidate(
            encoded,
            serviceConfiguration,
            commissionedConfigurationPath);
    }

    internal static InstallerManifestValidationResult ParseAndValidate(
        ReadOnlySpan<byte> encoded,
        ValidatedClientServiceConfiguration serviceConfiguration,
        string commissionedConfigurationPath)
    {
        if (encoded.IsEmpty || encoded.Length > MaximumManifestBytes)
        {
            throw new ServiceConfigurationException(
                "installer_manifest_file_invalid");
        }

        try
        {
            using var document = JsonDocument.Parse(
                encoded.ToArray(),
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = SerializerOptions.MaxDepth,
                });
            ClientServiceConfigurationLoader.EnsureNoDuplicateProperties(
                document.RootElement);
            ClientServiceConfigurationLoader.EnsureNoForbiddenSecretMaterial(
                document.RootElement,
                "installer_manifest_forbidden_secret_material");
            var manifest =
                JsonSerializer.Deserialize<WindowsInstallerEvidenceManifest>(
                    encoded,
                    SerializerOptions);
            return manifest?.ValidateAgainst(
                       serviceConfiguration.Source,
                       commissionedConfigurationPath) ??
                   throw new ServiceConfigurationException(
                       "installer_manifest_invalid");
        }
        catch (ServiceConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is JsonException or NotSupportedException or
            ArgumentException or InvalidOperationException or OverflowException)
        {
            throw new ServiceConfigurationException(
                "installer_manifest_invalid");
        }
    }

    internal static bool IsProductVersion(string value) =>
        value is not null &&
        value.Length <= 80 &&
        ProductVersionPattern.IsMatch(value);

    internal static bool IsSha256Hex(string value) =>
        value is not null &&
        value.Length == 64 &&
        value.All(char.IsAsciiHexDigit);

    internal static bool PathsEqual(string? left, string? right)
    {
        if (string.IsNullOrWhiteSpace(left) ||
            string.IsNullOrWhiteSpace(right))
        {
            return false;
        }

        try
        {
            return string.Equals(
                Path.GetFullPath(left),
                Path.GetFullPath(right),
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (
            exception is ArgumentException or NotSupportedException or
            PathTooLongException)
        {
            return false;
        }
    }

    internal static ExecutableInventoryEntry NormalizeExecutableInventoryEntry(
        ExecutableInventoryEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!Enum.IsDefined(entry.Role) ||
            !IsSha256Hex(entry.Sha256) ||
            entry.PublisherSha256Thumbprints is null ||
            entry.PublisherSha256Thumbprints.Count is < 1 or > 8 ||
            entry.PublisherSha256Thumbprints.Any(thumbprint => !IsSha256Hex(thumbprint)))
        {
            throw new ArgumentException(
                "Installer executable inventory entries are invalid.");
        }

        return entry with
        {
            ExecutablePath = Path.GetFullPath(entry.ExecutablePath),
            Sha256 = entry.Sha256.ToUpperInvariant(),
            PublisherSha256Thumbprints = entry.PublisherSha256Thumbprints
                .Select(thumbprint => thumbprint.ToUpperInvariant())
                .Order(StringComparer.Ordinal)
                .ToArray(),
        };
    }

    internal static bool InventoryEntriesEqual(
        ExecutableInventoryEntry left,
        ExecutableInventoryEntry right) =>
        left.Role == right.Role &&
        string.Equals(
            left.ExecutablePath,
            right.ExecutablePath,
            StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.Sha256, right.Sha256, StringComparison.Ordinal) &&
        left.PublisherSha256Thumbprints.SequenceEqual(
            right.PublisherSha256Thumbprints,
            StringComparer.Ordinal);
}
