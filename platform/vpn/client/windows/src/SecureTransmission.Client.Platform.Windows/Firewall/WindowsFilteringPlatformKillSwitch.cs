using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using SecureTransmission.Client.Tunnel;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using Windows.Win32.Security;

namespace SecureTransmission.Client.Platform.Windows.Firewall;

public sealed record WfpReadOnlyInspection(
    bool EngineAvailable,
    bool ProviderInstalled,
    bool SubLayerInstalled,
    int OutboundTransportIpv4FilterCount,
    int OutboundTransportIpv6FilterCount,
    int AleAuthConnectIpv4FilterCount,
    int AleAuthConnectIpv6FilterCount,
    IReadOnlyCollection<long> PolicyGenerations,
    bool IsLocalSystem,
    bool IsElevatedAdministrator,
    bool IsSessionZero,
    bool MutationIdentityAccepted,
    string StatusCode)
{
    public int Ipv4FilterCount =>
        checked(OutboundTransportIpv4FilterCount + AleAuthConnectIpv4FilterCount);

    public int Ipv6FilterCount =>
        checked(OutboundTransportIpv6FilterCount + AleAuthConnectIpv6FilterCount);

    internal IReadOnlyCollection<Guid> ManagedFilterKeys { get; init; } = [];

    internal IReadOnlyCollection<ManagedFilterShape> ManagedFilterShapes { get; init; } = [];

    internal bool AllManagedFiltersPersistentAndEnabled { get; init; }

    internal bool AllManagedObjectSecurityDescriptorsRestricted { get; init; }
}

public sealed record WfpEnumerationPreflight(
    bool IsValid,
    int ManagedLayerCount,
    int ManagedFilterCount,
    string StatusCode);

public sealed record WfpPolicyTransactionPreflight(
    bool IsValid,
    int CompiledFilterCount,
    int ValidatedFilterCount,
    bool TransactionAborted,
    string StatusCode);

public sealed record WfpUninstallCleanupResult(
    bool IsValid,
    int DeletedFilterCount,
    bool ProviderRemoved,
    bool SubLayerRemoved,
    string StatusCode,
    int ResidualFilterCount = 0,
    bool ProviderStillInstalled = false,
    bool SubLayerStillInstalled = false);

/// <summary>
/// Applies persistent outbound-transport and ALE authorization WFP filters.
/// Only a LocalSystem service in session zero may mutate policy. The
/// unprivileged UI has no API that exposes this class or accepts raw filters.
/// </summary>
internal sealed class WindowsFilteringPlatformKillSwitch : IWfpController, IDisposable
{
    private static readonly TimeSpan DefaultUpdateLockWaitBudget =
        TimeSpan.FromSeconds(1);

    private readonly IWfpAuthorityVerifier _authority;
    private readonly IWfpEngineSessionFactory _sessionFactory;
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private readonly TimeSpan _updateLockWaitBudget;
    private bool _disposed;

    public WindowsFilteringPlatformKillSwitch()
        : this(new WindowsSystemServiceAuthorityVerifier(), new NativeWfpEngineSessionFactory())
    {
    }

    internal WindowsFilteringPlatformKillSwitch(
        IWfpAuthorityVerifier authority,
        IWfpEngineSessionFactory sessionFactory,
        TimeSpan? updateLockWaitBudget = null)
    {
        _authority = authority;
        _sessionFactory = sessionFactory;
        _updateLockWaitBudget =
            updateLockWaitBudget ?? DefaultUpdateLockWaitBudget;
        if (_updateLockWaitBudget <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(updateLockWaitBudget));
        }
    }

    public async Task ApplyFailClosedAsync(
        FailClosedNetworkPolicy policy,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var rules = WfpKillSwitchRuleCompiler.Compile(policy);
        await ApplyRulesAsync(
                policy.PolicyGeneration,
                rules,
                cancellationToken)
            .ConfigureAwait(false);
    }

    internal async Task ApplyPreEnrollmentAsync(
        PreEnrollmentNetworkPolicy policy,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var rules = WfpKillSwitchRuleCompiler.CompilePreEnrollment(policy);
        await ApplyRulesAsync(
                policy.PolicyGeneration,
                rules,
                cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task ApplyRulesAsync(
        long policyGeneration,
        IReadOnlyList<WfpCompiledRule> rules,
        CancellationToken cancellationToken)
    {
        _authority.EnsureCanMutate();

        if (!await TryEnterUpdateLockAsync(cancellationToken).ConfigureAwait(false))
        {
            throw new TimeoutException(
                "The WFP controller lock was not available within the commissioned wait budget.");
        }

        try
        {
            using var session = _sessionFactory.OpenWritable();
            session.RepairManagedObjectSecurityDescriptors();
            session.BeginTransaction();
            var transactionCompleted = false;
            try
            {
                session.EnsurePersistentProviderAndSubLayer();
                WfpGenerationGuard.EnsureCanReplace(
                    session.ReadManagedPolicyGenerations(),
                    policyGeneration);
                session.DeleteManagedFilters();
                foreach (var rule in rules)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    session.AddPersistentFilter(policyGeneration, rule);
                }

                session.CommitTransaction();
                transactionCompleted = true;
            }
            finally
            {
                if (!transactionCompleted)
                {
                    session.AbortTransaction();
                }
            }
        }
        finally
        {
            _updateLock.Release();
        }
    }

    public async Task<WfpUninstallCleanupResult> RemoveManagedObjectsForUninstallAsync(
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _authority.EnsureCanMutate();

        if (!await TryEnterUpdateLockAsync(cancellationToken).ConfigureAwait(false))
        {
            return new WfpUninstallCleanupResult(
                false,
                0,
                false,
                false,
                "wfp_controller_lock_unavailable");
        }

        try
        {
            using var session = _sessionFactory.OpenWritable();
            session.BeginTransaction();
            var transactionCompleted = false;
            try
            {
                var result = session.RemoveManagedProviderObjects();
                if (!result.IsValid ||
                    result.ResidualFilterCount != 0 ||
                    result.ProviderStillInstalled ||
                    result.SubLayerStillInstalled)
                {
                    throw new SecurityException(
                        "Managed WFP objects remain after uninstall cleanup.");
                }
                session.CommitTransaction();
                transactionCompleted = true;
                return result with
                {
                    IsValid = true,
                    StatusCode = "ok",
                };
            }
            finally
            {
                if (!transactionCompleted)
                {
                    session.AbortTransaction();
                }
            }
        }
        catch (WfpNativeException exception)
        {
            return new WfpUninstallCleanupResult(
                false,
                0,
                false,
                false,
                exception.SafeCode);
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or SecurityException or
                ArgumentException)
        {
            return new WfpUninstallCleanupResult(
                false,
                0,
                false,
                false,
                "wfp_uninstall_cleanup_failed");
        }
        finally
        {
            _updateLock.Release();
        }
    }

    public async Task<WfpProtectionHealth> InspectFailClosedAsync(
        FailClosedNetworkPolicy policy,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var rules = WfpKillSwitchRuleCompiler.Compile(policy);
        if (!await TryEnterUpdateLockAsync(cancellationToken).ConfigureAwait(false))
        {
            return new WfpProtectionHealth(
                false,
                policy.PolicyGeneration,
                [],
                "wfp_controller_lock_unavailable");
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var inspection = WindowsFilteringPlatformInspector.Inspect();
            return EvaluateInspectionCore(
                policy.PolicyGeneration,
                rules,
                inspection,
                NativeWfpApplicationId.FingerprintForPath);
        }
        finally
        {
            _updateLock.Release();
        }
    }

    internal async Task<WfpProtectionHealth> InspectPreEnrollmentAsync(
        PreEnrollmentNetworkPolicy policy,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var rules = WfpKillSwitchRuleCompiler.CompilePreEnrollment(policy);
        if (!await TryEnterUpdateLockAsync(cancellationToken).ConfigureAwait(false))
        {
            return new WfpProtectionHealth(
                false,
                policy.PolicyGeneration,
                [],
                "wfp_controller_lock_unavailable");
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            return EvaluateInspectionCore(
                policy.PolicyGeneration,
                rules,
                WindowsFilteringPlatformInspector.Inspect(),
                NativeWfpApplicationId.FingerprintForPath);
        }
        finally
        {
            _updateLock.Release();
        }
    }

    private Task<bool> TryEnterUpdateLockAsync(CancellationToken cancellationToken) =>
        _updateLock.WaitAsync(_updateLockWaitBudget, cancellationToken);

    internal static WfpProtectionHealth EvaluateInspection(
        FailClosedNetworkPolicy policy,
        WfpReadOnlyInspection inspection) =>
        EvaluateInspectionCore(
            policy.PolicyGeneration,
            WfpKillSwitchRuleCompiler.Compile(policy),
            inspection);

    internal static WfpProtectionHealth EvaluateInspectionWithNativeApplicationIds(
        FailClosedNetworkPolicy policy,
        WfpReadOnlyInspection inspection) =>
        EvaluateInspectionCore(
            policy.PolicyGeneration,
            WfpKillSwitchRuleCompiler.Compile(policy),
            inspection,
            NativeWfpApplicationId.FingerprintForPath);

    private static WfpProtectionHealth EvaluateInspectionCore(
        long policyGeneration,
        IReadOnlyCollection<WfpCompiledRule> rules,
        WfpReadOnlyInspection inspection,
        Func<string, string>? applicationIdFingerprintResolver = null)
    {
        var expectedKeys = rules
            .Select(rule =>
                WfpFilterIdentity.Create(
                    policyGeneration,
                    rule.Layer,
                    rule.RuleId))
            .ToHashSet();
        HashSet<ManagedFilterShape> expectedShapes;
        try
        {
            expectedShapes = rules
                .Select(rule =>
                    ManagedFilterShape.FromCompiledRule(
                        policyGeneration,
                        rule,
                        applicationIdFingerprintResolver))
                .ToHashSet();
        }
        catch (Exception exception) when (
            exception is WfpNativeException or SecurityException or
                InvalidOperationException or ArgumentException)
        {
            return new WfpProtectionHealth(
                false,
                policyGeneration,
                inspection.PolicyGenerations,
                exception is WfpNativeException native
                    ? native.SafeCode
                    : "wfp_application_id_fingerprint_unavailable");
        }
        var expectedTransportV4 = rules.Count(rule =>
            rule.Layer == WfpRuleLayer.OutboundTransport &&
            rule.AddressFamily == WfpRuleAddressFamily.Ipv4);
        var expectedTransportV6 = rules.Count(rule =>
            rule.Layer == WfpRuleLayer.OutboundTransport &&
            rule.AddressFamily == WfpRuleAddressFamily.Ipv6);
        var expectedAleV4 = rules.Count(rule =>
            rule.Layer == WfpRuleLayer.AleAuthConnect &&
            rule.AddressFamily == WfpRuleAddressFamily.Ipv4);
        var expectedAleV6 = rules.Count(rule =>
            rule.Layer == WfpRuleLayer.AleAuthConnect &&
            rule.AddressFamily == WfpRuleAddressFamily.Ipv6);
        var inventoryMatches =
            inspection.EngineAvailable &&
            inspection.ProviderInstalled &&
            inspection.SubLayerInstalled &&
            inspection.AllManagedFiltersPersistentAndEnabled &&
            inspection.AllManagedObjectSecurityDescriptorsRestricted &&
            inspection.OutboundTransportIpv4FilterCount == expectedTransportV4 &&
            inspection.OutboundTransportIpv6FilterCount == expectedTransportV6 &&
            inspection.AleAuthConnectIpv4FilterCount == expectedAleV4 &&
            inspection.AleAuthConnectIpv6FilterCount == expectedAleV6 &&
            inspection.PolicyGenerations.Count == 1 &&
            inspection.PolicyGenerations.Contains(policyGeneration) &&
            inspection.ManagedFilterKeys.ToHashSet().SetEquals(expectedKeys) &&
            inspection.ManagedFilterShapes.ToHashSet().SetEquals(expectedShapes);
        return new WfpProtectionHealth(
            inventoryMatches,
            policyGeneration,
            inspection.PolicyGenerations,
            inventoryMatches
                ? "ok"
                : inspection.StatusCode == "ok"
                    ? "wfp_policy_inventory_mismatch"
                    : inspection.StatusCode);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _updateLock.Dispose();
        GC.SuppressFinalize(this);
    }
}

public static class WindowsFilteringPlatformInspector
{
    public static WfpEnumerationPreflight ProbeManagedFilterEnumeration()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WfpEnumerationPreflight(false, 0, 0, "windows_required");
        }

        try
        {
            using var session = NativeWfpEngineSession.OpenReadOnly();
            var managedFilterCount = 0;
            foreach (var layer in WfpLayerSelector.ManagedLayers)
            {
                managedFilterCount = checked(
                    managedFilterCount + session.InspectManagedFilters(layer).Count);
            }

            return new WfpEnumerationPreflight(
                true,
                WfpLayerSelector.ManagedLayers.Count,
                managedFilterCount,
                "ok");
        }
        catch (WfpNativeException exception)
        {
            return new WfpEnumerationPreflight(false, 0, 0, exception.SafeCode);
        }
        catch (SecurityException)
        {
            return new WfpEnumerationPreflight(
                false,
                0,
                0,
                "wfp_managed_filter_metadata_invalid");
        }
    }

    public static WfpPolicyTransactionPreflight ProbePolicyTransaction(
        FailClosedNetworkPolicy policy)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WfpPolicyTransactionPreflight(
                false,
                0,
                0,
                false,
                "windows_required");
        }

        IReadOnlyList<WfpCompiledRule> rules;
        try
        {
            var disconnectedPolicy = policy with { TunnelInterfaceIndex = 0 };
            var connectedPolicy = policy with { TunnelInterfaceIndex = 1 };
            rules =
            [
                .. WfpKillSwitchRuleCompiler.Compile(disconnectedPolicy),
                .. WfpKillSwitchRuleCompiler.Compile(connectedPolicy),
            ];
        }
        catch (Exception exception) when (
            exception is ArgumentException or InvalidOperationException or
            OverflowException)
        {
            return new WfpPolicyTransactionPreflight(
                false,
                0,
                0,
                false,
                "wfp_policy_compile_invalid");
        }

        NativeWfpEngineSession? session = null;
        var transactionStarted = false;
        var transactionAborted = false;
        var validatedFilterCount = 0;
        var statusCode = "ok";
        try
        {
            session = NativeWfpEngineSession.OpenWritable();
            session.BeginTransaction();
            transactionStarted = true;
            var providerKey = Guid.NewGuid();
            var subLayerKey = Guid.NewGuid();
            session.AddValidationProviderAndSubLayer(providerKey, subLayerKey);
            for (var index = 0; index < rules.Count; index++)
            {
                session.AddValidationFilter(
                    policy.PolicyGeneration,
                    rules[index],
                    providerKey,
                    subLayerKey,
                    index);
                validatedFilterCount++;
            }
        }
        catch (WfpNativeException exception)
        {
            statusCode = exception.SafeCode;
        }
        catch (Exception exception) when (
            exception is ArgumentException or InvalidOperationException or
            OverflowException or SecurityException)
        {
            statusCode = "wfp_policy_transaction_shape_invalid";
        }
        finally
        {
            if (session is not null && transactionStarted)
            {
                try
                {
                    session.AbortTransactionChecked();
                    transactionAborted = true;
                }
                catch (WfpNativeException exception)
                {
                    statusCode = exception.SafeCode;
                }
            }

            session?.Dispose();
        }

        var isValid =
            string.Equals(statusCode, "ok", StringComparison.Ordinal) &&
            validatedFilterCount == rules.Count &&
            transactionAborted;
        return new WfpPolicyTransactionPreflight(
            isValid,
            rules.Count,
            validatedFilterCount,
            transactionAborted,
            isValid ? "ok" : statusCode);
    }

    public static WfpReadOnlyInspection Inspect()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WfpReadOnlyInspection(
                false,
                false,
                false,
                0,
                0,
                0,
                0,
                [],
                false,
                false,
                false,
                false,
                "windows_required");
        }

        var identity = WfpIdentitySnapshot.Capture();
        try
        {
            using var session = NativeWfpEngineSession.OpenReadOnly();
            var providerInstalled = session.IsProviderInstalled();
            var subLayerInstalled = session.IsSubLayerInstalled();
            if (providerInstalled && subLayerInstalled)
            {
                session.VerifyPersistentProviderAndSubLayer();
            }

            var transportV4 = providerInstalled
                ? session.InspectManagedFilters(PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V4)
                : ManagedFilterInspection.Empty;
            var transportV6 = providerInstalled
                ? session.InspectManagedFilters(PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V6)
                : ManagedFilterInspection.Empty;
            var aleV4 = providerInstalled
                ? session.InspectManagedFilters(PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4)
                : ManagedFilterInspection.Empty;
            var aleV6 = providerInstalled
                ? session.InspectManagedFilters(PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6)
                : ManagedFilterInspection.Empty;
            var objectSecurityDescriptorsRestricted =
                providerInstalled &&
                subLayerInstalled &&
                session.IsProviderSecurityDescriptorRestricted() &&
                session.IsSubLayerSecurityDescriptorRestricted() &&
                transportV4.AllSecurityDescriptorsRestricted &&
                transportV6.AllSecurityDescriptorsRestricted &&
                aleV4.AllSecurityDescriptorsRestricted &&
                aleV6.AllSecurityDescriptorsRestricted;
            var generations = transportV4.Generations
                .Concat(transportV6.Generations)
                .Concat(aleV4.Generations)
                .Concat(aleV6.Generations)
                .Distinct()
                .Order()
                .ToArray();
            return new WfpReadOnlyInspection(
                true,
                providerInstalled,
                subLayerInstalled,
                transportV4.Count,
                transportV6.Count,
                aleV4.Count,
                aleV6.Count,
                generations,
                identity.IsSystem,
                identity.IsElevatedAdministrator,
                identity.IsSessionZero,
                identity.MutationIdentityAccepted,
                (providerInstalled, subLayerInstalled) switch
                {
                    (true, true) => "ok",
                    (false, false) => "not_installed",
                    _ => "incomplete_installation",
                })
            {
                ManagedFilterKeys = transportV4.FilterKeys
                    .Concat(transportV6.FilterKeys)
                    .Concat(aleV4.FilterKeys)
                    .Concat(aleV6.FilterKeys)
                    .ToArray(),
                ManagedFilterShapes = transportV4.FilterShapes
                    .Concat(transportV6.FilterShapes)
                    .Concat(aleV4.FilterShapes)
                    .Concat(aleV6.FilterShapes)
                    .ToArray(),
                AllManagedFiltersPersistentAndEnabled =
                    transportV4.AllPersistentAndEnabled &&
                    transportV6.AllPersistentAndEnabled &&
                    aleV4.AllPersistentAndEnabled &&
                    aleV6.AllPersistentAndEnabled,
                AllManagedObjectSecurityDescriptorsRestricted =
                    objectSecurityDescriptorsRestricted,
            };
        }
        catch (WfpNativeException exception)
        {
            return new WfpReadOnlyInspection(
                false,
                false,
                false,
                0,
                0,
                0,
                0,
                [],
                identity.IsSystem,
                identity.IsElevatedAdministrator,
                identity.IsSessionZero,
                identity.MutationIdentityAccepted,
                exception.SafeCode);
        }
        catch (SecurityException)
        {
            return new WfpReadOnlyInspection(
                false,
                false,
                false,
                0,
                0,
                0,
                0,
                [],
                identity.IsSystem,
                identity.IsElevatedAdministrator,
                identity.IsSessionZero,
                identity.MutationIdentityAccepted,
                "wfp_managed_filter_metadata_invalid");
        }
    }
}

internal interface IWfpAuthorityVerifier
{
    void EnsureCanMutate();
}

internal interface IWfpEngineSessionFactory
{
    IWfpEngineSession OpenWritable();
}

internal interface IWfpEngineSession : IDisposable
{
    void RepairManagedObjectSecurityDescriptors();

    void BeginTransaction();

    void EnsurePersistentProviderAndSubLayer();

    IReadOnlyCollection<long> ReadManagedPolicyGenerations();

    void DeleteManagedFilters();

    void AddPersistentFilter(long generation, WfpCompiledRule rule);

    WfpUninstallCleanupResult RemoveManagedProviderObjects();

    bool IsProviderSecurityDescriptorRestricted();

    bool IsSubLayerSecurityDescriptorRestricted();

    void CommitTransaction();

    void AbortTransaction();
}

internal sealed class WindowsSystemServiceAuthorityVerifier : IWfpAuthorityVerifier
{
    public void EnsureCanMutate()
    {
        var identity = WfpIdentitySnapshot.Capture();
        if (!identity.MutationIdentityAccepted)
        {
            throw new SecurityException(
                "WFP mutation requires the LocalSystem service running elevated in Windows session zero.");
        }
    }
}

internal sealed partial record WfpIdentitySnapshot(
    bool IsSystem,
    bool IsElevatedAdministrator,
    bool IsSessionZero,
    string CaptureStatusCode = "ok")
{
    private const int ErrorInsufficientBuffer = 122;
    private const int TokenUserInformationClass = 1;
    private const int TokenGroupsInformationClass = 2;
    private const uint TokenQuery = 0x00000008;
    private const uint GroupEnabled = 0x00000004;
    private const uint GroupUseForDenyOnly = 0x00000010;
    private const uint MaximumTokenInformationBytes = 1024 * 1024;

    public bool MutationIdentityAccepted =>
        CaptureStatusCode == "ok" &&
        IsSystem &&
        IsElevatedAdministrator &&
        IsSessionZero;

    public static WfpIdentitySnapshot Capture()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WfpIdentitySnapshot(
                false,
                false,
                false,
                "windows_required");
        }

        try
        {
            using var process = Process.GetCurrentProcess();
            if (!OpenProcessToken(
                    process.Handle,
                    TokenQuery,
                    out var processToken))
            {
                return new WfpIdentitySnapshot(
                    false,
                    false,
                    process.SessionId == 0,
                    $"process_token_open_failed_win32_{Marshal.GetLastPInvokeError()}");
            }

            using (processToken)
            {
                var processUser = ReadTokenUser(processToken);
                var localSystem = new SecurityIdentifier(
                    WellKnownSidType.LocalSystemSid,
                    null);
                var administrators = new SecurityIdentifier(
                    WellKnownSidType.BuiltinAdministratorsSid,
                    null);
                return new WfpIdentitySnapshot(
                    processUser.Equals(localSystem),
                    HasEnabledTokenGroup(processToken, administrators),
                    process.SessionId == 0);
            }
        }
        catch (Win32Exception exception)
        {
            return new WfpIdentitySnapshot(
                false,
                false,
                false,
                $"process_token_inspection_failed_win32_{exception.NativeErrorCode}");
        }
        catch (InvalidDataException)
        {
            return new WfpIdentitySnapshot(
                false,
                false,
                false,
                "process_token_shape_invalid");
        }
        catch (SecurityException)
        {
            return new WfpIdentitySnapshot(
                false,
                false,
                false,
                "process_token_security_error");
        }
        catch (UnauthorizedAccessException)
        {
            return new WfpIdentitySnapshot(
                false,
                false,
                false,
                "process_token_access_denied");
        }
    }

    private static unsafe SecurityIdentifier ReadTokenUser(
        SafeAccessTokenHandle processToken)
    {
        var buffer = ReadTokenInformation(
            processToken,
            TokenUserInformationClass,
            out var returnedBytes);
        try
        {
            if (returnedBytes < sizeof(TokenUser))
            {
                throw new InvalidDataException(
                    "The process token user record is truncated.");
            }

            var tokenUser = (TokenUser*)buffer;
            if (tokenUser->User.Sid == IntPtr.Zero)
            {
                throw new InvalidDataException(
                    "The process token has no user SID.");
            }

            return new SecurityIdentifier(tokenUser->User.Sid);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static unsafe bool HasEnabledTokenGroup(
        SafeAccessTokenHandle processToken,
        SecurityIdentifier expectedGroup)
    {
        var buffer = ReadTokenInformation(
            processToken,
            TokenGroupsInformationClass,
            out var returnedBytes);
        try
        {
            var firstGroupOffset = IntPtr.Size;
            var groupSize = sizeof(SidAndAttributes);
            if (returnedBytes < firstGroupOffset)
            {
                throw new InvalidDataException(
                    "The process token group record is truncated.");
            }

            var count = *(uint*)buffer;
            var requiredGroupBytes = checked(
                (ulong)firstGroupOffset + (ulong)count * (uint)groupSize);
            if (requiredGroupBytes > returnedBytes)
            {
                throw new InvalidDataException(
                    "The process token group count exceeds its buffer.");
            }

            for (var index = 0u; index < count; index++)
            {
                var offset = checked(
                    firstGroupOffset + checked((int)index) * groupSize);
                var group = (SidAndAttributes*)((byte*)buffer + offset);
                if (group->Sid == IntPtr.Zero ||
                    (group->Attributes & GroupEnabled) == 0 ||
                    (group->Attributes & GroupUseForDenyOnly) != 0)
                {
                    continue;
                }

                if (new SecurityIdentifier(group->Sid).Equals(expectedGroup))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static IntPtr ReadTokenInformation(
        SafeAccessTokenHandle processToken,
        int informationClass,
        out uint returnedBytes)
    {
        _ = GetTokenInformation(
            processToken,
            informationClass,
            IntPtr.Zero,
            0,
            out var requiredBytes);
        var error = Marshal.GetLastPInvokeError();
        if (error != ErrorInsufficientBuffer ||
            requiredBytes == 0 ||
            requiredBytes > MaximumTokenInformationBytes)
        {
            throw error == ErrorInsufficientBuffer
                ? new InvalidDataException(
                    "The process token information size is invalid.")
                : new Win32Exception(error);
        }

        var buffer = Marshal.AllocHGlobal(checked((int)requiredBytes));
        if (GetTokenInformation(
                processToken,
                informationClass,
                buffer,
                requiredBytes,
                out returnedBytes) &&
            returnedBytes > 0 &&
            returnedBytes <= requiredBytes)
        {
            return buffer;
        }

        error = Marshal.GetLastPInvokeError();
        Marshal.FreeHGlobal(buffer);
        throw returnedBytes == 0 || returnedBytes > requiredBytes
            ? new InvalidDataException(
                "The process token information length is invalid.")
            : new Win32Exception(error);
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(
        IntPtr processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct SidAndAttributes
    {
        public readonly IntPtr Sid;
        public readonly uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct TokenUser
    {
        public readonly SidAndAttributes User;
    }

}

internal sealed class NativeWfpEngineSessionFactory : IWfpEngineSessionFactory
{
    public IWfpEngineSession OpenWritable() => NativeWfpEngineSession.OpenWritable();
}

internal static class WfpFilterProviderData
{
    public const int EncodedLength = 24;

    private const uint SchemaVersion = 1;
    private static ReadOnlySpan<byte> Magic => "STWFPGEN"u8;

    public static void Write(long generation, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(generation);
        if (destination.Length != EncodedLength)
        {
            throw new ArgumentException(
                "The WFP provider-data buffer has an invalid length.",
                nameof(destination));
        }

        destination.Clear();
        Magic.CopyTo(destination);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[8..12], SchemaVersion);
        BinaryPrimitives.WriteInt64LittleEndian(destination[16..24], generation);
    }

    public static bool TryRead(ReadOnlySpan<byte> source, out long generation)
    {
        generation = 0;
        if (source.Length != EncodedLength ||
            !source[..8].SequenceEqual(Magic) ||
            BinaryPrimitives.ReadUInt32LittleEndian(source[8..12]) != SchemaVersion ||
            BinaryPrimitives.ReadUInt32LittleEndian(source[12..16]) != 0)
        {
            return false;
        }

        generation = BinaryPrimitives.ReadInt64LittleEndian(source[16..24]);
        return generation > 0;
    }
}

internal unsafe delegate uint SecurityInfoByKeyReader(
    SafeHandle engineHandle,
    Guid? key,
    uint securityInfo,
    out PSID sidOwner,
    out PSID sidGroup,
    out ACL* dacl,
    out ACL* sacl,
    out PSECURITY_DESCRIPTOR securityDescriptor);

internal unsafe delegate uint SecurityInfoByKeyWriter(
    FWPM_ENGINE_HANDLE engineHandle,
    Guid* key,
    uint securityInfo,
    SID* sidOwner,
    SID* sidGroup,
    ACL* dacl,
    ACL* sacl);

internal sealed unsafe class NativeWfpEngineSession : IWfpEngineSession
{
    internal static readonly Guid ProviderKey =
        Guid.Parse("8f1a09d4-2306-4658-824b-4479d76d0e6e");
    internal static readonly Guid SubLayerKey =
        Guid.Parse("178565a7-118f-4927-82ea-e3487b2782ca");

    private const uint RpcAuthWinNt = 10;
    private const uint PersistentFlag = 1;
    private const uint FwpAlreadyExists = 0x80320009;
    private const uint FwpProviderNotFound = 0x80320005;
    private const uint FwpSubLayerNotFound = 0x80320007;
    private const int EnumerationPageSize = 128;
    private const int MaximumManagedConditionCount = 16;
    private const uint MaximumInspectableApplicationIdSize = 131_072;
    private const string DisplayPrefix = "Secure Transmission kill switch";

    private readonly FwpmEngineClose0SafeHandle _engine;
    private bool _transactionOpen;
    private bool _disposed;

    private NativeWfpEngineSession(FwpmEngineClose0SafeHandle engine)
    {
        _engine = engine;
    }

    public static NativeWfpEngineSession OpenWritable() => Open("open_write");

    public static NativeWfpEngineSession OpenReadOnly() => Open("open_read");

    public void BeginTransaction()
    {
        EnsureNotDisposed();
        ThrowIfError(PInvoke.FwpmTransactionBegin0(_engine, 0), "transaction_begin");
        _transactionOpen = true;
    }

    public void RepairManagedObjectSecurityDescriptors()
    {
        EnsureNotDisposed();
        if (_transactionOpen)
        {
            throw new InvalidOperationException(
                "WFP object security descriptor repair must run outside a WFP transaction.");
        }

        using var securityDescriptor = WfpObjectSecurityDescriptor.Create();
        if (IsProviderInstalled() && !IsProviderSecurityDescriptorRestricted())
        {
            SetSecurityDescriptor(
                PInvoke.FwpmProviderSetSecurityInfoByKey0,
                ProviderKey,
                "provider_security_repair",
                securityDescriptor);
        }

        if (IsSubLayerInstalled() && !IsSubLayerSecurityDescriptorRestricted())
        {
            SetSecurityDescriptor(
                PInvoke.FwpmSubLayerSetSecurityInfoByKey0,
                SubLayerKey,
                "sublayer_security_repair",
                securityDescriptor);
        }
    }

    public void EnsurePersistentProviderAndSubLayer()
    {
        EnsureTransaction();
        using var securityDescriptor = WfpObjectSecurityDescriptor.Create();
        fixed (char* providerName = "Secure Transmission VPN Client")
        fixed (char* providerDescription =
                   "Persistent fail-closed filters owned by the privileged VPN client service")
        {
            var provider = new FWPM_PROVIDER0
            {
                providerKey = ProviderKey,
                flags = PersistentFlag,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(providerName),
                    description = new PWSTR(providerDescription),
                },
            };
            var result = PInvoke.FwpmProviderAdd0(
                _engine,
                in provider,
                securityDescriptor.Pointer);
            ThrowUnlessAlreadyExists(result, "provider_add");
        }
        EnsureProviderShape();

        var providerKey = ProviderKey;
        var providerKeyPointer = &providerKey;
        fixed (char* subLayerName = "Secure Transmission outbound kill switch")
        fixed (char* subLayerDescription =
                   "Permit only the managed tunnel and minimal bootstrap traffic")
        {
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerKey,
                flags = PersistentFlag,
                providerKey = providerKeyPointer,
                weight = ushort.MaxValue,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(subLayerName),
                    description = new PWSTR(subLayerDescription),
                },
            };
            var result = PInvoke.FwpmSubLayerAdd0(
                _engine,
                in subLayer,
                securityDescriptor.Pointer);
            ThrowUnlessAlreadyExists(result, "sublayer_add");
        }
        EnsureSubLayerShape();
    }

    public void DeleteManagedFilters()
    {
        EnsureTransaction();
        foreach (var layer in WfpLayerSelector.ManagedLayers)
        {
            foreach (var filterId in EnumerateManagedFilters(layer).FilterIds)
            {
                ThrowIfError(PInvoke.FwpmFilterDeleteById0(_engine, filterId), "filter_delete");
            }
        }
    }

    public WfpUninstallCleanupResult RemoveManagedProviderObjects()
    {
        EnsureTransaction();
        var deletedFilterCount = 0;
        foreach (var layer in WfpLayerSelector.ManagedLayers)
        {
            foreach (var filterId in EnumerateManagedFilters(layer).FilterIds)
            {
                ThrowIfError(
                    PInvoke.FwpmFilterDeleteById0(_engine, filterId),
                    "uninstall_filter_delete");
                deletedFilterCount++;
            }
        }

        var subLayerRemoved = DeleteSubLayerIfInstalled();
        var providerRemoved = DeleteProviderIfInstalled();
        var residualFilterCount = WfpLayerSelector.ManagedLayers
            .Sum(layer => EnumerateManagedFilters(layer).FilterIds.Count);
        var providerStillInstalled = IsProviderInstalled();
        var subLayerStillInstalled = IsSubLayerInstalled();
        var isValid = residualFilterCount == 0 &&
                      !providerStillInstalled &&
                      !subLayerStillInstalled;
        return new WfpUninstallCleanupResult(
            isValid,
            deletedFilterCount,
            providerRemoved,
            subLayerRemoved,
            isValid ? "ok" : "wfp_uninstall_residual_objects",
            residualFilterCount,
            providerStillInstalled,
            subLayerStillInstalled);
    }

    public IReadOnlyCollection<long> ReadManagedPolicyGenerations()
    {
        EnsureTransaction();
        return WfpLayerSelector.ManagedLayers
            .SelectMany(layer => EnumerateManagedFilters(layer).Generations)
            .Distinct()
            .Order()
            .ToArray();
    }

    public void AddPersistentFilter(long generation, WfpCompiledRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        using var securityDescriptor = WfpObjectSecurityDescriptor.Create();
        AddFilterCore(
            generation,
            rule,
            WfpFilterIdentity.Create(generation, rule.Layer, rule.RuleId),
            ProviderKey,
            SubLayerKey,
            FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT,
            securityDescriptor.Pointer,
            "filter_add");
    }

    internal void AddValidationProviderAndSubLayer(
        Guid providerKey,
        Guid subLayerKey)
    {
        EnsureTransaction();
        if (providerKey == Guid.Empty ||
            subLayerKey == Guid.Empty ||
            providerKey == ProviderKey ||
            subLayerKey == SubLayerKey)
        {
            throw new ArgumentException(
                "WFP validation object keys must be non-production random identifiers.");
        }

        fixed (char* providerName = "Secure Transmission policy validation")
        fixed (char* providerDescription =
                   "Transaction-only WFP filter compatibility validation")
        {
            var provider = new FWPM_PROVIDER0
            {
                providerKey = providerKey,
                flags = PersistentFlag,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(providerName),
                    description = new PWSTR(providerDescription),
                },
            };
            ThrowIfError(
                PInvoke.FwpmProviderAdd0(
                    _engine,
                    in provider,
                    PSECURITY_DESCRIPTOR.Null),
                "policy_preflight_provider_add");
        }

        var providerKeyPointer = &providerKey;
        fixed (char* subLayerName = "Secure Transmission policy validation")
        fixed (char* subLayerDescription =
                   "Transaction-only WFP filter compatibility validation")
        {
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = subLayerKey,
                flags = PersistentFlag,
                providerKey = providerKeyPointer,
                weight = ushort.MaxValue,
                displayData = new FWPM_DISPLAY_DATA0
                {
                    name = new PWSTR(subLayerName),
                    description = new PWSTR(subLayerDescription),
                },
            };
            ThrowIfError(
                PInvoke.FwpmSubLayerAdd0(
                    _engine,
                    in subLayer,
                    PSECURITY_DESCRIPTOR.Null),
                "policy_preflight_sublayer_add");
        }
    }

    internal void AddValidationFilter(
        long generation,
        WfpCompiledRule rule,
        Guid providerKey,
        Guid subLayerKey,
        int filterIndex)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(filterIndex);
        AddFilterCore(
            generation,
            rule,
            Guid.NewGuid(),
            providerKey,
            subLayerKey,
            FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT,
            PSECURITY_DESCRIPTOR.Null,
            $"policy_preflight_filter_add_{filterIndex:D4}");
    }

    private void AddFilterCore(
        long generation,
        WfpCompiledRule rule,
        Guid filterKey,
        Guid providerKey,
        Guid subLayerKey,
        FWPM_FILTER_FLAGS flags,
        PSECURITY_DESCRIPTOR securityDescriptor,
        string operation)
    {
        EnsureTransaction();
        ArgumentNullException.ThrowIfNull(rule);

        var applicationPath = WfpNativeRuleValidator.GetApplicationPath(rule);
        using var applicationId = applicationPath is null
            ? null
            : NativeWfpApplicationId.Resolve(applicationPath);
        var expectedLayer = WfpLayerSelector.Select(rule.Layer, rule.AddressFamily);
        var conditionCount = rule.Conditions.Count;
        var conditions = stackalloc FWPM_FILTER_CONDITION0[conditionCount];
        FWP_BYTE_ARRAY16 remoteV6 = default;
        FWP_V4_ADDR_AND_MASK remoteV4Network = default;
        FWP_V6_ADDR_AND_MASK remoteV6Network = default;
        var remoteV6Pointer = &remoteV6;
        var remoteV4NetworkPointer = &remoteV4Network;
        var remoteV6NetworkPointer = &remoteV6Network;
        var hasRemoteV6 = false;
        var hasRemoteNetwork = false;
        var hasApplicationId = false;

        for (var index = 0; index < conditionCount; index++)
        {
            var condition = rule.Conditions[index];
            conditions[index] = ToNativeCondition(
                condition,
                rule.AddressFamily,
                remoteV6Pointer,
                ref hasRemoteV6,
                remoteV4NetworkPointer,
                remoteV6NetworkPointer,
                ref hasRemoteNetwork,
                applicationId is null ? null : applicationId.Pointer,
                ref hasApplicationId);
        }

        var providerKeyPointer = &providerKey;
        var weight = rule.Weight;
        var providerData = stackalloc byte[WfpFilterProviderData.EncodedLength];
        var name = $"{DisplayPrefix} g{generation}: {rule.RuleId}";
        fixed (char* namePointer = name)
        {
            var filter = CreateManagedFilter(
                generation,
                rule,
                filterKey,
                expectedLayer,
                subLayerKey,
                providerKeyPointer,
                conditions,
                providerData,
                &weight,
                namePointer,
                flags);

            ThrowIfError(
                PInvoke.FwpmFilterAdd0(
                    _engine,
                    in filter,
                    securityDescriptor,
                    out _),
                operation);
        }
    }

    internal static FWPM_FILTER0 CreateManagedFilter(
        long generation,
        WfpCompiledRule rule,
        Guid filterKey,
        Guid layerKey,
        Guid subLayerKey,
        Guid* providerKey,
        FWPM_FILTER_CONDITION0* conditions,
        byte* providerData,
        ulong* weight,
        char* displayName,
        FWPM_FILTER_FLAGS flags)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(generation);
        if (filterKey == Guid.Empty ||
            layerKey == Guid.Empty ||
            subLayerKey == Guid.Empty ||
            providerKey is null ||
            *providerKey == Guid.Empty ||
            providerData is null ||
            weight is null ||
            displayName is null ||
            (rule.Conditions.Count != 0 && conditions is null) ||
            (flags & FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT) != 0)
        {
            throw new ArgumentException("The native WFP filter shape is invalid.");
        }

        WfpFilterProviderData.Write(
            generation,
            new Span<byte>(providerData, WfpFilterProviderData.EncodedLength));
        var filter = new FWPM_FILTER0
        {
            filterKey = filterKey,
            displayData = new FWPM_DISPLAY_DATA0
            {
                name = new PWSTR(displayName),
                description = new PWSTR(displayName),
            },
            flags = flags,
            providerKey = providerKey,
            providerData = new FWP_BYTE_BLOB
            {
                size = WfpFilterProviderData.EncodedLength,
                data = providerData,
            },
            layerKey = layerKey,
            subLayerKey = subLayerKey,
            numFilterConditions = checked((uint)rule.Conditions.Count),
            filterCondition = conditions,
            action = new FWPM_ACTION0
            {
                type = rule.Action switch
                {
                    WfpRuleAction.Permit => FWP_ACTION_TYPE.FWP_ACTION_PERMIT,
                    WfpRuleAction.Block => FWP_ACTION_TYPE.FWP_ACTION_BLOCK,
                    _ => throw new InvalidOperationException(
                        "The WFP filter action is invalid."),
                },
            },
        };
        filter.weight.type = FWP_DATA_TYPE.FWP_UINT64;
        filter.weight.uint64 = weight;
        return filter;
    }

    public void CommitTransaction()
    {
        EnsureTransaction();
        ThrowIfError(PInvoke.FwpmTransactionCommit0(_engine), "transaction_commit");
        _transactionOpen = false;
    }

    public void AbortTransaction()
    {
        _ = AbortTransactionCore();
    }

    internal void AbortTransactionChecked() =>
        ThrowIfError(AbortTransactionCore(), "transaction_abort");

    private uint AbortTransactionCore()
    {
        if (_disposed || !_transactionOpen)
        {
            return 0;
        }

        var result = PInvoke.FwpmTransactionAbort0(_engine);
        _transactionOpen = false;
        return result;
    }

    public bool IsProviderInstalled()
    {
        EnsureNotDisposed();
        var result = PInvoke.FwpmProviderGetByKey0(
            _engine,
            in ProviderKey,
            out FWPM_PROVIDER0* provider);
        if (result == FwpProviderNotFound)
        {
            return false;
        }

        ThrowIfError(result, "provider_read");
        void* memory = provider;
        PInvoke.FwpmFreeMemory0(ref memory);
        return true;
    }

    private bool DeleteProviderIfInstalled()
    {
        EnsureTransaction();
        var result = PInvoke.FwpmProviderDeleteByKey0(_engine, in ProviderKey);
        if (result == FwpProviderNotFound)
        {
            return false;
        }

        ThrowIfError(result, "uninstall_provider_delete");
        return true;
    }

    public bool IsSubLayerInstalled()
    {
        EnsureNotDisposed();
        var result = PInvoke.FwpmSubLayerGetByKey0(
            _engine,
            in SubLayerKey,
            out FWPM_SUBLAYER0* subLayer);
        if (result == FwpSubLayerNotFound)
        {
            return false;
        }

        ThrowIfError(result, "sublayer_read");
        void* memory = subLayer;
        PInvoke.FwpmFreeMemory0(ref memory);
        return true;
    }

    private bool DeleteSubLayerIfInstalled()
    {
        EnsureTransaction();
        var result = PInvoke.FwpmSubLayerDeleteByKey0(_engine, in SubLayerKey);
        if (result == FwpSubLayerNotFound)
        {
            return false;
        }

        ThrowIfError(result, "uninstall_sublayer_delete");
        return true;
    }

    public ManagedFilterInspection InspectManagedFilters(Guid layer) =>
        EnumerateManagedFilters(layer);

    public bool IsProviderSecurityDescriptorRestricted() =>
        IsSecurityDescriptorRestricted(
            PInvoke.FwpmProviderGetSecurityInfoByKey0,
            ProviderKey,
            "provider_security_read");

    public bool IsSubLayerSecurityDescriptorRestricted() =>
        IsSecurityDescriptorRestricted(
            PInvoke.FwpmSubLayerGetSecurityInfoByKey0,
            SubLayerKey,
            "sublayer_security_read");

    public void VerifyPersistentProviderAndSubLayer()
    {
        EnsureNotDisposed();
        EnsureProviderShape();
        EnsureSubLayerShape();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        AbortTransaction();
        _engine.Dispose();
        _disposed = true;
    }

    private static NativeWfpEngineSession Open(string operation)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows Filtering Platform requires Windows.");
        }

        var result = PInvoke.FwpmEngineOpen0(
            RpcAuthWinNt,
            authIdentity: null,
            session: null,
            out var engine);
        if (result != 0)
        {
            engine.Dispose();
            throw WfpNativeException.From(operation, result);
        }

        return new NativeWfpEngineSession(engine);
    }

    internal static FWPM_FILTER_ENUM_TEMPLATE0 CreateManagedFilterEnumerationTemplate(
        Guid layer,
        Guid* providerKey)
    {
        if (providerKey is null)
        {
            throw new ArgumentNullException(nameof(providerKey));
        }

        return new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = providerKey,
            layerKey = layer,
            enumType = FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_FULLY_CONTAINED,
            // WFP defines 0xFFFFFFFF as "ignore action type" for enumeration.
            actionMask = uint.MaxValue,
        };
    }

    private ManagedFilterInspection EnumerateManagedFilters(Guid layer)
    {
        EnsureNotDisposed();
        var providerKey = ProviderKey;
        var filterIds = new List<ulong>();
        var filterKeys = new List<Guid>();
        var filterShapes = new List<ManagedFilterShape>();
        var generations = new HashSet<long>();
        var allPersistentAndEnabled = true;
        var allSecurityDescriptorsRestricted = true;
        FWPM_FILTER_ENUM_HANDLE enumHandle = default;
        var enumCreated = false;

        var providerKeyPointer = &providerKey;
        {
            var template = CreateManagedFilterEnumerationTemplate(
                layer,
                providerKeyPointer);
            ThrowIfError(
                PInvoke.FwpmFilterCreateEnumHandle0(
                    _engine,
                    template,
                    out enumHandle),
                "filter_enum_create");
            enumCreated = true;
        }

        try
        {
            var engineHandle =
                new FWPM_ENGINE_HANDLE(_engine.DangerousGetHandle());
            while (true)
            {
                FWPM_FILTER0** entries = null;
                uint returned = 0;
                ThrowIfError(
                    PInvoke.FwpmFilterEnum0(
                        engineHandle,
                        enumHandle,
                        EnumerationPageSize,
                        &entries,
                        &returned),
                    "filter_enum");
                try
                {
                    if (returned == 0)
                    {
                        break;
                    }

                    for (var index = 0; index < returned; index++)
                    {
                        var filter = entries[index];
                        if (filter is null ||
                            filter->providerKey is null ||
                            *filter->providerKey != ProviderKey ||
                            filter->subLayerKey != SubLayerKey)
                        {
                            continue;
                        }

                        filterIds.Add(filter->filterId);
                        filterKeys.Add(filter->filterKey);
                        filterShapes.Add(ReadManagedFilterShape(filter));
                        allSecurityDescriptorsRestricted &=
                            IsSecurityDescriptorRestricted(
                                PInvoke.FwpmFilterGetSecurityInfoByKey0,
                                filter->filterKey,
                                "filter_security_read");
                        if ((filter->flags &
                             FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT) == 0 ||
                            (filter->flags &
                             FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_DISABLED) != 0)
                        {
                            allPersistentAndEnabled = false;
                        }

                        if ((filter->flags &
                             FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT) != 0 ||
                            filter->rawContext != 0 ||
                            filter->providerData.size !=
                                WfpFilterProviderData.EncodedLength ||
                            filter->providerData.data is null ||
                            !WfpFilterProviderData.TryRead(
                                new ReadOnlySpan<byte>(
                                    filter->providerData.data,
                                    WfpFilterProviderData.EncodedLength),
                                out var generation))
                        {
                            throw new SecurityException(
                                "A managed WFP filter contains invalid policy-generation metadata.");
                        }

                        generations.Add(generation);
                    }
                }
                finally
                {
                    void* memory = entries;
                    if (memory is not null)
                    {
                        PInvoke.FwpmFreeMemory0(ref memory);
                    }
                }

                if (returned < EnumerationPageSize)
                {
                    break;
                }
            }
        }
        finally
        {
            if (enumCreated)
            {
                var engineHandle =
                    new FWPM_ENGINE_HANDLE(_engine.DangerousGetHandle());
                _ = PInvoke.FwpmFilterDestroyEnumHandle0(engineHandle, enumHandle);
            }
        }

        return new ManagedFilterInspection(
            filterIds,
            filterKeys,
            filterShapes,
            generations,
            allPersistentAndEnabled,
            allSecurityDescriptorsRestricted);
    }

    private bool IsSecurityDescriptorRestricted(
        SecurityInfoByKeyReader reader,
        Guid key,
        string operation)
    {
        var result = reader(
            _engine,
            key,
            WfpObjectSecurityDescriptor.SecurityInformationForReadback,
            out _,
            out _,
            out _,
            out _,
            out var securityDescriptor);
        ThrowIfError(result, operation);
        try
        {
            return WfpObjectSecurityDescriptor.IsRestrictive(securityDescriptor);
        }
        finally
        {
            void* memory = securityDescriptor.Value;
            if (memory is not null)
            {
                PInvoke.FwpmFreeMemory0(ref memory);
            }
        }
    }

    private void SetSecurityDescriptor(
        SecurityInfoByKeyWriter writer,
        Guid key,
        string operation,
        WfpObjectSecurityDescriptor securityDescriptor)
    {
        securityDescriptor.GetSecurityInfoComponents(
            out var owner,
            out var group,
            out var dacl);
        var keyLocal = key;
        var engineHandle = new FWPM_ENGINE_HANDLE(_engine.DangerousGetHandle());
        ThrowIfError(
            writer(
                engineHandle,
                &keyLocal,
                WfpObjectSecurityDescriptor.SecurityInformationForMutation,
                owner,
                group,
                dacl,
                null),
            operation);
    }

    private static ManagedFilterShape ReadManagedFilterShape(FWPM_FILTER0* filter)
    {
        if (filter is null)
        {
            throw new SecurityException(
                "A managed WFP filter contains invalid native shape metadata.");
        }

        return new ManagedFilterShape(
            filter->filterKey,
            filter->layerKey,
            ReadAction(filter->action.type),
            ReadWeight(filter->weight),
            checked((int)filter->numFilterConditions),
            ReadNativeConditionFingerprint(filter));
    }

    private static string ReadNativeConditionFingerprint(FWPM_FILTER0* filter)
    {
        var conditionCount = checked((int)filter->numFilterConditions);
        if (conditionCount == 0)
        {
            return string.Empty;
        }

        if (conditionCount > MaximumManagedConditionCount ||
            filter->filterCondition is null)
        {
            throw new SecurityException(
                "A managed WFP filter contains invalid native condition metadata.");
        }

        var conditions = new List<string>(conditionCount);
        for (var index = 0; index < conditionCount; index++)
        {
            conditions.Add(
                ReadNativeConditionShape(
                    filter->filterCondition[index]).ToCanonicalString());
        }

        return CanonicalizeConditionShapes(conditions);
    }

    private static ManagedFilterConditionShape ReadNativeConditionShape(
        FWPM_FILTER_CONDITION0 condition)
    {
        var kind = IdentifyConditionKind(
            condition.fieldKey,
            condition.conditionValue.type);
        return new ManagedFilterConditionShape(
            kind,
            condition.fieldKey,
            condition.matchType,
            condition.conditionValue.type,
            ReadNativeConditionValue(condition, kind));
    }

    private static WfpConditionKind? IdentifyConditionKind(
        Guid fieldKey,
        FWP_DATA_TYPE valueType)
    {
        if (fieldKey == PInvoke.FWPM_CONDITION_FLAGS)
        {
            return WfpConditionKind.Loopback;
        }

        if (fieldKey == PInvoke.FWPM_CONDITION_IP_PROTOCOL)
        {
            return WfpConditionKind.IpProtocol;
        }

        if (fieldKey == PInvoke.FWPM_CONDITION_IP_LOCAL_PORT)
        {
            return WfpConditionKind.LocalPort;
        }

        if (fieldKey == PInvoke.FWPM_CONDITION_IP_REMOTE_PORT)
        {
            return WfpConditionKind.RemotePort;
        }

        if (fieldKey == PInvoke.FWPM_CONDITION_INTERFACE_INDEX)
        {
            return WfpConditionKind.InterfaceIndex;
        }

        if (fieldKey == PInvoke.FWPM_CONDITION_ALE_APP_ID)
        {
            return WfpConditionKind.ApplicationPath;
        }

        if (fieldKey == PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS)
        {
            return valueType is FWP_DATA_TYPE.FWP_V4_ADDR_MASK or
                    FWP_DATA_TYPE.FWP_V6_ADDR_MASK
                ? WfpConditionKind.RemoteNetwork
                : WfpConditionKind.RemoteAddress;
        }

        return null;
    }

    private static string ReadNativeConditionValue(
        FWPM_FILTER_CONDITION0 condition,
        WfpConditionKind? kind)
    {
        var value = condition.conditionValue;
        return (kind, value.type) switch
        {
            (WfpConditionKind.Loopback, FWP_DATA_TYPE.FWP_UINT32) =>
                $"u32:{value.uint32}",
            (WfpConditionKind.IpProtocol, FWP_DATA_TYPE.FWP_UINT8) =>
                $"u8:{value.uint8}",
            (WfpConditionKind.LocalPort, FWP_DATA_TYPE.FWP_UINT16) =>
                $"u16:{value.uint16}",
            (WfpConditionKind.RemotePort, FWP_DATA_TYPE.FWP_UINT16) =>
                $"u16:{value.uint16}",
            (WfpConditionKind.InterfaceIndex, FWP_DATA_TYPE.FWP_UINT32) =>
                $"u32:{value.uint32}",
            (WfpConditionKind.RemoteAddress, FWP_DATA_TYPE.FWP_UINT32) =>
                $"ipv4:{value.uint32}",
            (WfpConditionKind.RemoteAddress, FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE) =>
                ReadByteArray16(value.byteArray16),
            (WfpConditionKind.RemoteNetwork, FWP_DATA_TYPE.FWP_V4_ADDR_MASK) =>
                ReadV4AddressMask(value.v4AddrMask),
            (WfpConditionKind.RemoteNetwork, FWP_DATA_TYPE.FWP_V6_ADDR_MASK) =>
                ReadV6AddressMask(value.v6AddrMask),
            (WfpConditionKind.ApplicationPath, FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE) =>
                ReadApplicationBlobFingerprint(value.byteBlob),
            _ => "unsupported",
        };
    }

    private static string ReadByteArray16(FWP_BYTE_ARRAY16* value)
    {
        if (value is null)
        {
            return "invalid:null";
        }

        return $"bytes16:{Convert.ToHexString(value->byteArray16.AsReadOnlySpan())}";
    }

    private static string ReadV4AddressMask(FWP_V4_ADDR_AND_MASK* value)
    {
        if (value is null)
        {
            return "invalid:null";
        }

        return $"v4mask:{value->addr}:{value->mask}";
    }

    private static string ReadV6AddressMask(FWP_V6_ADDR_AND_MASK* value)
    {
        if (value is null)
        {
            return "invalid:null";
        }

        return
            $"v6mask:{Convert.ToHexString(value->addr.AsReadOnlySpan())}/{value->prefixLength}";
    }

    private static string ReadApplicationBlobFingerprint(FWP_BYTE_BLOB* value)
    {
        if (!NativeWfpApplicationId.IsValid(value, MaximumInspectableApplicationIdSize))
        {
            return "invalid:application-id";
        }

        return NativeWfpApplicationId.Fingerprint(value);
    }

    private static string CanonicalizeConditionShapes(
        IEnumerable<string> conditions) =>
        string.Join(
            ";",
            conditions.Order(StringComparer.Ordinal));

    private static WfpRuleAction? ReadAction(FWP_ACTION_TYPE action) =>
        action switch
        {
            FWP_ACTION_TYPE.FWP_ACTION_PERMIT => WfpRuleAction.Permit,
            FWP_ACTION_TYPE.FWP_ACTION_BLOCK => WfpRuleAction.Block,
            _ => null,
        };

    private static ulong? ReadWeight(FWP_VALUE0 weight)
    {
        if (weight.type != FWP_DATA_TYPE.FWP_UINT64 || weight.uint64 is null)
        {
            return null;
        }

        return *weight.uint64;
    }

    private void EnsureProviderShape()
    {
        var providerKey = ProviderKey;
        ThrowIfError(
            PInvoke.FwpmProviderGetByKey0(
                _engine,
                in providerKey,
                out FWPM_PROVIDER0* provider),
            "provider_verify");
        try
        {
            if (provider is null ||
                provider->providerKey != ProviderKey ||
                provider->flags != PersistentFlag ||
                provider->serviceName.Value is not null)
            {
                throw new SecurityException(
                    "The existing WFP provider does not match the service-owned persistent provider.");
            }
        }
        finally
        {
            void* memory = provider;
            if (memory is not null)
            {
                PInvoke.FwpmFreeMemory0(ref memory);
            }
        }
    }

    private void EnsureSubLayerShape()
    {
        var subLayerKey = SubLayerKey;
        ThrowIfError(
            PInvoke.FwpmSubLayerGetByKey0(
                _engine,
                in subLayerKey,
                out FWPM_SUBLAYER0* subLayer),
            "sublayer_verify");
        try
        {
            if (subLayer is null ||
                subLayer->subLayerKey != SubLayerKey ||
                subLayer->flags != PersistentFlag ||
                subLayer->providerKey is null ||
                *subLayer->providerKey != ProviderKey ||
                subLayer->weight != ushort.MaxValue)
            {
                throw new SecurityException(
                    "The existing WFP sublayer does not match the service-owned persistent sublayer.");
            }
        }
        finally
        {
            void* memory = subLayer;
            if (memory is not null)
            {
                PInvoke.FwpmFreeMemory0(ref memory);
            }
        }
    }

    internal static FWPM_FILTER_CONDITION0 ToNativeCondition(
        WfpCompiledCondition condition,
        WfpRuleAddressFamily family,
        FWP_BYTE_ARRAY16* remoteV6,
        ref bool hasRemoteV6,
        FWP_V4_ADDR_AND_MASK* remoteV4Network,
        FWP_V6_ADDR_AND_MASK* remoteV6Network,
        ref bool hasRemoteNetwork,
        FWP_BYTE_BLOB* applicationId,
        ref bool hasApplicationId)
    {
        var native = new FWPM_FILTER_CONDITION0
        {
            matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
        };
        switch (condition.Kind)
        {
            case WfpConditionKind.Loopback:
                native.fieldKey = PInvoke.FWPM_CONDITION_FLAGS;
                native.matchType = FWP_MATCH_TYPE.FWP_MATCH_FLAGS_ALL_SET;
                native.conditionValue.type = FWP_DATA_TYPE.FWP_UINT32;
                native.conditionValue.uint32 = checked((uint)condition.NumericValue);
                break;
            case WfpConditionKind.IpProtocol:
                native.fieldKey = PInvoke.FWPM_CONDITION_IP_PROTOCOL;
                native.conditionValue.type = FWP_DATA_TYPE.FWP_UINT8;
                native.conditionValue.uint8 = checked((byte)condition.NumericValue);
                break;
            case WfpConditionKind.LocalPort:
                native.fieldKey = PInvoke.FWPM_CONDITION_IP_LOCAL_PORT;
                native.conditionValue.type = FWP_DATA_TYPE.FWP_UINT16;
                native.conditionValue.uint16 = checked((ushort)condition.NumericValue);
                break;
            case WfpConditionKind.RemotePort:
                native.fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_PORT;
                native.conditionValue.type = FWP_DATA_TYPE.FWP_UINT16;
                native.conditionValue.uint16 = checked((ushort)condition.NumericValue);
                break;
            case WfpConditionKind.InterfaceIndex:
                native.fieldKey = PInvoke.FWPM_CONDITION_INTERFACE_INDEX;
                native.conditionValue.type = FWP_DATA_TYPE.FWP_UINT32;
                native.conditionValue.uint32 = checked((uint)condition.NumericValue);
                break;
            case WfpConditionKind.RemoteAddress:
                native.fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS;
                SetRemoteAddress(ref native, condition.Address, family, remoteV6, ref hasRemoteV6);
                break;
            case WfpConditionKind.RemoteNetwork:
                native.fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS;
                SetRemoteNetwork(
                    ref native,
                    condition,
                    family,
                    remoteV4Network,
                    remoteV6Network,
                    ref hasRemoteNetwork);
                break;
            case WfpConditionKind.ApplicationPath:
                if (applicationId is null ||
                    hasApplicationId ||
                    string.IsNullOrWhiteSpace(condition.ApplicationPath))
                {
                    throw new InvalidOperationException(
                        "An ALE application rule must contain exactly one resolved application identity.");
                }

                hasApplicationId = true;
                native.fieldKey = PInvoke.FWPM_CONDITION_ALE_APP_ID;
                native.conditionValue.type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE;
                native.conditionValue.byteBlob = applicationId;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(condition));
        }

        return native;
    }

    private static void SetRemoteAddress(
        ref FWPM_FILTER_CONDITION0 native,
        System.Net.IPAddress? address,
        WfpRuleAddressFamily family,
        FWP_BYTE_ARRAY16* remoteV6,
        ref bool hasRemoteV6)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (family == WfpRuleAddressFamily.Ipv4)
        {
            if (address.AddressFamily != AddressFamily.InterNetwork)
            {
                throw new InvalidOperationException("An IPv4 WFP rule contains a non-IPv4 address.");
            }

            native.conditionValue.type = FWP_DATA_TYPE.FWP_UINT32;
            native.conditionValue.uint32 =
                BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());
            return;
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6 || hasRemoteV6)
        {
            throw new InvalidOperationException(
                "An IPv6 WFP rule must contain exactly one IPv6 remote-address condition.");
        }

        var bytes = address.GetAddressBytes();
        for (var index = 0; index < bytes.Length; index++)
        {
            remoteV6->byteArray16[index] = bytes[index];
        }

        hasRemoteV6 = true;
        native.conditionValue.type = FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE;
        native.conditionValue.byteArray16 = remoteV6;
    }

    private static void SetRemoteNetwork(
        ref FWPM_FILTER_CONDITION0 native,
        WfpCompiledCondition condition,
        WfpRuleAddressFamily family,
        FWP_V4_ADDR_AND_MASK* remoteV4Network,
        FWP_V6_ADDR_AND_MASK* remoteV6Network,
        ref bool hasRemoteNetwork)
    {
        ArgumentNullException.ThrowIfNull(condition.Address);
        if (hasRemoteNetwork)
        {
            throw new InvalidOperationException(
                "A WFP rule must contain at most one remote-network condition.");
        }

        hasRemoteNetwork = true;
        if (family == WfpRuleAddressFamily.Ipv4)
        {
            if (condition.Address.AddressFamily != AddressFamily.InterNetwork ||
                condition.NumericValue is < 1 or > 32)
            {
                throw new InvalidOperationException(
                    "An IPv4 WFP network condition has an invalid address or prefix.");
            }

            var prefixLength = checked((int)condition.NumericValue);
            remoteV4Network->addr =
                BinaryPrimitives.ReadUInt32BigEndian(condition.Address.GetAddressBytes());
            remoteV4Network->mask = prefixLength == 32
                ? uint.MaxValue
                : uint.MaxValue << (32 - prefixLength);
            native.conditionValue.type = FWP_DATA_TYPE.FWP_V4_ADDR_MASK;
            native.conditionValue.v4AddrMask = remoteV4Network;
            return;
        }

        if (condition.Address.AddressFamily != AddressFamily.InterNetworkV6 ||
            condition.NumericValue is < 1 or > 128)
        {
            throw new InvalidOperationException(
                "An IPv6 WFP network condition has an invalid address or prefix.");
        }

        var bytes = condition.Address.GetAddressBytes();
        for (var index = 0; index < bytes.Length; index++)
        {
            remoteV6Network->addr[index] = bytes[index];
        }

        remoteV6Network->prefixLength = checked((byte)condition.NumericValue);
        native.conditionValue.type = FWP_DATA_TYPE.FWP_V6_ADDR_MASK;
        native.conditionValue.v6AddrMask = remoteV6Network;
    }

    private static void ThrowUnlessAlreadyExists(uint result, string operation)
    {
        if (result != 0 && result != FwpAlreadyExists)
        {
            throw WfpNativeException.From(operation, result);
        }
    }

    private static void ThrowIfError(uint result, string operation)
    {
        if (result != 0)
        {
            throw WfpNativeException.From(operation, result);
        }
    }

    private void EnsureTransaction()
    {
        EnsureNotDisposed();
        if (!_transactionOpen)
        {
            throw new InvalidOperationException("A WFP write transaction is required.");
        }
    }

    private void EnsureNotDisposed() =>
        ObjectDisposedException.ThrowIf(_disposed, this);
}

internal static class WfpLayerSelector
{
    public static IReadOnlyList<Guid> ManagedLayers { get; } =
        Array.AsReadOnly<Guid>(
            [
                PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
                PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ]);

    public static Guid Select(
        WfpRuleLayer layer,
        WfpRuleAddressFamily addressFamily) =>
        (layer, addressFamily) switch
        {
            (WfpRuleLayer.OutboundTransport, WfpRuleAddressFamily.Ipv4) =>
                PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            (WfpRuleLayer.OutboundTransport, WfpRuleAddressFamily.Ipv6) =>
                PInvoke.FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            (WfpRuleLayer.AleAuthConnect, WfpRuleAddressFamily.Ipv4) =>
                PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            (WfpRuleLayer.AleAuthConnect, WfpRuleAddressFamily.Ipv6) =>
                PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            _ => throw new ArgumentOutOfRangeException(
                nameof(layer),
                "The WFP rule layer and address family must be defined."),
        };
}

internal static class WfpNativeRuleValidator
{
    public static string? GetApplicationPath(WfpCompiledRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(rule.Conditions);
        if (!Enum.IsDefined(rule.Action) ||
            !Enum.IsDefined(rule.Layer) ||
            !Enum.IsDefined(rule.AddressFamily))
        {
            throw new InvalidOperationException(
                "The compiled WFP rule contains an undefined enum value.");
        }

        var applicationConditions = rule.Conditions
            .Where(condition => condition.Kind == WfpConditionKind.ApplicationPath)
            .ToArray();
        if (rule.Layer == WfpRuleLayer.OutboundTransport)
        {
            if (applicationConditions.Length != 0)
            {
                throw new InvalidOperationException(
                    "Application identity conditions are valid only at an ALE authorization layer.");
            }

            return null;
        }

        if (rule.Layer != WfpRuleLayer.AleAuthConnect ||
            rule.Conditions.Count(condition =>
                condition.Kind == WfpConditionKind.RemoteAddress) != 1 ||
            rule.Conditions.Count(condition =>
                condition.Kind == WfpConditionKind.IpProtocol) != 1 ||
            rule.Conditions.Count(condition =>
                condition.Kind == WfpConditionKind.RemotePort) != 1 ||
            rule.Conditions.Any(condition =>
                condition.Kind is not (
                    WfpConditionKind.RemoteAddress or
                    WfpConditionKind.IpProtocol or
                    WfpConditionKind.RemotePort or
                    WfpConditionKind.ApplicationPath)))
        {
            throw new InvalidOperationException(
                "ALE authorization filters must identify one exact remote address, protocol, and port.");
        }

        var expectedApplicationConditionCount =
            rule.Action == WfpRuleAction.Permit ? 1 : 0;
        if (applicationConditions.Length != expectedApplicationConditionCount)
        {
            throw new InvalidOperationException(
                "ALE permits require exactly one application identity and ALE endpoint blocks must apply to all processes.");
        }

        if (applicationConditions.Length == 0)
        {
            return null;
        }

        var applicationPath = applicationConditions[0].ApplicationPath;
        if (string.IsNullOrWhiteSpace(applicationPath))
        {
            throw new InvalidOperationException(
                "The ALE application identity path is missing.");
        }

        return applicationPath;
    }
}

internal sealed unsafe class NativeWfpApplicationId : IDisposable
{
    private const uint MaximumApplicationIdSize = 131_072;
    private FWP_BYTE_BLOB* _pointer;

    private NativeWfpApplicationId(FWP_BYTE_BLOB* pointer)
    {
        _pointer = pointer;
    }

    ~NativeWfpApplicationId()
    {
        Release();
    }

    internal FWP_BYTE_BLOB* Pointer =>
        _pointer is null
            ? throw new ObjectDisposedException(nameof(NativeWfpApplicationId))
            : _pointer;

    internal uint Size => _pointer is null ? 0 : _pointer->size;

    internal bool IsClosed => _pointer is null;

    public static NativeWfpApplicationId Resolve(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        var result = PInvoke.FwpmGetAppIdFromFileName0(
            executablePath,
            out var pointer);
        if (result != 0)
        {
            Release(pointer);
            throw WfpNativeException.From("app_id_resolve", result);
        }

        var applicationId = new NativeWfpApplicationId(pointer);
        if (!IsValid(pointer, MaximumApplicationIdSize))
        {
            applicationId.Dispose();
            throw new SecurityException(
                "Windows returned an invalid WFP application identity.");
        }

        return applicationId;
    }

    internal static string FingerprintForPath(string executablePath)
    {
        using var applicationId = Resolve(executablePath);
        return Fingerprint(applicationId.Pointer);
    }

    internal static string Fingerprint(FWP_BYTE_BLOB* pointer)
    {
        if (!IsValid(pointer, MaximumApplicationIdSize))
        {
            throw new SecurityException(
                "Windows returned an invalid WFP application identity.");
        }

        var data = new ReadOnlySpan<byte>(
            pointer->data,
            checked((int)pointer->size));
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(data, digest);
        return $"application-id-sha256:{Convert.ToHexString(digest)}";
    }

    internal static bool IsValid(FWP_BYTE_BLOB* pointer, uint maximumSize) =>
        pointer is not null &&
        pointer->data is not null &&
        pointer->size is > 0 &&
        pointer->size <= maximumSize;

    public void Dispose()
    {
        Release();
        GC.SuppressFinalize(this);
    }

    private void Release()
    {
        var pointer = _pointer;
        _pointer = null;
        Release(pointer);
    }

    private static void Release(FWP_BYTE_BLOB* pointer)
    {
        void* memory = pointer;
        if (memory is not null)
        {
            PInvoke.FwpmFreeMemory0(ref memory);
        }
    }
}

internal sealed unsafe partial class WfpObjectSecurityDescriptor : IDisposable
{
    internal const string RestrictiveSddl =
        "O:SYG:SYD:P(A;;GA;;;SY)(A;;GR;;;BA)";
    internal const string RestrictiveWfpReadbackSddl =
        "O:SYG:SYD:(A;;GA;;;SY)(A;;GR;;;BA)";
    internal const string RestrictiveMappedWfpReadbackSddl =
        "O:SYG:SYD:PAI(A;;0xf07ff;;;SY)(A;;LCRPDTLOCRRC;;;BA)";
    internal const uint SecurityInformationForReadback =
        OwnerSecurityInformation |
        GroupSecurityInformation |
        DaclSecurityInformation;
    // BFE rejects PROTECTED_DACL_SECURITY_INFORMATION here with FWP_E_INVALID_FLAGS.
    // Protection is still carried by RestrictiveSddl when each WFP object is created.
    internal const uint SecurityInformationForMutation =
        SecurityInformationForReadback;
    private const uint SddlRevision1 = 1;
    private const uint OwnerSecurityInformation = 0x00000001;
    private const uint GroupSecurityInformation = 0x00000002;
    private const uint DaclSecurityInformation = 0x00000004;
    private const int GenericAllAccessMask = 0x10000000;
    private const int GenericReadAccessMask = unchecked((int)0x80000000);
    private const int WfpFullControlAccessMask = 0x000F07FF;
    private const int WfpReadAccessMask = 0x000201D4;
    private static readonly SecurityIdentifier LocalSystemSid =
        new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier BuiltinAdministratorsSid =
        new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private IntPtr _securityDescriptor;

    private WfpObjectSecurityDescriptor(IntPtr securityDescriptor)
    {
        _securityDescriptor = securityDescriptor;
    }

    internal PSECURITY_DESCRIPTOR Pointer =>
        _securityDescriptor == IntPtr.Zero
            ? throw new ObjectDisposedException(nameof(WfpObjectSecurityDescriptor))
            : new PSECURITY_DESCRIPTOR(_securityDescriptor);

    public static WfpObjectSecurityDescriptor Create()
    {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                RestrictiveSddl,
                SddlRevision1,
                out var securityDescriptor,
                out _))
        {
            throw new SecurityException(
                $"Unable to create the WFP object security descriptor. Win32={Marshal.GetLastPInvokeError()}.");
        }

        return new WfpObjectSecurityDescriptor(securityDescriptor);
    }

    internal static bool IsRestrictive(PSECURITY_DESCRIPTOR securityDescriptor)
    {
        if (securityDescriptor.IsNull)
        {
            return false;
        }

        return IsRestrictiveSddl(ToSddl(securityDescriptor));
    }

    internal static bool IsRestrictiveSddl(string sddl)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sddl);
        var descriptor = new RawSecurityDescriptor(sddl);
        if (descriptor.Owner is null ||
            !descriptor.Owner.Equals(LocalSystemSid) ||
            descriptor.Group is null ||
            !descriptor.Group.Equals(LocalSystemSid) ||
            descriptor.DiscretionaryAcl is not { Count: 2 } dacl)
        {
            return false;
        }

        var systemAceFound = false;
        var administratorsAceFound = false;
        foreach (GenericAce genericAce in dacl)
        {
            if (genericAce is not CommonAce ace ||
                ace.AceQualifier != AceQualifier.AccessAllowed ||
                ace.AceFlags != AceFlags.None ||
                ace.IsCallback)
            {
                return false;
            }

            if (LocalSystemSid.Equals(ace.SecurityIdentifier))
            {
                if (systemAceFound ||
                    ace.AccessMask is not GenericAllAccessMask and not WfpFullControlAccessMask)
                {
                    return false;
                }

                systemAceFound = true;
                continue;
            }

            if (BuiltinAdministratorsSid.Equals(ace.SecurityIdentifier))
            {
                if (administratorsAceFound ||
                    ace.AccessMask is not GenericReadAccessMask and not WfpReadAccessMask)
                {
                    return false;
                }

                administratorsAceFound = true;
                continue;
            }

            return false;
        }

        return systemAceFound && administratorsAceFound;
    }

    internal void GetSecurityInfoComponents(
        out SID* owner,
        out SID* group,
        out ACL* dacl)
    {
        if (!GetSecurityDescriptorOwner(Pointer, out var ownerSid, out _) ||
            ownerSid.IsNull)
        {
            throw new SecurityException(
                $"Unable to read the owner SID from the WFP object security descriptor. Win32={Marshal.GetLastPInvokeError()}.");
        }

        if (!GetSecurityDescriptorGroup(Pointer, out var groupSid, out _) ||
            groupSid.IsNull)
        {
            throw new SecurityException(
                $"Unable to read the group SID from the WFP object security descriptor. Win32={Marshal.GetLastPInvokeError()}.");
        }

        if (!GetSecurityDescriptorDacl(
                Pointer,
                out var daclPresent,
                out dacl,
                out _) ||
            !daclPresent ||
            dacl is null)
        {
            throw new SecurityException(
                $"Unable to read the DACL from the WFP object security descriptor. Win32={Marshal.GetLastPInvokeError()}.");
        }

        owner = (SID*)ownerSid.Value;
        group = (SID*)groupSid.Value;
    }

    private static string ToSddl(PSECURITY_DESCRIPTOR securityDescriptor)
    {
        if (!ConvertSecurityDescriptorToStringSecurityDescriptor(
                securityDescriptor,
                SddlRevision1,
                SecurityInformationForReadback,
                out var stringSecurityDescriptor,
                out _))
        {
            throw new SecurityException(
                $"Unable to read the WFP object security descriptor. Win32={Marshal.GetLastPInvokeError()}.");
        }

        try
        {
            return Marshal.PtrToStringUni(stringSecurityDescriptor) ??
                throw new SecurityException(
                    "Windows returned an empty WFP object security descriptor.");
        }
        finally
        {
            _ = LocalFree(stringSecurityDescriptor);
        }
    }

    public void Dispose()
    {
        var securityDescriptor = _securityDescriptor;
        _securityDescriptor = IntPtr.Zero;
        if (securityDescriptor != IntPtr.Zero)
        {
            _ = LocalFree(securityDescriptor);
        }
    }

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor,
        uint stringSdRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertSecurityDescriptorToStringSecurityDescriptor(
        PSECURITY_DESCRIPTOR securityDescriptor,
        uint requestedStringSdRevision,
        uint securityInformation,
        out IntPtr stringSecurityDescriptor,
        out uint stringSecurityDescriptorLength);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSecurityDescriptorOwner(
        PSECURITY_DESCRIPTOR securityDescriptor,
        out PSID owner,
        [MarshalAs(UnmanagedType.Bool)] out bool ownerDefaulted);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSecurityDescriptorGroup(
        PSECURITY_DESCRIPTOR securityDescriptor,
        out PSID group,
        [MarshalAs(UnmanagedType.Bool)] out bool groupDefaulted);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSecurityDescriptorDacl(
        PSECURITY_DESCRIPTOR securityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool daclPresent,
        out ACL* dacl,
        [MarshalAs(UnmanagedType.Bool)] out bool daclDefaulted);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr LocalFree(IntPtr memory);
}

internal sealed record ManagedFilterInspection(
    IReadOnlyList<ulong> FilterIds,
    IReadOnlyCollection<Guid> FilterKeys,
    IReadOnlyCollection<ManagedFilterShape> FilterShapes,
    IReadOnlyCollection<long> Generations,
    bool AllPersistentAndEnabled,
    bool AllSecurityDescriptorsRestricted)
{
    public static ManagedFilterInspection Empty { get; } =
        new([], [], [], [], false, false);

    public int Count => FilterIds.Count;
}

internal sealed record ManagedFilterShape(
    Guid FilterKey,
    Guid LayerKey,
    WfpRuleAction? Action,
    ulong? Weight,
    int ConditionCount,
    string ConditionFingerprint)
{
    public static ManagedFilterShape FromCompiledRule(
        long generation,
        WfpCompiledRule rule,
        Func<string, string>? applicationIdFingerprintResolver = null)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return new ManagedFilterShape(
            WfpFilterIdentity.Create(generation, rule.Layer, rule.RuleId),
            WfpLayerSelector.Select(rule.Layer, rule.AddressFamily),
            rule.Action,
            rule.Weight,
            rule.Conditions.Count,
            ExpectedConditionFingerprint(rule, applicationIdFingerprintResolver));
    }

    private static string ExpectedConditionFingerprint(
        WfpCompiledRule rule,
        Func<string, string>? applicationIdFingerprintResolver) =>
        string.Join(
            ";",
            rule.Conditions
                .Select(condition =>
                    ExpectedConditionShape(
                        condition,
                        rule.AddressFamily,
                        applicationIdFingerprintResolver).ToCanonicalString())
                .Order(StringComparer.Ordinal));

    private static ManagedFilterConditionShape ExpectedConditionShape(
        WfpCompiledCondition condition,
        WfpRuleAddressFamily family,
        Func<string, string>? applicationIdFingerprintResolver)
    {
        return condition.Kind switch
        {
            WfpConditionKind.Loopback => new ManagedFilterConditionShape(
                condition.Kind,
                PInvoke.FWPM_CONDITION_FLAGS,
                FWP_MATCH_TYPE.FWP_MATCH_FLAGS_ALL_SET,
                FWP_DATA_TYPE.FWP_UINT32,
                $"u32:{condition.NumericValue}"),
            WfpConditionKind.IpProtocol => new ManagedFilterConditionShape(
                condition.Kind,
                PInvoke.FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                FWP_DATA_TYPE.FWP_UINT8,
                $"u8:{condition.NumericValue}"),
            WfpConditionKind.LocalPort => new ManagedFilterConditionShape(
                condition.Kind,
                PInvoke.FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                FWP_DATA_TYPE.FWP_UINT16,
                $"u16:{condition.NumericValue}"),
            WfpConditionKind.RemotePort => new ManagedFilterConditionShape(
                condition.Kind,
                PInvoke.FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                FWP_DATA_TYPE.FWP_UINT16,
                $"u16:{condition.NumericValue}"),
            WfpConditionKind.InterfaceIndex => new ManagedFilterConditionShape(
                condition.Kind,
                PInvoke.FWPM_CONDITION_INTERFACE_INDEX,
                FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                FWP_DATA_TYPE.FWP_UINT32,
                $"u32:{condition.NumericValue}"),
            WfpConditionKind.RemoteAddress => ExpectedAddressCondition(
                condition,
                family),
            WfpConditionKind.RemoteNetwork => ExpectedNetworkCondition(
                condition,
                family),
            WfpConditionKind.ApplicationPath => ExpectedApplicationIdCondition(
                condition,
                applicationIdFingerprintResolver),
            _ => throw new ArgumentOutOfRangeException(nameof(condition)),
        };
    }

    private static ManagedFilterConditionShape ExpectedApplicationIdCondition(
        WfpCompiledCondition condition,
        Func<string, string>? applicationIdFingerprintResolver)
    {
        var fingerprint = "application-id:present";
        if (applicationIdFingerprintResolver is not null)
        {
            if (string.IsNullOrWhiteSpace(condition.ApplicationPath))
            {
                throw new InvalidOperationException(
                    "The expected WFP application-ID condition has no executable path.");
            }

            fingerprint = applicationIdFingerprintResolver(condition.ApplicationPath);
        }

        return new ManagedFilterConditionShape(
            condition.Kind,
            PInvoke.FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE,
            fingerprint);
    }

    private static ManagedFilterConditionShape ExpectedAddressCondition(
        WfpCompiledCondition condition,
        WfpRuleAddressFamily family)
    {
        ArgumentNullException.ThrowIfNull(condition.Address);
        if (family == WfpRuleAddressFamily.Ipv4)
        {
            return new ManagedFilterConditionShape(
                condition.Kind,
                PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                FWP_DATA_TYPE.FWP_UINT32,
                $"ipv4:{Ipv4AddressValue(condition.Address)}");
        }

        return new ManagedFilterConditionShape(
            condition.Kind,
            PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE,
            $"bytes16:{Convert.ToHexString(condition.Address.GetAddressBytes())}");
    }

    private static ManagedFilterConditionShape ExpectedNetworkCondition(
        WfpCompiledCondition condition,
        WfpRuleAddressFamily family)
    {
        ArgumentNullException.ThrowIfNull(condition.Address);
        if (family == WfpRuleAddressFamily.Ipv4)
        {
            var prefixLength = checked((int)condition.NumericValue);
            var mask = prefixLength == 32
                ? uint.MaxValue
                : uint.MaxValue << (32 - prefixLength);
            return new ManagedFilterConditionShape(
                condition.Kind,
                PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
                FWP_DATA_TYPE.FWP_V4_ADDR_MASK,
                $"v4mask:{Ipv4AddressValue(condition.Address)}:{mask}");
        }

        return new ManagedFilterConditionShape(
            condition.Kind,
            PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
            FWP_DATA_TYPE.FWP_V6_ADDR_MASK,
            $"v6mask:{Convert.ToHexString(condition.Address.GetAddressBytes())}/{condition.NumericValue}");
    }

    private static uint Ipv4AddressValue(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new InvalidOperationException(
                "An expected IPv4 WFP condition contains a non-IPv4 address.");
        }

        return BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());
    }
}

internal sealed record ManagedFilterConditionShape(
    WfpConditionKind? Kind,
    Guid FieldKey,
    FWP_MATCH_TYPE MatchType,
    FWP_DATA_TYPE ValueType,
    string ValueFingerprint)
{
    public string ToCanonicalString() =>
        $"{Kind}:{FieldKey:N}:{MatchType}:{ValueType}:{ValueFingerprint}";
}

internal static class WfpFilterIdentity
{
    public static Guid Create(
        long generation,
        WfpRuleLayer layer,
        string ruleId)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(generation);
        if (!Enum.IsDefined(layer))
        {
            throw new ArgumentOutOfRangeException(nameof(layer));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(ruleId);
        var material =
            $"{NativeWfpEngineSession.ProviderKey:N}|{generation}|{layer}|{ruleId}";
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(material), digest);
        Span<byte> guidBytes = stackalloc byte[16];
        digest[..16].CopyTo(guidBytes);
        guidBytes[7] = (byte)((guidBytes[7] & 0x0f) | 0x50);
        guidBytes[8] = (byte)((guidBytes[8] & 0x3f) | 0x80);
        return new Guid(guidBytes);
    }
}

internal static class WfpGenerationGuard
{
    public static void EnsureCanReplace(
        IReadOnlyCollection<long> installedGenerations,
        long requestedGeneration)
    {
        ArgumentNullException.ThrowIfNull(installedGenerations);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(requestedGeneration);
        var distinctGenerations = installedGenerations.Distinct().Take(2).ToArray();
        if (distinctGenerations.Any(generation => generation <= 0) ||
            distinctGenerations.Length > 1)
        {
            throw new SecurityException(
                "The managed WFP filters do not contain one coherent positive policy generation.");
        }

        if (distinctGenerations.Length == 1 &&
            distinctGenerations[0] > requestedGeneration)
        {
            throw new SecurityException(
                "WFP policy generation rollback was rejected.");
        }
    }
}

internal sealed class WfpNativeException : InvalidOperationException
{
    private WfpNativeException(string operation, uint nativeCode)
        : base($"Windows Filtering Platform operation '{operation}' failed with code 0x{nativeCode:X8}.")
    {
        Operation = operation;
        NativeCode = nativeCode;
    }

    public string Operation { get; }

    public uint NativeCode { get; }

    public string SafeCode => $"wfp_{Operation}_0x{NativeCode:X8}";

    public static WfpNativeException From(string operation, uint nativeCode) =>
        new(operation, nativeCode);
}
