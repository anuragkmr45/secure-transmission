using System.Buffers;
using System.Buffers.Text;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecureTransmission.Client.Authentication;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Ipc;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Firewall;
using SecureTransmission.Client.Platform.Windows.Ipc;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Service;

internal interface IServiceEventSink
{
    void Write(string safeCode);

    void WriteFailure(string safeCode) => Write(safeCode);
}

internal sealed class LoggingServiceEventSink(
    ILogger<LoggingServiceEventSink> logger) : IServiceEventSink
{
    private static readonly Action<ILogger, string, Exception?> ServiceEvent =
        LoggerMessage.Define<string>(
            LogLevel.Information,
            new EventId(1000, "ServiceEvent"),
            "Secure Transmission service event: {SafeCode}");

    private static readonly Action<ILogger, string, Exception?> ServiceFailure =
        LoggerMessage.Define<string>(
            LogLevel.Error,
            new EventId(1001, "ServiceFailure"),
            "Secure Transmission service failure: {SafeCode}");

    public void Write(string safeCode) =>
        ServiceEvent(logger, safeCode, null);

    public void WriteFailure(string safeCode) =>
        ServiceFailure(logger, safeCode, null);
}

internal interface INetworkAvailabilitySource
{
    bool IsAvailable { get; }

    event Action<bool>? AvailabilityChanged;

    void Start();

    void Stop();
}

/// <summary>
/// Adapts the process-wide NetworkChange notification to a lifecycle-bound
/// source. Consumers must keep the callback non-blocking because Windows can
/// raise it on a networking thread-pool callback.
/// </summary>
internal sealed class SystemNetworkAvailabilitySource :
    INetworkAvailabilitySource
{
    private readonly IDeviceInstallationBindingMonitor? _deviceBinding;
    private int _started;

    public SystemNetworkAvailabilitySource(
        IDeviceInstallationBindingMonitor? deviceBinding = null)
    {
        _deviceBinding = deviceBinding;
    }

    public bool IsAvailable
    {
        get
        {
            try
            {
                if (_deviceBinding?.IsEnforced == true)
                {
                    return _deviceBinding
                        .InspectApprovedNetworkAdapter() ==
                        CommissionedNetworkAdapterStatus.Available;
                }

                return NetworkInterface.GetIsNetworkAvailable();
            }
            catch (NetworkInformationException)
            {
                // An availability probe that cannot be trusted is handled as
                // unavailable. The persistent WFP policy remains installed.
                return false;
            }
        }
    }

    public event Action<bool>? AvailabilityChanged;

    public void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) != 0)
        {
            return;
        }

        NetworkChange.NetworkAvailabilityChanged += OnAvailabilityChanged;
    }

    public void Stop()
    {
        if (Interlocked.Exchange(ref _started, 0) == 0)
        {
            return;
        }

        NetworkChange.NetworkAvailabilityChanged -= OnAvailabilityChanged;
    }

    private void OnAvailabilityChanged(
        object? sender,
        NetworkAvailabilityEventArgs args) =>
        AvailabilityChanged?.Invoke(args.IsAvailable);
}

internal static class ServiceStartupFailureCode
{
    public static string For(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        if (exception is AggregateException aggregate &&
            aggregate.InnerExceptions.Count == 1)
        {
            return For(aggregate.InnerExceptions[0]);
        }

        return exception switch
        {
            ServiceConfigurationException configured => configured.SafeCode,
            WfpNativeException native => native.SafeCode,
            Win32Exception win32 =>
                $"win32_0x{unchecked((uint)win32.NativeErrorCode):X8}",
            UnauthorizedAccessException => "startup_access_denied",
            SecurityException => "startup_security_invariant_failed",
            IOException => "startup_io_failed",
            TimeoutException => "startup_timeout",
            InvalidOperationException when exception.InnerException is not null =>
                For(exception.InnerException),
            InvalidOperationException => "startup_invalid_operation",
            _ => "fail_closed_startup_failed",
        };
    }
}

internal sealed record WfpProtectionSnapshot(
    bool IsActive,
    long ConfiguredPolicyGeneration,
    IReadOnlyCollection<long> ObservedPolicyGenerations,
    string StatusCode,
    DateTimeOffset CheckedAt);

internal sealed class WfpProtectionState
{
    private static readonly TimeSpan DefaultMaximumHealthAge =
        TimeSpan.FromSeconds(15);
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _maximumHealthAge;
    private WfpProtectionSnapshot _snapshot;

    public WfpProtectionState(
        long configuredPolicyGeneration,
        TimeProvider? timeProvider = null,
        TimeSpan? maximumHealthAge = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(
            configuredPolicyGeneration);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _maximumHealthAge =
            maximumHealthAge ?? DefaultMaximumHealthAge;
        if (_maximumHealthAge <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumHealthAge));
        }

        _snapshot = new WfpProtectionSnapshot(
            false,
            configuredPolicyGeneration,
            [],
            "wfp_not_verified",
            DateTimeOffset.MinValue);
    }

    public WfpProtectionSnapshot Read()
    {
        var snapshot = Volatile.Read(ref _snapshot);
        if (!snapshot.IsActive)
        {
            return snapshot;
        }

        var age = _timeProvider.GetUtcNow() - snapshot.CheckedAt;
        return age >= TimeSpan.Zero && age <= _maximumHealthAge
            ? snapshot
            : snapshot with
            {
                IsActive = false,
                StatusCode = "wfp_health_stale",
            };
    }

    public void Publish(
        WfpProtectionHealth health,
        DateTimeOffset checkedAt)
    {
        ArgumentNullException.ThrowIfNull(health);
        var current = Read();
        Volatile.Write(
            ref _snapshot,
            new WfpProtectionSnapshot(
                health.IsActive,
                current.ConfiguredPolicyGeneration,
                health.ObservedPolicyGenerations.ToArray(),
                health.StatusCode,
                checkedAt));
    }

    public void PublishInactive(
        string statusCode,
        DateTimeOffset checkedAt)
    {
        var current = Read();
        Volatile.Write(
            ref _snapshot,
            new WfpProtectionSnapshot(
                false,
                current.ConfiguredPolicyGeneration,
                current.ObservedPolicyGenerations,
                statusCode,
                checkedAt));
    }
}

internal sealed class WfpProtectionReconciler : IWfpController, IDisposable
{
    private static readonly TimeSpan DefaultOperationTimeout =
        TimeSpan.FromSeconds(5);
    private readonly IWfpController _wfp;
    private readonly FailClosedNetworkPolicy _commissionedPolicy;
    private readonly WfpProtectionState _state;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _operationTimeout;
    private readonly SemaphoreSlim _reconciliationLock = new(1, 1);
    private FailClosedNetworkPolicy _activePolicy;
    private bool _disposed;

    public WfpProtectionReconciler(
        IWfpController wfp,
        FailClosedNetworkPolicy networkPolicy,
        WfpProtectionState state,
        TimeProvider? timeProvider = null,
        TimeSpan? operationTimeout = null)
    {
        _wfp = wfp ?? throw new ArgumentNullException(nameof(wfp));
        _commissionedPolicy = networkPolicy ??
                              throw new ArgumentNullException(nameof(networkPolicy));
        _state = state ?? throw new ArgumentNullException(nameof(state));
        WfpKillSwitchRuleCompiler.Validate(_commissionedPolicy);
        if (_commissionedPolicy.TunnelInterfaceIndex != 0)
        {
            throw new ArgumentException(
                "The commissioned WFP policy must begin without a tunnel interface.",
                nameof(networkPolicy));
        }

        _activePolicy = _commissionedPolicy;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _operationTimeout =
            operationTimeout ?? DefaultOperationTimeout;
        if (_operationTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(operationTimeout));
        }
    }

    public WfpProtectionSnapshot Snapshot => _state.Read();

    public Task ApplyInitialAsync(CancellationToken cancellationToken) =>
        ReconcileAsync(forceApply: true, cancellationToken);

    public Task EnsureActiveAsync(CancellationToken cancellationToken) =>
        ReconcileAsync(forceApply: false, cancellationToken);

    public async Task ApplyFailClosedAsync(
        FailClosedNetworkPolicy policy,
        CancellationToken cancellationToken)
    {
        ValidateManagedPolicy(policy);
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _reconciliationLock.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        try
        {
            _state.PublishInactive(
                "wfp_policy_transitioning",
                _timeProvider.GetUtcNow());
            try
            {
                await RunBoundedAsync(
                        token => _wfp.ApplyFailClosedAsync(policy, token),
                        cancellationToken)
                    .ConfigureAwait(false);
                _activePolicy = policy;
            }
            catch (TimeoutException exception)
            {
                _state.PublishInactive(
                    "wfp_policy_transition_timed_out",
                    _timeProvider.GetUtcNow());
                throw new SecurityException(
                    "The fail-closed WFP policy transition timed out.",
                    exception);
            }
            catch
            {
                _state.PublishInactive(
                    "wfp_policy_transition_failed",
                    _timeProvider.GetUtcNow());
                throw;
            }
        }
        finally
        {
            _reconciliationLock.Release();
        }
    }

    public async Task<WfpProtectionHealth> InspectFailClosedAsync(
        FailClosedNetworkPolicy policy,
        CancellationToken cancellationToken)
    {
        ValidateManagedPolicy(policy);
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _reconciliationLock.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return await InspectAndPublishAsync(policy, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            _reconciliationLock.Release();
        }
    }

    private async Task ReconcileAsync(
        bool forceApply,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _reconciliationLock.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        try
        {
            var activePolicy = _activePolicy;
            if (!forceApply)
            {
                var initialHealth =
                    await InspectAndPublishAsync(activePolicy, cancellationToken)
                        .ConfigureAwait(false);
                if (initialHealth.IsActive)
                {
                    return;
                }
            }
            else
            {
                _state.PublishInactive(
                    "wfp_initializing",
                    _timeProvider.GetUtcNow());
            }

            try
            {
                await RunBoundedAsync(
                        token => _wfp.ApplyFailClosedAsync(
                            activePolicy,
                            token),
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (TimeoutException exception)
            {
                _state.PublishInactive(
                    forceApply
                        ? "wfp_initial_apply_timed_out"
                        : "wfp_reapply_timed_out",
                    _timeProvider.GetUtcNow());
                throw new SecurityException(
                    "The fail-closed WFP policy update timed out.",
                    exception);
            }
            catch
            {
                _state.PublishInactive(
                    forceApply
                        ? "wfp_initial_apply_failed"
                        : "wfp_reapply_failed",
                    _timeProvider.GetUtcNow());
                throw;
            }

            var verified = await InspectAndPublishAsync(
                    activePolicy,
                    cancellationToken)
                .ConfigureAwait(false);
            if (!verified.IsActive)
            {
                throw new SecurityException(
                    "The commissioned fail-closed WFP policy could not be verified.");
            }
        }
        finally
        {
            _reconciliationLock.Release();
        }
    }

    private async Task<WfpProtectionHealth> InspectAndPublishAsync(
        FailClosedNetworkPolicy policy,
        CancellationToken cancellationToken)
    {
        WfpProtectionHealth health;
        try
        {
            health = await RunBoundedAsync(
                    token => _wfp.InspectFailClosedAsync(
                        policy,
                        token),
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch (TimeoutException exception)
        {
            _state.PublishInactive(
                "wfp_inspection_timed_out",
                _timeProvider.GetUtcNow());
            throw new SecurityException(
                "The fail-closed WFP policy inspection timed out.",
                exception);
        }
        catch
        {
            _state.PublishInactive(
                "wfp_inspection_failed",
                _timeProvider.GetUtcNow());
            throw;
        }

        var expectedGeneration = policy.PolicyGeneration;
        var healthContractValid =
            health.ExpectedPolicyGeneration == expectedGeneration &&
            (!health.IsActive ||
             (health.ObservedPolicyGenerations.Count == 1 &&
              health.ObservedPolicyGenerations.Contains(expectedGeneration)));
        if (!healthContractValid)
        {
            health = new WfpProtectionHealth(
                false,
                expectedGeneration,
                health.ObservedPolicyGenerations,
                "wfp_health_contract_invalid");
        }

        _state.Publish(health, _timeProvider.GetUtcNow());
        return health;
    }

    private void ValidateManagedPolicy(FailClosedNetworkPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        WfpKillSwitchRuleCompiler.Validate(policy);
        if (policy.PolicyGeneration != _commissionedPolicy.PolicyGeneration ||
            policy.ProtectedResolverEstablished !=
            _commissionedPolicy.ProtectedResolverEstablished ||
            !policy.TunnelGatewayEndpoints.SequenceEqual(
                _commissionedPolicy.TunnelGatewayEndpoints) ||
            !policy.ControlEndpoints.SequenceEqual(
                _commissionedPolicy.ControlEndpoints) ||
            !policy.BootstrapDnsEndpoints.SequenceEqual(
                _commissionedPolicy.BootstrapDnsEndpoints) ||
            !policy.ApplicationPaths.SequenceEqual(
                _commissionedPolicy.ApplicationPaths) ||
            !policy.ProtectedNetworks.SequenceEqual(
                _commissionedPolicy.ProtectedNetworks,
                StringComparer.Ordinal) ||
            !policy.ProtectedDnsServers.SequenceEqual(
                _commissionedPolicy.ProtectedDnsServers,
                StringComparer.Ordinal))
        {
            throw new SecurityException(
                "A runtime WFP policy may change only the tunnel interface index.");
        }
    }

    private async Task<T> RunBoundedAsync<T>(
        Func<CancellationToken, Task<T>> operation,
        CancellationToken cancellationToken)
    {
        using var operationCancellation =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var operationTask = Task.Run(
            () => operation(operationCancellation.Token),
            CancellationToken.None);
        try
        {
            return await operationTask.WaitAsync(
                    _operationTimeout,
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch
        {
            operationCancellation.Cancel();
            _ = ObserveCompletionAsync(operationTask);

            throw;
        }
    }

    private Task<bool> RunBoundedAsync(
        Func<CancellationToken, Task> operation,
        CancellationToken cancellationToken) =>
        RunBoundedAsync(
            async token =>
            {
                await operation(token).ConfigureAwait(false);
                return true;
            },
            cancellationToken);

    private static async Task ObserveCompletionAsync(Task operation)
    {
        try
        {
            await operation.ConfigureAwait(false);
        }
        catch
        {
            // The caller has already published a fail-closed timeout/failure.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _reconciliationLock.Dispose();
        GC.SuppressFinalize(this);
    }
}

internal enum InteractiveAuthenticationState
{
    SignedOut,
    SignInPending,
    Authenticated,
    Failed,
}

internal sealed record InteractiveAuthenticationSnapshot(
    InteractiveAuthenticationState State,
    DateTimeOffset? ExpiresAt,
    string? LastFailureCode);

internal sealed record AuthenticationSignOutResult(
    Uri PortalUri,
    bool ServerSessionRevoked,
    string CompletionCode);

internal enum InteractiveSessionInvalidationReason
{
    NetworkUnavailable,
    DeviceInstallationBindingInvalid,
    DevicePostureRejected,
}

[Flags]
internal enum InteractiveAccessBlock
{
    None = 0,
    NetworkUnavailable = 1,
    DeviceInstallationBindingInvalid = 2,
    DevicePostureRejected = 4,
}

internal interface IInteractiveOidcSessionController
{
    Task<Uri> BeginAsync(
        IpcCaller caller,
        CancellationToken cancellationToken);

    InteractiveAuthenticationSnapshot GetSnapshot(IpcCaller caller);

    ValidatedOidcSession GetRequiredSession(IpcCaller caller);

    Task<AuthenticationSignOutResult> SignOutAsync(
        IpcCaller caller,
        CancellationToken cancellationToken);

    Task InvalidateAllAsync(
        InteractiveSessionInvalidationReason reason,
        CancellationToken cancellationToken);

    bool IsCurrentSession(ValidatedOidcSession session);

    void RestoreAfterNetworkRecovery();
}

internal sealed class ClientSafetyOperationGate : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long _generation;
    private bool _disposed;

    public long CaptureGeneration()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return Interlocked.Read(ref _generation);
    }

    public bool IsCurrent(long generation) =>
        !_disposed && Interlocked.Read(ref _generation) == generation;

    public void InvalidateActiveOperations()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Interlocked.Increment(ref _generation);
    }

    public Task EnterAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _gate.WaitAsync(cancellationToken);
    }

    public void Exit() => _gate.Release();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _gate.Dispose();
        GC.SuppressFinalize(this);
    }
}

internal interface IDeviceControlPlaneClient
{
    Task<Uri> CreatePortalLaunchAsync(
        Uri? authorizationContinuation,
        CancellationToken cancellationToken);

    Task SignOutAsync(
        OidcAccessToken accessToken,
        CancellationToken cancellationToken);
}

internal sealed record BrokerSessionRevocationAttempt(
    bool HadPendingCredential,
    bool ServerSessionRevoked,
    string CompletionCode);

internal sealed class BoundedBrokerSessionRevocationQueue : IDisposable
{
    private static readonly TimeSpan AttemptTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan[] DefaultRetryDelays =
    [
        TimeSpan.FromMilliseconds(100),
        TimeSpan.FromMilliseconds(250),
    ];

    private readonly IDeviceControlPlaneClient _deviceControlPlane;
    private readonly TimeProvider _timeProvider;
    private readonly IReadOnlyList<TimeSpan> _retryDelays;
    private readonly IPendingBrokerSessionRevocationStore _store;
    private readonly SemaphoreSlim _attemptLock = new(1, 1);
    private readonly object _stateLock = new();
    private readonly Dictionary<string, OidcAccessToken> _pending =
        new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    public BoundedBrokerSessionRevocationQueue(
        IDeviceControlPlaneClient deviceControlPlane,
        TimeProvider? timeProvider = null,
        IReadOnlyList<TimeSpan>? retryDelays = null,
        IPendingBrokerSessionRevocationStore? store = null)
    {
        _deviceControlPlane = deviceControlPlane ??
            throw new ArgumentNullException(nameof(deviceControlPlane));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _retryDelays = retryDelays ?? DefaultRetryDelays;
        _store = store ?? new InMemoryPendingBrokerSessionRevocationStore();
        if (_retryDelays.Count > 8 ||
            _retryDelays.Any(delay =>
                delay < TimeSpan.Zero || delay > TimeSpan.FromSeconds(5)))
        {
            throw new ArgumentException(
                "The broker session revocation retry schedule is invalid.",
                nameof(retryDelays));
        }

        foreach (var item in _store.Load())
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(item.Key);
            _pending.Add(item.Key, new OidcAccessToken(item.Value));
        }
    }

    public void Enqueue(string stateKey, OidcAccessToken accessToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(stateKey);
        ArgumentNullException.ThrowIfNull(accessToken);
        lock (_stateLock)
        {
            if (_pending.TryGetValue(stateKey, out var existing) &&
                !ReferenceEquals(existing, accessToken))
            {
                throw new SecurityException(
                    "A different server-session revocation is already pending for this Windows logon.");
            }

            var retained = Snapshot();
            retained[stateKey] = accessToken.Value;
            // Persist first. Local broker credentials are invalidated only
            // after the revocation token has a crash-recoverable retry path.
            _store.Save(retained);
            _pending[stateKey] = accessToken;
        }
    }

    public bool HasPending(string stateKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateKey);
        lock (_stateLock)
        {
            return _pending.ContainsKey(stateKey);
        }
    }

    public async Task<BrokerSessionRevocationAttempt> TryConfirmAsync(
        string stateKey,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(stateKey);
        await _attemptLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            OidcAccessToken? accessToken;
            lock (_stateLock)
            {
                _pending.TryGetValue(stateKey, out accessToken);
            }

            if (accessToken is null)
            {
                return new BrokerSessionRevocationAttempt(
                    HadPendingCredential: false,
                    ServerSessionRevoked: false,
                    "server_session_revocation_unknown");
            }

            var completionCode = "session_signout_failed";
            for (var attempt = 0; attempt <= _retryDelays.Count; attempt++)
            {
                if (attempt > 0)
                {
                    await Task.Delay(
                            _retryDelays[attempt - 1],
                            _timeProvider,
                            cancellationToken)
                        .ConfigureAwait(false);
                }

                try
                {
                    using var attemptTimeout =
                        CancellationTokenSource.CreateLinkedTokenSource(
                            cancellationToken);
                    attemptTimeout.CancelAfter(AttemptTimeout);
                    await _deviceControlPlane.SignOutAsync(
                            accessToken,
                            attemptTimeout.Token)
                        .ConfigureAwait(false);
                    lock (_stateLock)
                    {
                        if (_pending.TryGetValue(stateKey, out var current) &&
                            ReferenceEquals(current, accessToken))
                        {
                            var retained = Snapshot();
                            retained.Remove(stateKey);
                            _store.Save(retained);
                            _pending.Remove(stateKey);
                        }
                    }

                    return new BrokerSessionRevocationAttempt(
                        HadPendingCredential: true,
                        ServerSessionRevoked: true,
                        "session_signout_confirmed");
                }
                catch (OperationCanceledException) when (
                    cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException)
                {
                    completionCode = "session_signout_timeout";
                }
                catch (DeviceControlPlaneException exception)
                {
                    completionCode = exception.SafeCode;
                }
                catch (Exception exception) when (
                    exception is InvalidOperationException or SecurityException or
                        UnauthorizedAccessException or IOException or Win32Exception)
                {
                    completionCode = "session_signout_failed";
                }
            }

            return new BrokerSessionRevocationAttempt(
                HadPendingCredential: true,
                ServerSessionRevoked: false,
                completionCode);
        }
        finally
        {
            _attemptLock.Release();
        }
    }

    public void Dispose()
    {
        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _pending.Clear();
        }

        _attemptLock.Dispose();
        GC.SuppressFinalize(this);
    }

    private Dictionary<string, string> Snapshot() =>
        _pending.ToDictionary(
            item => item.Key,
            item => item.Value.Value,
            StringComparer.OrdinalIgnoreCase);
}

internal sealed class DeviceControlPlaneException : Exception
{
    public DeviceControlPlaneException(
        string safeCode,
        string message,
        Exception? innerException = null)
        : base(message, innerException)
    {
        SafeCode = safeCode;
    }

    public string SafeCode { get; }
}

internal sealed class MutualTlsDeviceControlPlaneClient :
    IDeviceControlPlaneClient
{
    private const int MaximumResponseBytes = 4096;
    private const int MaximumContinuationBytes = 3072;
    private static readonly Regex PortalLaunchPathPattern = new(
        "^/access/#portal_launch_token=st_portal_[A-Za-z0-9_-]{43}$",
        RegexOptions.CultureInvariant);
    private static readonly HashSet<string> AuthorizationParameters =
        new(StringComparer.Ordinal)
        {
            "response_type",
            "response_mode",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "nonce",
            "code_challenge",
            "code_challenge_method",
        };

    private readonly TunnelBrokerConfiguration _configuration;
    private readonly Uri _portalOrigin;
    private readonly Func<CancellationToken, Task<IMutualTlsHttpTransport>>
        _transportFactory;
    private readonly TimeProvider _timeProvider;

    public MutualTlsDeviceControlPlaneClient(
        Guid deviceId,
        IMachineTunnelCertificateSource certificateSource,
        TunnelBrokerConfiguration configuration,
        Uri accessPortalUri,
        TimeProvider? timeProvider = null)
        : this(
            configuration,
            accessPortalUri,
            async cancellationToken =>
                await MachineCertificateHttpTransport.CreateAsync(
                    deviceId,
                    certificateSource,
                    configuration.TlsPolicy,
                    timeProvider,
                    cancellationToken).ConfigureAwait(false),
            timeProvider)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException(
                "A commissioned device ID is required.",
                nameof(deviceId));
        }

        ArgumentNullException.ThrowIfNull(certificateSource);
    }

    internal MutualTlsDeviceControlPlaneClient(
        TunnelBrokerConfiguration configuration,
        Uri accessPortalUri,
        Func<CancellationToken, Task<IMutualTlsHttpTransport>> transportFactory,
        TimeProvider? timeProvider = null)
    {
        _configuration = configuration ??
            throw new ArgumentNullException(nameof(configuration));
        _transportFactory = transportFactory ??
            throw new ArgumentNullException(nameof(transportFactory));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _configuration.Validate();
        ArgumentNullException.ThrowIfNull(accessPortalUri);
        if (!accessPortalUri.IsAbsoluteUri ||
            !string.Equals(
                accessPortalUri.Scheme,
                Uri.UriSchemeHttps,
                StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(
                accessPortalUri.AbsolutePath,
                "/access/",
                StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(accessPortalUri.Fragment) ||
            !string.IsNullOrEmpty(accessPortalUri.UserInfo))
        {
            throw new ArgumentException(
                "The access portal URI is invalid.",
                nameof(accessPortalUri));
        }

        _portalOrigin = new Uri(
            accessPortalUri.GetLeftPart(UriPartial.Authority) + "/",
            UriKind.Absolute);
        _configuration.TlsPolicy.ValidateEndpoint(
            _configuration.PortalLaunchEndpoint,
            nameof(configuration));
        _configuration.TlsPolicy.ValidateEndpoint(
            _configuration.SessionSignOutEndpoint,
            nameof(configuration));
    }

    public async Task<Uri> CreatePortalLaunchAsync(
        Uri? authorizationContinuation,
        CancellationToken cancellationToken)
    {
        var encodedContinuation = authorizationContinuation is null
            ? null
            : EncodeAuthorizationContinuation(authorizationContinuation);
        try
        {
            using var transport = await _transportFactory(cancellationToken)
                .ConfigureAwait(false);
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                _configuration.PortalLaunchEndpoint);
            request.Headers.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));
            PinnedHttpClientFactory.RequireExactHttp2(request);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);
            timeout.CancelAfter(_configuration.RequestTimeout);
            using var response = await transport.SendAsync(request, timeout.Token)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new DeviceControlPlaneException(
                    $"portal_launch_http_{(int)response.StatusCode}",
                    "The device portal launch endpoint rejected the request.");
            }

            if (!string.Equals(
                    response.Content.Headers.ContentType?.MediaType,
                    "application/json",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new DeviceControlPlaneException(
                    "portal_launch_content_type",
                    "The device portal launch response was not JSON.");
            }

            var bytes = await BoundedHttpContent.ReadAsync(
                    response.Content,
                    Math.Min(
                        MaximumResponseBytes,
                        _configuration.MaximumResponseBytes),
                    "portal_launch",
                    timeout.Token)
                .ConfigureAwait(false);
            return ParseResponse(bytes, encodedContinuation);
        }
        catch (OperationCanceledException) when (
            cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new DeviceControlPlaneException(
                "portal_launch_timeout",
                "The device portal launch request timed out.",
                exception);
        }
        catch (DeviceControlPlaneException)
        {
            throw;
        }
        catch (OidcProtocolException exception)
        {
            throw new DeviceControlPlaneException(
                "portal_launch_response_invalid",
                "The device portal launch response was invalid.",
                exception);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException or
                SecurityException or InvalidOperationException)
        {
            throw new DeviceControlPlaneException(
                "portal_launch_unavailable",
                "The device portal launch endpoint was unavailable.",
                exception);
        }
    }

    public async Task SignOutAsync(
        OidcAccessToken accessToken,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(accessToken);
        if (!Regex.IsMatch(
                accessToken.Value,
                "^[A-Za-z0-9._-]{64,4096}$",
                RegexOptions.CultureInvariant))
        {
            throw new DeviceControlPlaneException(
                "session_signout_token_invalid",
                "The session sign-out credential was invalid.");
        }

        try
        {
            using var transport = await _transportFactory(cancellationToken)
                .ConfigureAwait(false);
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                _configuration.SessionSignOutEndpoint);
            request.Headers.Authorization =
                new AuthenticationHeaderValue("Bearer", accessToken.Value);
            request.Headers.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));
            PinnedHttpClientFactory.RequireExactHttp2(request);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);
            timeout.CancelAfter(_configuration.RequestTimeout);
            using var response = await transport.SendAsync(request, timeout.Token)
                .ConfigureAwait(false);
            if (response.StatusCode is not (
                    HttpStatusCode.OK or HttpStatusCode.NoContent))
            {
                throw new DeviceControlPlaneException(
                    $"session_signout_http_{(int)response.StatusCode}",
                    "The device-bound session sign-out endpoint rejected the request.");
            }
        }
        catch (OperationCanceledException) when (
            cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new DeviceControlPlaneException(
                "session_signout_timeout",
                "The device-bound session sign-out request timed out.",
                exception);
        }
        catch (DeviceControlPlaneException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException or
                SecurityException or InvalidOperationException)
        {
            throw new DeviceControlPlaneException(
                "session_signout_transport_failed",
                "The device-bound session sign-out endpoint was unavailable.",
                exception);
        }
    }

    internal Uri ParseResponseForTest(
        ReadOnlyMemory<byte> response,
        Uri? authorizationContinuation = null) =>
        ParseResponse(
            response,
            authorizationContinuation is null
                ? null
                : EncodeAuthorizationContinuation(authorizationContinuation));

    private Uri ParseResponse(
        ReadOnlyMemory<byte> response,
        string? encodedContinuation)
    {
        using var document = StrictJson.Parse(response, maximumDepth: 3);
        var root = StrictJson.RequireObject(
            document.RootElement,
            "Device portal launch response");
        var members = root.EnumerateObject()
            .Select(property => property.Name)
            .ToHashSet(StringComparer.Ordinal);
        if (!members.SetEquals(["portal_uri", "expires_at"]))
        {
            throw new DeviceControlPlaneException(
                "portal_launch_response_members",
                "The device portal launch response contained unexpected members.");
        }

        var portalPath = StrictJson.RequiredString(root, "portal_uri", 256);
        var expiresAtText = StrictJson.RequiredString(root, "expires_at", 64);
        if (!PortalLaunchPathPattern.IsMatch(portalPath))
        {
            throw new DeviceControlPlaneException(
                "portal_launch_uri_invalid",
                "The device portal launch URI was invalid.");
        }

        if (!DateTimeOffset.TryParseExact(
                expiresAtText,
                ["yyyy-MM-dd'T'HH:mm:ss.fff'Z'", "O"],
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal |
                    DateTimeStyles.AdjustToUniversal,
                out var expiresAt))
        {
            throw new DeviceControlPlaneException(
                "portal_launch_expiry_invalid",
                "The device portal launch expiry was invalid.");
        }

        var now = _timeProvider.GetUtcNow();
        if (expiresAt <= now.AddSeconds(5) ||
            expiresAt > now.AddMinutes(6))
        {
            throw new DeviceControlPlaneException(
                "portal_launch_expiry_rejected",
                "The device portal launch expiry was outside its allowed window.");
        }

        var portalUri = new Uri(_portalOrigin, portalPath);
        if (encodedContinuation is null)
        {
            return portalUri;
        }

        var builder = new UriBuilder(portalUri)
        {
            Query = "continue=" + Uri.EscapeDataString(encodedContinuation),
        };
        return builder.Uri;
    }

    private string EncodeAuthorizationContinuation(Uri authorizationUri)
    {
        ArgumentNullException.ThrowIfNull(authorizationUri);
        if (!authorizationUri.IsAbsoluteUri ||
            !string.Equals(
                authorizationUri.Scheme,
                Uri.UriSchemeHttps,
                StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(
                authorizationUri.GetLeftPart(UriPartial.Authority),
                _portalOrigin.GetLeftPart(UriPartial.Authority),
                StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(
                authorizationUri.AbsolutePath,
                "/api/v1/oidc/authorize",
                StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(authorizationUri.UserInfo) ||
            !string.IsNullOrEmpty(authorizationUri.Fragment))
        {
            throw new DeviceControlPlaneException(
                "portal_launch_continuation_invalid",
                "The OIDC continuation was outside the commissioned origin.");
        }

        var queryNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var pair in authorizationUri.Query.TrimStart('?').Split('&'))
        {
            var separator = pair.IndexOf('=');
            if (separator <= 0)
            {
                throw new DeviceControlPlaneException(
                    "portal_launch_continuation_invalid",
                    "The OIDC continuation query was malformed.");
            }

            string name;
            try
            {
                name = Uri.UnescapeDataString(pair[..separator]);
            }
            catch (UriFormatException exception)
            {
                throw new DeviceControlPlaneException(
                    "portal_launch_continuation_invalid",
                    "The OIDC continuation query was malformed.",
                    exception);
            }

            if (!AuthorizationParameters.Contains(name) ||
                !queryNames.Add(name))
            {
                throw new DeviceControlPlaneException(
                    "portal_launch_continuation_invalid",
                    "The OIDC continuation query contained unexpected members.");
            }
        }

        if (!queryNames.SetEquals(AuthorizationParameters))
        {
            throw new DeviceControlPlaneException(
                "portal_launch_continuation_invalid",
                "The OIDC continuation query was incomplete.");
        }

        var relativeTarget = authorizationUri.PathAndQuery;
        var bytes = System.Text.Encoding.UTF8.GetBytes(relativeTarget);
        if (bytes.Length is < 64 or > MaximumContinuationBytes)
        {
            throw new DeviceControlPlaneException(
                "portal_launch_continuation_invalid",
                "The OIDC continuation exceeded its allowed size.");
        }

        return StrictJson.Base64UrlEncode(bytes);
    }
}

internal sealed class OidcInteractiveSessionController :
    IInteractiveOidcSessionController,
    IAsyncDisposable
{
    private readonly OidcProtocolClient _protocolClient;
    private readonly OidcTokenValidator _tokenValidator;
    private readonly IOidcLoopbackCallbackListener _callbackListener;
    private readonly OidcRelyingPartyPolicy _policy;
    private readonly IDeviceControlPlaneClient _deviceControlPlane;
    private readonly IOidcBrokerSessionBridge _brokerSessionBridge;
    private readonly BoundedBrokerSessionRevocationQueue _revocationQueue;
    private readonly HttpClient _ownedHttpClient;
    private readonly TimeProvider _timeProvider;
    private readonly IServiceEventSink _events;
    private readonly WfpProtectionReconciler _protection;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly SemaphoreSlim _beginLock = new(1, 1);
    private readonly object _stateLock = new();
    private readonly Dictionary<string, UserAuthenticationState> _sessions =
        new(StringComparer.OrdinalIgnoreCase);
    private InteractiveAccessBlock _interactiveAccessBlocks;
    private bool _disposed;

    public OidcInteractiveSessionController(
        OidcProtocolClient protocolClient,
        OidcTokenValidator tokenValidator,
        IOidcLoopbackCallbackListener callbackListener,
        OidcRelyingPartyPolicy policy,
        IDeviceControlPlaneClient deviceControlPlane,
        HttpClient ownedHttpClient,
        IServiceEventSink events,
        WfpProtectionReconciler protection,
        IOidcBrokerSessionBridge brokerSessionBridge,
        IPendingBrokerSessionRevocationStore revocationStore,
        TimeProvider? timeProvider = null)
    {
        _protocolClient = protocolClient;
        _tokenValidator = tokenValidator;
        _callbackListener = callbackListener;
        _policy = policy;
        _deviceControlPlane = deviceControlPlane;
        _brokerSessionBridge = brokerSessionBridge ??
            throw new ArgumentNullException(nameof(brokerSessionBridge));
        _ownedHttpClient = ownedHttpClient;
        _events = events;
        _protection = protection;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _revocationQueue = new BoundedBrokerSessionRevocationQueue(
            _deviceControlPlane,
            _timeProvider,
            retryDelays: null,
            store: revocationStore ??
                throw new ArgumentNullException(nameof(revocationStore)));
    }

    public async Task<Uri> BeginAsync(
        IpcCaller caller,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        RequireExpectedInteractiveCaller(caller);
        ThrowIfInteractiveAccessBlocked();
        await _beginLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfInteractiveAccessBlocked();
            await _protection.EnsureActiveAsync(cancellationToken)
                .ConfigureAwait(false);
            var stateKey = UserAuthenticationState.KeyFor(caller);
            var pendingRevocation = await _revocationQueue.TryConfirmAsync(
                    stateKey,
                    cancellationToken)
                .ConfigureAwait(false);
            if (pendingRevocation.HadPendingCredential &&
                !pendingRevocation.ServerSessionRevoked)
            {
                _events.Write(pendingRevocation.CompletionCode);
                throw new ClientCommandDeniedException(
                    "session_revocation_pending");
            }

            lock (_stateLock)
            {
                var state = GetOrCreateState(stateKey);
                ExpireSessionIfRequired(state);
                if (state.PendingCompletion is { IsCompleted: false })
                {
                    throw new ClientCommandDeniedException(
                        "sign_in_already_pending");
                }
            }

            var discovery = await _protocolClient.GetDiscoveryAsync(cancellationToken)
                .ConfigureAwait(false);
            var flow = _protocolClient.CreateAuthorizationFlow(discovery);
            var request = flow.Begin();
            var portalUri = await _deviceControlPlane.CreatePortalLaunchAsync(
                    request.AuthorizationUri,
                    cancellationToken)
                .ConfigureAwait(false);
            lock (_stateLock)
            {
                ThrowIfInteractiveAccessBlockedLocked();
                var state = GetOrCreateState(stateKey);
                state.Generation++;
                state.State = InteractiveAuthenticationState.SignInPending;
                state.LastFailureCode = null;
                state.PendingCompletion = CompleteAsync(
                    caller,
                    discovery,
                    flow,
                    request.ExpiresAt,
                    state.Generation);
            }
            return portalUri;
        }
        catch (ClientCommandDeniedException)
        {
            throw;
        }
        catch (DeviceControlPlaneException exception)
        {
            throw new ClientCommandDeniedException(exception.SafeCode);
        }
        catch (OidcProtocolException exception)
        {
            throw new ClientCommandDeniedException(exception.SafeCode);
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or SecurityException or
            UnauthorizedAccessException or IOException or Win32Exception)
        {
            throw new ClientCommandDeniedException(
                "network_protection_unavailable");
        }
        finally
        {
            _beginLock.Release();
        }
    }

    public InteractiveAuthenticationSnapshot GetSnapshot(IpcCaller caller)
    {
        RequireExpectedInteractiveCaller(caller);
        lock (_stateLock)
        {
            var blockCode = InteractiveAccessBlockCodeLocked();
            if (blockCode is not null)
            {
                return new InteractiveAuthenticationSnapshot(
                    InteractiveAuthenticationState.Failed,
                    null,
                    blockCode);
            }

            var state = GetOrCreateState(UserAuthenticationState.KeyFor(caller));
            ExpireSessionIfRequired(state);
            return new InteractiveAuthenticationSnapshot(
                state.State,
                state.Session?.Session.ExpiresAt,
                state.LastFailureCode);
        }
    }

    public ValidatedOidcSession GetRequiredSession(IpcCaller caller)
    {
        RequireExpectedInteractiveCaller(caller);
        lock (_stateLock)
        {
            ThrowIfInteractiveAccessBlockedLocked();
            var state = GetOrCreateState(UserAuthenticationState.KeyFor(caller));
            ExpireSessionIfRequired(state);
            if (state.Session is null ||
                !state.Session.Matches(caller) ||
                state.State != InteractiveAuthenticationState.Authenticated)
            {
                throw new ClientCommandDeniedException("authentication_required");
            }

            return state.Session.Session;
        }
    }

    public bool IsCurrentSession(ValidatedOidcSession session)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(session);
        lock (_stateLock)
        {
            foreach (var state in _sessions.Values)
            {
                ExpireSessionIfRequired(state);
                if (state.State ==
                        InteractiveAuthenticationState.Authenticated &&
                    ReferenceEquals(state.Session?.Session, session))
                {
                    return true;
                }
            }

            return false;
        }
    }

    public async Task<AuthenticationSignOutResult> SignOutAsync(
        IpcCaller caller,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        RequireExpectedInteractiveCaller(caller);
        var stateKey = UserAuthenticationState.KeyFor(caller);
        BoundUserSession? session;
        lock (_stateLock)
        {
            var state = GetOrCreateState(stateKey);
            state.Generation++;
            session = state.Session;
            state.Session = null;
            state.State = InteractiveAuthenticationState.SignedOut;
            state.LastFailureCode = null;
        }

        if (session is not null)
        {
            _brokerSessionBridge.Invalidate(session.Session);
            _revocationQueue.Enqueue(
                stateKey,
                session.Session.AccessToken);
        }

        var revocation = await _revocationQueue.TryConfirmAsync(
                stateKey,
                cancellationToken)
            .ConfigureAwait(false);
        if (revocation.ServerSessionRevoked)
        {
            _events.Write("session_signout_confirmed");
            return new AuthenticationSignOutResult(
                await CreateSignOutPortalAsync(cancellationToken)
                    .ConfigureAwait(false),
                ServerSessionRevoked: true,
                "signed_out");
        }

        _events.Write(revocation.CompletionCode);
        return new AuthenticationSignOutResult(
            await CreateSignOutPortalAsync(cancellationToken)
                .ConfigureAwait(false),
            ServerSessionRevoked: false,
            revocation.CompletionCode);
    }

    public async Task InvalidateAllAsync(
        InteractiveSessionInvalidationReason reason,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var failureCode = reason switch
        {
            InteractiveSessionInvalidationReason.NetworkUnavailable =>
                "network_connection_lost_sign_in_required",
            InteractiveSessionInvalidationReason.DeviceInstallationBindingInvalid =>
                "device_install_binding_review_required",
            InteractiveSessionInvalidationReason.DevicePostureRejected =>
                "device_posture_review_required",
            _ => throw new ArgumentOutOfRangeException(nameof(reason)),
        };
        var eventPrefix = reason switch
        {
            InteractiveSessionInvalidationReason.NetworkUnavailable =>
                "network_loss",
            InteractiveSessionInvalidationReason.DeviceInstallationBindingInvalid =>
                "device_binding",
            InteractiveSessionInvalidationReason.DevicePostureRejected =>
                "device_posture",
            _ => throw new ArgumentOutOfRangeException(nameof(reason)),
        };

        List<(string StateKey, BoundUserSession Session)> sessions;
        lock (_stateLock)
        {
            _interactiveAccessBlocks |= reason switch
            {
                InteractiveSessionInvalidationReason.NetworkUnavailable =>
                    InteractiveAccessBlock.NetworkUnavailable,
                InteractiveSessionInvalidationReason
                    .DeviceInstallationBindingInvalid =>
                    InteractiveAccessBlock.DeviceInstallationBindingInvalid,
                InteractiveSessionInvalidationReason.DevicePostureRejected =>
                    InteractiveAccessBlock.DevicePostureRejected,
                _ => throw new ArgumentOutOfRangeException(nameof(reason)),
            };
            sessions = new List<(string, BoundUserSession)>();
            foreach (var item in _sessions)
            {
                var state = item.Value;
                state.Generation++;
                if (state.Session is not null)
                {
                    sessions.Add((item.Key, state.Session));
                }

                state.Session = null;
                state.State = InteractiveAuthenticationState.SignedOut;
                state.LastFailureCode = failureCode;
            }
        }

        var allRevocationsConfirmed = true;
        foreach (var item in sessions)
        {
            var revocationPersisted = false;
            try
            {
                _revocationQueue.Enqueue(
                    item.StateKey,
                    item.Session.Session.AccessToken);
                revocationPersisted = true;
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or SecurityException or
                    UnauthorizedAccessException or IOException or
                    CryptographicException)
            {
                allRevocationsConfirmed = false;
                _events.WriteFailure(
                    $"{eventPrefix}_revocation_persistence_failed");
            }

            try
            {
                _brokerSessionBridge.Invalidate(item.Session.Session);
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or SecurityException or
                    UnauthorizedAccessException or IOException or
                    CryptographicException)
            {
                allRevocationsConfirmed = false;
                _events.WriteFailure(
                    $"{eventPrefix}_local_session_invalidation_failed");
            }

            if (!revocationPersisted)
            {
                continue;
            }

            try
            {
                var revocation = await _revocationQueue.TryConfirmAsync(
                        item.StateKey,
                        cancellationToken)
                    .ConfigureAwait(false);
                allRevocationsConfirmed &= revocation.ServerSessionRevoked;
            }
            catch (OperationCanceledException) when (
                cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or SecurityException or
                    UnauthorizedAccessException or IOException or Win32Exception)
            {
                // The token remains in the machine-protected retry store and
                // a later sign-in cannot proceed until revocation is retried.
                allRevocationsConfirmed = false;
            }
        }

        _events.Write(
            sessions.Count == 0
                ? $"{eventPrefix}_interactive_sessions_cleared"
                : allRevocationsConfirmed
                    ? $"{eventPrefix}_server_sessions_revoked"
                    : $"{eventPrefix}_server_revocation_deferred");
    }

    public void RestoreAfterNetworkRecovery()
    {
        lock (_stateLock)
        {
            _interactiveAccessBlocks &=
                ~InteractiveAccessBlock.NetworkUnavailable;
        }
    }

    internal void BindValidatedSessionForTest(
        IpcCaller caller,
        ValidatedOidcSession session)
    {
        RequireExpectedInteractiveCaller(caller);
        ArgumentNullException.ThrowIfNull(session);
        lock (_stateLock)
        {
            ThrowIfInteractiveAccessBlockedLocked();
            var state = GetOrCreateState(UserAuthenticationState.KeyFor(caller));
            state.Generation++;
            state.Session = new BoundUserSession(
                caller.SecurityIdentifier,
                caller.SessionId,
                caller.LogonAuthenticationId,
                session);
            state.State = InteractiveAuthenticationState.Authenticated;
            state.LastFailureCode = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _shutdown.Cancel();
        Task[] pending;
        lock (_stateLock)
        {
            pending = _sessions.Values
                .Select(state => state.PendingCompletion)
                .OfType<Task>()
                .ToArray();
        }

        if (pending.Length > 0)
        {
            try
            {
                await Task.WhenAll(pending).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Shutdown is an expected terminal state.
            }
        }

        lock (_stateLock)
        {
            foreach (var session in _sessions.Values
                         .Select(state => state.Session?.Session)
                         .OfType<ValidatedOidcSession>())
            {
                _brokerSessionBridge.Invalidate(session);
            }

            _sessions.Clear();
        }

        _revocationQueue.Dispose();
        _ownedHttpClient.Dispose();
        _beginLock.Dispose();
        _shutdown.Dispose();
        GC.SuppressFinalize(this);
    }

    private async Task CompleteAsync(
        IpcCaller caller,
        OidcDiscoveryDocument discovery,
        OidcAuthorizationFlow flow,
        DateTimeOffset expiresAt,
        long generation)
    {
        try
        {
            var remaining = expiresAt - _timeProvider.GetUtcNow();
            if (remaining < TimeSpan.FromSeconds(5))
            {
                throw new TimeoutException("The OIDC authorization expired.");
            }

            var grant = await _callbackListener.ReceiveOnceAsync(
                flow,
                _policy.RedirectUri,
                remaining,
                _shutdown.Token).ConfigureAwait(false);
            await _protection.EnsureActiveAsync(_shutdown.Token)
                .ConfigureAwait(false);
            var tokens = await _protocolClient.ExchangeCodeAsync(
                discovery,
                grant,
                _shutdown.Token).ConfigureAwait(false);
            await _protection.EnsureActiveAsync(_shutdown.Token)
                .ConfigureAwait(false);
            var keys = await _protocolClient.GetKeySetAsync(
                discovery,
                _shutdown.Token).ConfigureAwait(false);
            var session = _tokenValidator.Validate(tokens, keys, grant.Nonce);
            var rejectedBySafetyContainment = false;
            lock (_stateLock)
            {
                var state = GetOrCreateState(
                    UserAuthenticationState.KeyFor(caller));
                if (state.Generation != generation ||
                    _interactiveAccessBlocks != InteractiveAccessBlock.None)
                {
                    rejectedBySafetyContainment = true;
                }
                else
                {
                    state.Session = new BoundUserSession(
                        caller.SecurityIdentifier,
                        caller.SessionId,
                        caller.LogonAuthenticationId,
                        session);
                    state.State = InteractiveAuthenticationState.Authenticated;
                    state.LastFailureCode = null;
                }
            }

            if (rejectedBySafetyContainment)
            {
                _brokerSessionBridge.Invalidate(session);
                _events.Write("oidc_session_discarded_after_safety_containment");
            }
        }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested)
        {
            lock (_stateLock)
            {
                var state = GetOrCreateState(
                    UserAuthenticationState.KeyFor(caller));
                if (state.Generation != generation)
                {
                    return;
                }
                state.Session = null;
                state.State = InteractiveAuthenticationState.SignedOut;
                state.LastFailureCode = null;
            }
        }
        catch (Exception exception)
        {
            var safeCode = exception switch
            {
                OidcProtocolException protocol => protocol.SafeCode,
                TimeoutException => "oidc_callback_timeout",
                SecurityException => "network_protection_unavailable",
                InvalidOperationException => "oidc_callback_rejected",
                _ => "oidc_sign_in_failed",
            };
            lock (_stateLock)
            {
                var state = GetOrCreateState(
                    UserAuthenticationState.KeyFor(caller));
                if (state.Generation != generation)
                {
                    return;
                }
                state.Session = null;
                state.State = InteractiveAuthenticationState.Failed;
                state.LastFailureCode = safeCode;
            }

            _events.Write(safeCode);
        }
    }

    private UserAuthenticationState GetOrCreateState(string key)
    {
        if (_sessions.TryGetValue(key, out var state))
        {
            return state;
        }

        state = new UserAuthenticationState();
        _sessions.Add(key, state);
        return state;
    }

    private void ThrowIfInteractiveAccessBlocked()
    {
        lock (_stateLock)
        {
            ThrowIfInteractiveAccessBlockedLocked();
        }
    }

    private void ThrowIfInteractiveAccessBlockedLocked()
    {
        var blockCode = InteractiveAccessBlockCodeLocked();
        if (blockCode is not null)
        {
            throw new ClientCommandDeniedException(
                blockCode);
        }
    }

    private string? InteractiveAccessBlockCodeLocked() =>
        (_interactiveAccessBlocks & InteractiveAccessBlock.DevicePostureRejected) != 0
            ? "device_posture_review_required"
            : (_interactiveAccessBlocks &
               InteractiveAccessBlock.DeviceInstallationBindingInvalid) != 0
                ? "device_install_binding_review_required"
            : (_interactiveAccessBlocks &
               InteractiveAccessBlock.NetworkUnavailable) != 0
                ? "network_connection_lost_sign_in_required"
                : null;

    private async Task<Uri> CreateSignOutPortalAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            return await _deviceControlPlane.CreatePortalLaunchAsync(
                    authorizationContinuation: null,
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (
            cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (DeviceControlPlaneException exception)
        {
            _events.Write(exception.SafeCode);
            return _policy.EffectiveAccessPortalUri;
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or SecurityException or
                UnauthorizedAccessException or IOException or Win32Exception)
        {
            _events.Write("portal_launch_unavailable");
            return _policy.EffectiveAccessPortalUri;
        }
    }

    private void ExpireSessionIfRequired(UserAuthenticationState state)
    {
        if (state.Session is not null &&
            state.Session.Session.ExpiresAt <= _timeProvider.GetUtcNow())
        {
            _brokerSessionBridge.Invalidate(state.Session.Session);
            state.Session = null;
            state.State = InteractiveAuthenticationState.SignedOut;
            state.LastFailureCode = null;
        }
    }

    private static void RequireExpectedInteractiveCaller(IpcCaller caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (!caller.IsExpectedInteractiveUser ||
            string.IsNullOrWhiteSpace(caller.LogonAuthenticationId))
        {
            throw new ClientCommandDeniedException(
                "expected_interactive_user_required");
        }
    }

    private sealed class UserAuthenticationState
    {
        public long Generation { get; set; }

        public Task? PendingCompletion { get; set; }

        public BoundUserSession? Session { get; set; }

        public InteractiveAuthenticationState State { get; set; } =
            InteractiveAuthenticationState.SignedOut;

        public string? LastFailureCode { get; set; }

        public static string KeyFor(IpcCaller caller) =>
            $"{caller.SecurityIdentifier}|{caller.SessionId}|{caller.LogonAuthenticationId}";
    }

    private sealed record BoundUserSession(
        string SecurityIdentifier,
        int SessionId,
        string LogonAuthenticationId,
        ValidatedOidcSession Session)
    {
        public bool Matches(IpcCaller caller) =>
            IsSameWindowsLogonForTest(
                new IpcCaller(
                    SecurityIdentifier,
                    SessionId,
                    true,
                    false,
                    LogonAuthenticationId),
                caller);
    }

    internal static bool IsSameWindowsLogonForTest(
        IpcCaller established,
        IpcCaller current) =>
        !string.IsNullOrWhiteSpace(established.LogonAuthenticationId) &&
        established.SessionId == current.SessionId &&
        string.Equals(
            established.SecurityIdentifier,
            current.SecurityIdentifier,
            StringComparison.OrdinalIgnoreCase) &&
        string.Equals(
            established.LogonAuthenticationId,
            current.LogonAuthenticationId,
            StringComparison.OrdinalIgnoreCase);
}

internal sealed class IssuedTunnelConnectionPlan : IDisposable
{
    private readonly TunnelAssertionRedemption _redemption;

    public IssuedTunnelConnectionPlan(
        TunnelAssertionRedemption redemption,
        TunnelConnectionPlan connectionPlan,
        long policyGeneration,
        DateTimeOffset expiresAt)
    {
        _redemption = redemption;
        ConnectionPlan = connectionPlan;
        PolicyGeneration = policyGeneration;
        ExpiresAt = expiresAt;
    }

    public TunnelConnectionPlan ConnectionPlan { get; }

    public long PolicyGeneration { get; }

    public DateTimeOffset ExpiresAt { get; }

    public void Dispose()
    {
        _redemption.Dispose();
        GC.SuppressFinalize(this);
    }
}

internal interface ITunnelConnectionPlanSource
{
    Task<IssuedTunnelConnectionPlan> IssueAsync(
        ValidatedOidcSession oidcSession,
        Guid applicationId,
        CancellationToken cancellationToken);
}

internal sealed class BrokerTunnelConnectionPlanSource :
    ITunnelConnectionPlanSource
{
    private const int MaximumGatewayAttempts = 3;
    private readonly Guid _deviceId;
    private readonly FailClosedNetworkPolicy _networkPolicy;
    private readonly string _securityProfileId;
    private readonly IOidcBrokerSessionBridge _sessionBridge;
    private readonly IMachineTunnelCertificateSource _certificateSource;
    private readonly TunnelBrokerConfiguration _brokerConfiguration;
    private readonly TimeProvider _timeProvider;

    public BrokerTunnelConnectionPlanSource(
        Guid deviceId,
        FailClosedNetworkPolicy networkPolicy,
        string securityProfileId,
        IOidcBrokerSessionBridge sessionBridge,
        IMachineTunnelCertificateSource certificateSource,
        TunnelBrokerConfiguration brokerConfiguration,
        TimeProvider? timeProvider = null)
    {
        _deviceId = deviceId;
        _networkPolicy = networkPolicy;
        _securityProfileId = securityProfileId;
        _sessionBridge = sessionBridge;
        _certificateSource = certificateSource;
        _brokerConfiguration = brokerConfiguration;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<IssuedTunnelConnectionPlan> IssueAsync(
        ValidatedOidcSession oidcSession,
        Guid applicationId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(oidcSession);
        if (applicationId == Guid.Empty)
        {
            throw new ClientCommandDeniedException(
                "application_selection_invalid");
        }

        if (oidcSession.ExpiresAt <= _timeProvider.GetUtcNow())
        {
            throw new ClientCommandDeniedException("authentication_expired");
        }

        var brokerSession =
            await _sessionBridge.CreateCurrentServerSessionAsync(
                oidcSession,
                cancellationToken).ConfigureAwait(false);
        MachineCertificateHttpTransport? transport = null;
        TunnelBrokerClient? broker = null;
        try
        {
            transport = await MachineCertificateHttpTransport.CreateAsync(
                _deviceId,
                _certificateSource,
                _brokerConfiguration.TlsPolicy,
                _timeProvider,
                cancellationToken).ConfigureAwait(false);
            broker = new TunnelBrokerClient(
                _brokerConfiguration,
                transport,
                _timeProvider);
            transport = null;
            var discovery = await broker.DiscoverEndpointsAsync(
                brokerSession,
                cancellationToken).ConfigureAwait(false);
            var gateways = SelectCommissionedEndpoints(discovery)
                .Take(MaximumGatewayAttempts)
                .ToArray();
            return await IssueFromCommissionedGatewaysAsync(
                broker,
                brokerSession,
                gateways,
                applicationId,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            broker?.Dispose();
            transport?.Dispose();
        }
    }

    internal async Task<IssuedTunnelConnectionPlan>
        IssueFromCommissionedGatewaysAsync(
            TunnelBrokerClient broker,
            BrokerSessionCredential brokerSession,
            IReadOnlyList<TunnelGatewayEndpoint> gateways,
            Guid applicationId,
            CancellationToken cancellationToken)
    {
        if (applicationId == Guid.Empty ||
            gateways.Count is < 1 or > MaximumGatewayAttempts)
        {
            throw new TunnelBrokerException(
                "tunnel_endpoint_not_available",
                "No bounded commissioned gateway selection is available.");
        }

        for (var index = 0; index < gateways.Count; index++)
        {
            var gateway = gateways[index];
            var request = new TunnelAssertionRequest(
                applicationId,
                Guid.NewGuid(),
                TunnelClientNonce.Create(),
                gateway.GatewayId);
            try
            {
                using var assertion = await broker.IssueAssertionAsync(
                    request,
                    brokerSession,
                    cancellationToken).ConfigureAwait(false);
                var policyGeneration = assertion.PolicyGeneration;
                if (policyGeneration != _networkPolicy.PolicyGeneration)
                {
                    throw new TunnelBrokerException(
                        "tunnel_broker_policy_generation_mismatch",
                        "The tunnel broker assertion policy generation does not match the locally applied WFP policy.");
                }

                if (!assertion.ProtectedNetworks.SequenceEqual(
                        _networkPolicy.ProtectedNetworks,
                        StringComparer.Ordinal) ||
                    !assertion.ProtectedDnsServers.SequenceEqual(
                        _networkPolicy.ProtectedDnsServers,
                        StringComparer.Ordinal))
                {
                    throw new TunnelBrokerException(
                        "tunnel_broker_protected_infrastructure_mismatch",
                        "The tunnel broker protected network or resolver does not match the locally commissioned fail-closed policy.");
                }

                var expiresAt = assertion.ExpiresAt;
                var redemption = assertion.ConsumeOnce();
                try
                {
                    var plan = new TunnelConnectionPlan(
                        redemption.BindForTunnelDriver(),
                        gateway,
                        _securityProfileId,
                        gateway.Protocol == TunnelTransportProtocol.Ikev2
                            ? gateway.Address
                            : gateway.GatewayId);
                    return new IssuedTunnelConnectionPlan(
                        redemption,
                        plan,
                        policyGeneration,
                        expiresAt);
                }
                catch
                {
                    redemption.Dispose();
                    throw;
                }
            }
            catch (TunnelBrokerException exception) when (
                exception.SafeCode == "tunnel_broker_http_503" &&
                index + 1 < gateways.Count)
            {
                // The selected gateway may have drained or lost its lease
                // after discovery. Try the next health-ordered, commissioned
                // tuple with a new instance ID, nonce, and assertion; never
                // reuse a gateway-bound assertion.
            }
        }

        throw new TunnelBrokerException(
            "tunnel_endpoint_not_available",
            "No commissioned tunnel endpoint accepted a fresh assertion.");
    }

    internal TunnelGatewayEndpoint SelectCommissionedEndpoint(
        TunnelGatewayEndpointDiscovery discovery) =>
        SelectCommissionedEndpoints(discovery)[0];

    internal IReadOnlyList<TunnelGatewayEndpoint> SelectCommissionedEndpoints(
        TunnelGatewayEndpointDiscovery discovery)
    {
        if (discovery.DeviceId != _deviceId)
        {
            throw new SecurityException(
                "Tunnel endpoint discovery belongs to a different device.");
        }

        var commissioned = discovery.Items
            .Where(candidate =>
                candidate.PolicyGeneration ==
                    _networkPolicy.PolicyGeneration &&
                _networkPolicy.TunnelGatewayEndpoints.Contains(
                    candidate.Endpoint))
            .Select(candidate => candidate.Endpoint)
            .ToArray();
        if (commissioned.Length > 0)
        {
            return commissioned;
        }

        throw new TunnelBrokerException(
            "tunnel_endpoint_not_commissioned",
            "No currently healthy endpoint exactly matches the applied WFP policy.");
    }
}

internal interface IServiceTunnelController
{
    ClientConnectionState State { get; }

    long CaptureSafetyEpoch();

    NegotiatedTunnelEvidence? CurrentEvidence => null;

    Guid? ActiveApplicationId =>
        State == ClientConnectionState.Connected &&
        CurrentEvidence is { ApplicationId: var applicationId } &&
        applicationId != Guid.Empty
            ? applicationId
            : null;

    Task ConnectAsync(
        ValidatedOidcSession session,
        Guid applicationId,
        CancellationToken cancellationToken) =>
        ConnectAsync(
            session,
            applicationId,
            CaptureSafetyEpoch(),
            cancellationToken);

    Task ConnectAsync(
        ValidatedOidcSession session,
        Guid applicationId,
        long expectedSafetyEpoch,
        CancellationToken cancellationToken);

    Task DisconnectAsync(CancellationToken cancellationToken);
}

internal sealed record TunnelRecoveryCandidate(
    ValidatedOidcSession UserSession,
    Guid ApplicationId,
    Guid FailedTunnelInstanceId,
    long ConnectionGeneration,
    CancellationToken RecoveryCancellation = default);

internal interface ITunnelUnexpectedExitSource
{
    event Action? UnexpectedExit;
}

internal interface IServiceTunnelRecoveryController
{
    event Action? UnexpectedExit;

    bool TryGetRecoveryCandidate(out TunnelRecoveryCandidate? candidate);

    bool IsRecoveryCandidateCurrent(TunnelRecoveryCandidate candidate);

    Task<NegotiatedTunnelEvidence> RecoverAsync(
        TunnelRecoveryCandidate candidate,
        CancellationToken cancellationToken);

    bool CompleteRecovery(
        TunnelRecoveryCandidate candidate,
        NegotiatedTunnelEvidence evidence);

    void InvalidateRecovery();

    void MarkRecoveryExhausted(TunnelRecoveryCandidate candidate);
}

internal sealed class ConfiguredTunnelController :
    IServiceTunnelController,
    IServiceTunnelRecoveryController,
    IDisposable
{
    private readonly FailClosedNetworkPolicy _networkPolicy;
    private readonly ITunnelConnectionPlanSource _planSource;
    private readonly TunnelCoordinator _coordinator;
    private readonly WfpProtectionReconciler _protection;
    private readonly TimeProvider _timeProvider;
    private readonly ITunnelUnexpectedExitSource? _tunnelExitSource;
    private readonly SemaphoreSlim _transitionLock = new(1, 1);
    private readonly object _recoveryLock = new();
    private readonly HashSet<Guid> _recoveryTunnelInstanceIds = [];
    private TunnelRecoveryCandidate? _recoveryCandidate;
    private NegotiatedTunnelEvidence? _pendingRecoveryEvidence;
    private CancellationTokenSource? _recoveryCancellation;
    private CancellationTokenSource? _connectionAttemptCancellation;
    private ClientConnectionState? _recoveryState;
    private long _connectionGeneration;
    private long _safetyEpoch;
    private bool _activationInProgress;
    private bool _activationInvalidated;
    private bool _tunnelExitedDuringActivation;
    private bool _disposed;

    public ConfiguredTunnelController(
        FailClosedNetworkPolicy networkPolicy,
        ITunnelConnectionPlanSource planSource,
        TunnelCoordinator coordinator,
        WfpProtectionReconciler protection,
        TimeProvider? timeProvider = null,
        ITunnelUnexpectedExitSource? tunnelExitSource = null)
    {
        _networkPolicy = networkPolicy;
        _planSource = planSource;
        _coordinator = coordinator;
        _protection = protection;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _tunnelExitSource = tunnelExitSource;
        if (_tunnelExitSource is not null)
        {
            _tunnelExitSource.UnexpectedExit += OnUnexpectedTunnelExit;
        }
    }

    public event Action? UnexpectedExit;

    public ClientConnectionState State
    {
        get
        {
            lock (_recoveryLock)
            {
                return _recoveryState ?? _coordinator.State;
            }
        }
    }

    public NegotiatedTunnelEvidence? CurrentEvidence
    {
        get
        {
            lock (_recoveryLock)
            {
                return _recoveryState is null
                    ? _coordinator.CurrentEvidence
                    : null;
            }
        }
    }

    public Guid? ActiveApplicationId =>
        State == ClientConnectionState.Connected &&
        CurrentEvidence is { ApplicationId: var applicationId } &&
        applicationId != Guid.Empty
            ? applicationId
            : null;

    public long CaptureSafetyEpoch()
    {
        lock (_recoveryLock)
        {
            return _safetyEpoch;
        }
    }

    public Task ConnectAsync(
        ValidatedOidcSession session,
        Guid applicationId,
        CancellationToken cancellationToken) =>
        ConnectAsync(
            session,
            applicationId,
            CaptureSafetyEpoch(),
            cancellationToken);

    public async Task ConnectAsync(
        ValidatedOidcSession session,
        Guid applicationId,
        long expectedSafetyEpoch,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(session);
        if (applicationId == Guid.Empty)
        {
            throw new SecurityException(
                "A protected application UUID is required for tunnel connection.");
        }

        await _transitionLock.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        CancellationTokenSource? connectionAttemptCancellation = null;
        try
        {
            connectionAttemptCancellation = RegisterConnectionAttempt(
                expectedSafetyEpoch,
                out var controllerCancellation);
            using var attemptCancellation =
                CancellationTokenSource.CreateLinkedTokenSource(
                    cancellationToken,
                    controllerCancellation);
            var attemptToken = attemptCancellation.Token;
            await _protection.EnsureActiveAsync(attemptToken)
                .ConfigureAwait(false);

            bool recoveryPending;
            lock (_recoveryLock)
            {
                RequireCurrentConnectionAttemptLocked(
                    expectedSafetyEpoch,
                    connectionAttemptCancellation,
                    attemptToken);
                recoveryPending = _recoveryState is not null;
            }

            if (_coordinator.State == ClientConnectionState.Connected)
            {
                var activeApplicationId = _coordinator.CurrentEvidence?
                    .ApplicationId;
                if (activeApplicationId is null ||
                    activeApplicationId == Guid.Empty)
                {
                    await _coordinator.DisconnectAsync(CancellationToken.None)
                        .ConfigureAwait(false);
                    throw new SecurityException(
                        "The active tunnel does not have a verified application binding.");
                }

                if (!recoveryPending && activeApplicationId == applicationId)
                {
                    lock (_recoveryLock)
                    {
                        RequireCurrentConnectionAttemptLocked(
                            expectedSafetyEpoch,
                            connectionAttemptCancellation,
                            attemptToken);
                    }
                    return;
                }

                await _coordinator.DisconnectAsync(attemptToken)
                    .ConfigureAwait(false);
            }

            var supersededRecovery = PrepareFreshConnectionAttempt(
                expectedSafetyEpoch,
                connectionAttemptCancellation,
                attemptToken);
            CancelAndDispose(supersededRecovery);

            var evidence = await IssueAndConnectFreshAsync(
                    session,
                    applicationId,
                    recoveryCandidate: null,
                    connectionSafetyEpoch: expectedSafetyEpoch,
                    connectionAttemptCancellation:
                        connectionAttemptCancellation,
                    cancellationToken: attemptToken)
                .ConfigureAwait(false);
            if (!TryPublishConnectedContext(
                    session,
                    evidence,
                    expectedSafetyEpoch,
                    connectionAttemptCancellation,
                    attemptToken))
            {
                await _coordinator.DisconnectAsync(CancellationToken.None)
                    .ConfigureAwait(false);
                throw new SecurityException(
                    "The tunnel helper exited before activation completed.");
            }
        }
        finally
        {
            if (connectionAttemptCancellation is not null)
            {
                EndConnectionAttempt(connectionAttemptCancellation);
            }

            _transitionLock.Release();
        }
    }

    public async Task<NegotiatedTunnelEvidence> RecoverAsync(
        TunnelRecoveryCandidate candidate,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(candidate);
        using var attemptCancellation =
            CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                candidate.RecoveryCancellation);
        var attemptToken = attemptCancellation.Token;
        await _transitionLock.WaitAsync(attemptToken)
            .ConfigureAwait(false);
        try
        {
            RequireCurrentRecoveryCandidate(candidate);
            if (_coordinator.State == ClientConnectionState.Connected)
            {
                await _coordinator.DisconnectAsync(attemptToken)
                    .ConfigureAwait(false);
            }

            RequireCurrentRecoveryCandidate(candidate);
            var evidence = await IssueAndConnectFreshAsync(
                    candidate.UserSession,
                    candidate.ApplicationId,
                    candidate,
                    connectionSafetyEpoch: null,
                    connectionAttemptCancellation: null,
                    cancellationToken: attemptToken)
                .ConfigureAwait(false);
            if (evidence.TunnelInstanceId ==
                    candidate.FailedTunnelInstanceId ||
                evidence.ApplicationId != candidate.ApplicationId)
            {
                await _coordinator.DisconnectAsync(CancellationToken.None)
                    .ConfigureAwait(false);
                throw new SecurityException(
                    "Automatic tunnel recovery did not establish a fresh application binding.");
            }

            if (!TryStageRecoveryEvidence(
                    candidate,
                    evidence,
                    attemptToken))
            {
                await _coordinator.DisconnectAsync(CancellationToken.None)
                    .ConfigureAwait(false);
                throw new SecurityException(
                    "The recovered tunnel helper exited before activation completed.");
            }
            return evidence;
        }
        finally
        {
            _transitionLock.Release();
        }
    }

    public bool CompleteRecovery(
        TunnelRecoveryCandidate candidate,
        NegotiatedTunnelEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(evidence);
        lock (_recoveryLock)
        {
            if (!RecoveryCandidateMatchesLocked(candidate) ||
                _recoveryState !=
                    ClientConnectionState.RecoveringProtected ||
                candidate.RecoveryCancellation.IsCancellationRequested ||
                _activationInvalidated ||
                _tunnelExitedDuringActivation ||
                _pendingRecoveryEvidence is null ||
                !ReferenceEquals(_pendingRecoveryEvidence, evidence) ||
                _coordinator.State != ClientConnectionState.Connected ||
                !ReferenceEquals(_coordinator.CurrentEvidence, evidence))
            {
                return false;
            }

            PublishConnectedContextLocked(
                candidate.UserSession,
                evidence);
            return true;
        }
    }

    public void InvalidateRecovery()
    {
        CancellationTokenSource? recoveryCancellation;
        CancellationTokenSource? connectionAttemptCancellation;
        lock (_recoveryLock)
        {
            _safetyEpoch++;
            _connectionGeneration++;
            _recoveryCandidate = null;
            _pendingRecoveryEvidence = null;
            _recoveryState =
                ClientConnectionState.DisconnectedProtected;
            _recoveryTunnelInstanceIds.Clear();
            _activationInvalidated = true;
            _tunnelExitedDuringActivation = false;
            recoveryCancellation = _recoveryCancellation;
            _recoveryCancellation = null;
            connectionAttemptCancellation =
                _connectionAttemptCancellation;
            _connectionAttemptCancellation = null;
        }

        CancelAndDispose(recoveryCancellation);
        CancelAndDispose(connectionAttemptCancellation);
    }

    public bool TryGetRecoveryCandidate(
        out TunnelRecoveryCandidate? candidate)
    {
        lock (_recoveryLock)
        {
            candidate = _recoveryState ==
                    ClientConnectionState.RecoveringProtected
                ? _recoveryCandidate
                : null;
            return candidate is not null;
        }
    }

    public bool IsRecoveryCandidateCurrent(TunnelRecoveryCandidate candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        lock (_recoveryLock)
        {
            return RecoveryCandidateMatchesLocked(candidate) &&
                   _recoveryState ==
                       ClientConnectionState.RecoveringProtected;
        }
    }

    public void MarkRecoveryExhausted(TunnelRecoveryCandidate candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        lock (_recoveryLock)
        {
            if (RecoveryCandidateMatchesLocked(candidate) &&
                _recoveryState ==
                    ClientConnectionState.RecoveringProtected)
            {
                _recoveryState =
                    ClientConnectionState.RecoveryExhaustedProtected;
            }
        }
    }

    private CancellationTokenSource RegisterConnectionAttempt(
        long safetyEpoch,
        out CancellationToken controllerCancellation)
    {
        lock (_recoveryLock)
        {
            if (_safetyEpoch != safetyEpoch)
            {
                throw new SecurityException(
                    "The tunnel connection request was invalidated by a safety transition.");
            }

            if (_connectionAttemptCancellation is not null)
            {
                throw new InvalidOperationException(
                    "A tunnel connection attempt is already active.");
            }

            var cancellation = new CancellationTokenSource();
            controllerCancellation = cancellation.Token;
            _connectionAttemptCancellation = cancellation;
            _activationInvalidated = false;
            _tunnelExitedDuringActivation = false;
            return cancellation;
        }
    }

    private CancellationTokenSource? PrepareFreshConnectionAttempt(
        long safetyEpoch,
        CancellationTokenSource connectionAttemptCancellation,
        CancellationToken cancellationToken)
    {
        lock (_recoveryLock)
        {
            RequireCurrentConnectionAttemptLocked(
                safetyEpoch,
                connectionAttemptCancellation,
                cancellationToken);
            _connectionGeneration++;
            _recoveryCandidate = null;
            _pendingRecoveryEvidence = null;
            _recoveryState = null;
            _recoveryTunnelInstanceIds.Clear();
            _activationInProgress = false;
            _activationInvalidated = false;
            _tunnelExitedDuringActivation = false;
            var recoveryCancellation = _recoveryCancellation;
            _recoveryCancellation = null;
            return recoveryCancellation;
        }
    }

    private void RequireCurrentConnectionAttemptLocked(
        long safetyEpoch,
        CancellationTokenSource connectionAttemptCancellation,
        CancellationToken cancellationToken)
    {
        if (!ConnectionAttemptIsCurrentLocked(
                safetyEpoch,
                connectionAttemptCancellation,
                cancellationToken))
        {
            throw new SecurityException(
                "The tunnel connection request was invalidated by a safety transition.");
        }
    }

    private bool ConnectionAttemptIsCurrentLocked(
        long safetyEpoch,
        CancellationTokenSource connectionAttemptCancellation,
        CancellationToken cancellationToken) =>
        _safetyEpoch == safetyEpoch &&
        ReferenceEquals(
            _connectionAttemptCancellation,
            connectionAttemptCancellation) &&
        !cancellationToken.IsCancellationRequested &&
        !_activationInvalidated;

    private void EndConnectionAttempt(
        CancellationTokenSource connectionAttemptCancellation)
    {
        var ownsCancellation = false;
        lock (_recoveryLock)
        {
            if (ReferenceEquals(
                    _connectionAttemptCancellation,
                    connectionAttemptCancellation))
            {
                _connectionAttemptCancellation = null;
                ownsCancellation = true;
            }
        }

        if (ownsCancellation)
        {
            connectionAttemptCancellation.Dispose();
        }
    }

    private static void CancelAndDispose(
        CancellationTokenSource? cancellation)
    {
        if (cancellation is null)
        {
            return;
        }

        try
        {
            cancellation.Cancel();
        }
        catch (AggregateException)
        {
            // Safety state was already hidden under the controller lock.
            // A cancellation callback cannot restore the connection attempt.
        }
        finally
        {
            cancellation.Dispose();
        }
    }

    private async Task<NegotiatedTunnelEvidence> IssueAndConnectFreshAsync(
        ValidatedOidcSession session,
        Guid applicationId,
        TunnelRecoveryCandidate? recoveryCandidate,
        long? connectionSafetyEpoch,
        CancellationTokenSource? connectionAttemptCancellation,
        CancellationToken cancellationToken)
    {
        using var issued = await _planSource.IssueAsync(
            session,
            applicationId,
            cancellationToken).ConfigureAwait(false);
        if (issued.ConnectionPlan.ApplicationId != applicationId ||
            issued.PolicyGeneration != _networkPolicy.PolicyGeneration)
        {
            throw new SecurityException(
                "The tunnel assertion does not match the locally applied policy generation.");
        }

        if (issued.ExpiresAt <= _timeProvider.GetUtcNow())
        {
            throw new SecurityException(
                "The tunnel assertion expired before the tunnel driver could consume it.");
        }

        if (recoveryCandidate is not null)
        {
            lock (_recoveryLock)
            {
                if (!RecoveryCandidateMatchesLocked(recoveryCandidate) ||
                    !_recoveryTunnelInstanceIds.Add(
                        issued.ConnectionPlan.TunnelInstanceId))
                {
                    throw new SecurityException(
                        "Automatic tunnel recovery received a stale or reused tunnel instance.");
                }
            }
        }

        await _protection.EnsureActiveAsync(cancellationToken)
            .ConfigureAwait(false);
        lock (_recoveryLock)
        {
            if (recoveryCandidate is not null)
            {
                if (!RecoveryCandidateMatchesLocked(recoveryCandidate) ||
                    _recoveryState !=
                        ClientConnectionState.RecoveringProtected ||
                    recoveryCandidate.RecoveryCancellation
                        .IsCancellationRequested ||
                    cancellationToken.IsCancellationRequested ||
                    _activationInvalidated)
                {
                    throw new SecurityException(
                        "The automatic tunnel recovery request was invalidated before activation.");
                }
            }
            else
            {
                RequireCurrentConnectionAttemptLocked(
                    connectionSafetyEpoch ??
                        throw new InvalidOperationException(
                            "A connection safety epoch is required."),
                    connectionAttemptCancellation ??
                        throw new InvalidOperationException(
                            "A connection cancellation source is required."),
                    cancellationToken);
            }

            _activationInProgress = true;
            _tunnelExitedDuringActivation = false;
            _pendingRecoveryEvidence = null;
        }

        try
        {
            await _coordinator.ConnectAsync(
                _networkPolicy,
                issued.ConnectionPlan,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            lock (_recoveryLock)
            {
                _activationInProgress = false;
                _tunnelExitedDuringActivation = false;
                _pendingRecoveryEvidence = null;
            }

            throw;
        }

        return _coordinator.CurrentEvidence ??
            throw new SecurityException(
                "The tunnel coordinator did not publish verified connection evidence.");
    }

    public async Task DisconnectAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        InvalidateRecovery();
        await _transitionLock.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        try
        {
            try
            {
                await _coordinator.DisconnectAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                lock (_recoveryLock)
                {
                    ClearRecoveryContextLocked();
                }
            }
        }
        finally
        {
            _transitionLock.Release();
        }
    }

    private void OnUnexpectedTunnelExit()
    {
        Action? handler;
        lock (_recoveryLock)
        {
            if (_disposed)
            {
                return;
            }

            if (_activationInProgress)
            {
                _tunnelExitedDuringActivation = true;
                return;
            }

            if (_recoveryState ==
                    ClientConnectionState.RecoveringProtected &&
                _pendingRecoveryEvidence is not null)
            {
                _pendingRecoveryEvidence = null;
                _tunnelExitedDuringActivation = true;
                return;
            }

            if (
                _recoveryState is not null ||
                _recoveryCandidate is null ||
                _coordinator.State != ClientConnectionState.Connected ||
                _coordinator.CurrentEvidence is not
                    { TunnelInstanceId: var tunnelInstanceId } ||
                tunnelInstanceId !=
                    _recoveryCandidate.FailedTunnelInstanceId)
            {
                return;
            }

            _recoveryState = ClientConnectionState.RecoveringProtected;
            _recoveryCancellation?.Dispose();
            _recoveryCancellation = new CancellationTokenSource();
            _recoveryCandidate = _recoveryCandidate with
            {
                RecoveryCancellation = _recoveryCancellation.Token,
            };
            _pendingRecoveryEvidence = null;
            _activationInvalidated = false;
            _recoveryTunnelInstanceIds.Clear();
            _recoveryTunnelInstanceIds.Add(tunnelInstanceId);
            handler = UnexpectedExit;
        }

        handler?.Invoke();
    }

    private bool TryPublishConnectedContext(
        ValidatedOidcSession session,
        NegotiatedTunnelEvidence evidence,
        long safetyEpoch,
        CancellationTokenSource connectionAttemptCancellation,
        CancellationToken cancellationToken)
    {
        lock (_recoveryLock)
        {
            _activationInProgress = false;
            if (!ConnectionAttemptIsCurrentLocked(
                    safetyEpoch,
                    connectionAttemptCancellation,
                    cancellationToken) ||
                _tunnelExitedDuringActivation)
            {
                _tunnelExitedDuringActivation = false;
                return false;
            }

            PublishConnectedContextLocked(session, evidence);
            return true;
        }
    }

    private bool TryStageRecoveryEvidence(
        TunnelRecoveryCandidate candidate,
        NegotiatedTunnelEvidence evidence,
        CancellationToken cancellationToken)
    {
        lock (_recoveryLock)
        {
            _activationInProgress = false;
            if (cancellationToken.IsCancellationRequested ||
                _activationInvalidated ||
                _tunnelExitedDuringActivation ||
                !RecoveryCandidateMatchesLocked(candidate) ||
                _recoveryState !=
                    ClientConnectionState.RecoveringProtected)
            {
                _tunnelExitedDuringActivation = false;
                _pendingRecoveryEvidence = null;
                return false;
            }

            _pendingRecoveryEvidence = evidence;
            return true;
        }
    }

    private void PublishConnectedContextLocked(
        ValidatedOidcSession session,
        NegotiatedTunnelEvidence evidence)
    {
        _connectionGeneration++;
        _recoveryCandidate = new TunnelRecoveryCandidate(
            session,
            evidence.ApplicationId,
            evidence.TunnelInstanceId,
            _connectionGeneration);
        _pendingRecoveryEvidence = null;
        _recoveryState = null;
        _recoveryTunnelInstanceIds.Clear();
        _activationInvalidated = false;
        _tunnelExitedDuringActivation = false;
        _recoveryCancellation?.Dispose();
        _recoveryCancellation = null;
    }

    private void RequireCurrentRecoveryCandidate(
        TunnelRecoveryCandidate candidate)
    {
        lock (_recoveryLock)
        {
            if (!RecoveryCandidateMatchesLocked(candidate) ||
                _recoveryState !=
                    ClientConnectionState.RecoveringProtected)
            {
                throw new InvalidOperationException(
                    "The automatic tunnel recovery request is no longer current.");
            }
        }
    }

    private bool RecoveryCandidateMatchesLocked(
        TunnelRecoveryCandidate candidate) =>
        _recoveryCandidate is not null &&
        _recoveryCandidate.ConnectionGeneration ==
            candidate.ConnectionGeneration &&
        _recoveryCandidate.ApplicationId == candidate.ApplicationId &&
        _recoveryCandidate.FailedTunnelInstanceId ==
            candidate.FailedTunnelInstanceId &&
        ReferenceEquals(
            _recoveryCandidate.UserSession,
            candidate.UserSession);

    private void ClearRecoveryContextLocked()
    {
        _connectionGeneration++;
        _recoveryCandidate = null;
        _pendingRecoveryEvidence = null;
        _recoveryState = null;
        _recoveryTunnelInstanceIds.Clear();
        _activationInProgress = false;
        _activationInvalidated = false;
        _tunnelExitedDuringActivation = false;
        _recoveryCancellation?.Dispose();
        _recoveryCancellation = null;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        InvalidateRecovery();
        _disposed = true;
        if (_tunnelExitSource is not null)
        {
            _tunnelExitSource.UnexpectedExit -= OnUnexpectedTunnelExit;
        }

        _transitionLock.Dispose();
        GC.SuppressFinalize(this);
    }
}

internal sealed record Ikev2IpsecDriverConfiguration(
    string SecurityProfileId,
    int StartupTimeoutSeconds = 30)
{
    private const string DefaultExecutablePath =
        @"C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe";

    private static readonly Regex SecurityProfilePattern =
        new(
            "^ikev2-[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private const string RequiredProfileName =
        "Secure Transmission Classical IKEv2";

    public string ExecutablePath { get; init; } = DefaultExecutablePath;
    public IReadOnlyList<string> ProtectedNetworks { get; init; } =
        ["10.40.0.0/16"];
    public string ProfileName { get; init; } = RequiredProfileName;
    public ushort AdmissionPort { get; init; } = 9445;
    public string AdmissionServerTrustAnchorSha256 { get; init; } = "";

    public void Validate()
    {
        if (!SecurityProfilePattern.IsMatch(SecurityProfileId ?? string.Empty) ||
            !string.Equals(
                SecurityProfileId,
                "ikev2-classical-p384-aes256gcm-sha384-v1",
                StringComparison.Ordinal) ||
            ProtectedNetworks is null ||
            ProtectedNetworks.Count is < 1 or > 16 ||
            ProtectedNetworks.Any(string.IsNullOrWhiteSpace) ||
            !string.Equals(ProfileName, RequiredProfileName, StringComparison.Ordinal) ||
            AdmissionPort != 9445 ||
            !IsCanonicalSha256(AdmissionServerTrustAnchorSha256) ||
            !IsSafeLocalWindowsFile(ExecutablePath, ".exe") ||
            !string.Equals(
                Path.GetFileName(ExecutablePath),
                "SecureTransmission.IpsecClient.exe",
                StringComparison.OrdinalIgnoreCase) ||
            StartupTimeoutSeconds is < 1 or > 120)
        {
            throw new SecurityException(
                "The commissioned IKEv2/IPsec driver configuration is invalid.");
        }
    }

    public TimeSpan StartupTimeout => TimeSpan.FromSeconds(StartupTimeoutSeconds);

    public string FullExecutablePath => Path.GetFullPath(ExecutablePath);

    private static bool IsCanonicalSha256(string value) =>
        value is { Length: 64 } &&
        value.All(character =>
            character is >= '0' and <= '9' or >= 'A' and <= 'F') &&
        value.Any(character => character != '0');

    private static bool IsSafeLocalWindowsFile(string path, string extension)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path))
        {
            return false;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception exception) when (
            exception is ArgumentException or NotSupportedException or
                PathTooLongException)
        {
            return false;
        }

        var root = Path.GetPathRoot(fullPath);
        return !fullPath.StartsWith(@"\\", StringComparison.Ordinal) &&
               root is not null &&
               root.Length == 3 &&
               char.IsAsciiLetter(root[0]) &&
               root[1] == Path.VolumeSeparatorChar &&
               root[2] == Path.DirectorySeparatorChar &&
               !fullPath.AsSpan(2).Contains(Path.VolumeSeparatorChar) &&
               string.Equals(
                   Path.GetExtension(fullPath),
                   extension,
                   StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed record Ikev2IpsecConnectRequest(
    string ExecutablePath,
    string RemoteAddress,
    ushort IkePort,
    ushort NatTraversalPort,
    string SecurityProfileId,
    string ExpectedGatewayIdentity,
    Guid TunnelInstanceId,
    TimeSpan StartupTimeout,
    string CertificateThumbprintSha256 =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    string ProfileName = "Secure Transmission Classical IKEv2",
    IReadOnlyList<string>? ProtectedNetworks = null,
    ushort AdmissionPort = 9445,
    string AdmissionServerTrustAnchorSha256 = "",
    Guid DeviceId = default,
    string ClientNonce = "",
    string IkeIdentity = "");

internal sealed record Ikev2IpsecSessionEvidence(
    Guid TunnelInstanceId,
    TunnelGatewayEndpoint GatewayEndpoint,
    string SecurityProfileId,
    string AuthenticatedGatewayIdentity,
    uint InterfaceIndex = 42,
    string AssignedVirtualIp = "10.40.0.10",
    string NegotiatedProposal =
        "ike:aes256-sha384-prfsha384-ecp384;esp:aes256gcm16-ecp384",
    string PqcProfile = "classical",
    string AuthenticatedClientIkeIdentity = "",
    string AuthenticatedClientCertificateSha256 = "");

internal interface IIkev2IpsecSessionRunner
{
    event Action? UnexpectedExit;

    Task<Ikev2IpsecSessionEvidence> StartAsync(
        Ikev2IpsecConnectRequest request,
        ReadOnlyMemory<byte> tunnelAssertion,
        CancellationToken cancellationToken);

    Task StopAsync(CancellationToken cancellationToken);
}

internal sealed partial class Ikev2IpsecProcessRunner :
    IIkev2IpsecSessionRunner
{
    private const int MaximumEvidenceLineBytes = 8192;

    private static readonly string[] ForbiddenLaunchEnvironmentVariables =
    [
        "ALL_PROXY",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "OPENSSL_CONF",
        "OPENSSL_ENGINES",
        "OPENSSL_MODULES",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
    ];

    private Process? _process;
    private Ikev2IpsecConnectRequest? _activeRequest;

    public event Action? UnexpectedExit;

    public async Task<Ikev2IpsecSessionEvidence> StartAsync(
        Ikev2IpsecConnectRequest request,
        ReadOnlyMemory<byte> tunnelAssertion,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!OperatingSystem.IsWindows())
        {
            throw new SecurityException(
                "The commissioned IKEv2/IPsec process runner requires Windows.");
        }

        if (_process is not null)
        {
            throw new SecurityException(
                "An IKEv2/IPsec tunnel process is already active.");
        }

        using var startupTimeout =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        startupTimeout.CancelAfter(request.StartupTimeout);
        var process = new Process
        {
            StartInfo = BuildStartInfo(request),
            EnableRaisingEvents = true,
        };
        process.Exited += OnProcessExited;
        try
        {
            if (!process.Start())
            {
                throw new SecurityException(
                    "The commissioned IKEv2/IPsec client could not be started.");
            }

            _process = process;
            _activeRequest = request;
            await process.StandardInput.BaseStream.WriteAsync(
                    tunnelAssertion,
                    startupTimeout.Token)
                .ConfigureAwait(false);
            await process.StandardInput.BaseStream.FlushAsync(
                    startupTimeout.Token)
                .ConfigureAwait(false);
            process.StandardInput.Close();

            var evidenceLine = await process.StandardOutput
                .ReadLineAsync(startupTimeout.Token)
                .ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(evidenceLine) ||
                System.Text.Encoding.UTF8.GetByteCount(evidenceLine) >
                MaximumEvidenceLineBytes)
            {
                throw new SecurityException(
                    "The commissioned IKEv2/IPsec client did not return bounded session evidence.");
            }

            var evidence = ParseEvidence(
                System.Text.Encoding.UTF8.GetBytes(evidenceLine));
            if (process.HasExited)
            {
                throw new SecurityException(
                    "The commissioned IKEv2/IPsec client exited during startup.");
            }

            return evidence;
        }
        catch
        {
            await StopAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        var process = Interlocked.Exchange(ref _process, null);
        var request = Interlocked.Exchange(ref _activeRequest, null);
        if (process is null)
        {
            return;
        }

        try
        {
            if (request is not null)
            {
                await DisconnectNativeProfileAsync(
                        request,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        finally
        {
            process.Exited -= OnProcessExited;
            process.Dispose();
        }
    }

    private void OnProcessExited(object? sender, EventArgs args)
    {
        if (sender is Process process &&
            ReferenceEquals(Volatile.Read(ref _process), process))
        {
            UnexpectedExit?.Invoke();
        }
    }

    private static ProcessStartInfo BuildStartInfo(
        Ikev2IpsecConnectRequest request)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = request.ExecutablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(request.ExecutablePath),
        };
        RemoveForbiddenLaunchEnvironment(startInfo.Environment);
        startInfo.ArgumentList.Add("connect");
        startInfo.ArgumentList.Add("--address");
        startInfo.ArgumentList.Add(request.RemoteAddress);
        startInfo.ArgumentList.Add("--ike-port");
        startInfo.ArgumentList.Add(request.IkePort.ToString(
            System.Globalization.CultureInfo.InvariantCulture));
        startInfo.ArgumentList.Add("--nat-t-port");
        startInfo.ArgumentList.Add(request.NatTraversalPort.ToString(
            System.Globalization.CultureInfo.InvariantCulture));
        startInfo.ArgumentList.Add("--security-profile");
        startInfo.ArgumentList.Add(request.SecurityProfileId);
        startInfo.ArgumentList.Add("--expected-gateway");
        startInfo.ArgumentList.Add(request.ExpectedGatewayIdentity);
        startInfo.ArgumentList.Add("--tunnel-instance");
        startInfo.ArgumentList.Add(request.TunnelInstanceId.ToString("D"));
        startInfo.ArgumentList.Add("--certificate-thumbprint-sha256");
        startInfo.ArgumentList.Add(request.CertificateThumbprintSha256);
        startInfo.ArgumentList.Add("--profile-name");
        startInfo.ArgumentList.Add(request.ProfileName);
        startInfo.ArgumentList.Add("--admission-port");
        startInfo.ArgumentList.Add(request.AdmissionPort.ToString(
            System.Globalization.CultureInfo.InvariantCulture));
        startInfo.ArgumentList.Add("--admission-server-trust-anchor-sha256");
        startInfo.ArgumentList.Add(request.AdmissionServerTrustAnchorSha256);
        startInfo.ArgumentList.Add("--device-id");
        startInfo.ArgumentList.Add(request.DeviceId.ToString("D"));
        startInfo.ArgumentList.Add("--client-nonce");
        startInfo.ArgumentList.Add(request.ClientNonce);
        startInfo.ArgumentList.Add("--ike-identity");
        startInfo.ArgumentList.Add(request.IkeIdentity);
        foreach (var network in request.ProtectedNetworks ?? [])
        {
            startInfo.ArgumentList.Add("--route-prefix");
            startInfo.ArgumentList.Add(network);
        }
        startInfo.ArgumentList.Add("--assertion-stdin");
        startInfo.ArgumentList.Add("--evidence-json-stdout");
        return startInfo;
    }

    internal static ProcessStartInfo BuildStartInfoForTest(
        Ikev2IpsecConnectRequest request) =>
        BuildStartInfo(request);

    internal static Ikev2IpsecSessionEvidence ParseEvidenceForTest(
        byte[] encoded) =>
        ParseEvidence(encoded);

    private static Ikev2IpsecSessionEvidence ParseEvidence(byte[] encoded)
    {
        try
        {
            using var document = JsonDocument.Parse(
                encoded,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 8,
                });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new SecurityException(
                    "IKEv2/IPsec session evidence is invalid.");
            }

            RequireExactEvidenceProperties(root);
            var tunnelInstanceId = root.GetProperty("tunnel_instance_id").GetGuid();
            var gatewayId = RequiredEvidenceString(root, "gateway_id", 100);
            var address = RequiredEvidenceString(root, "address", 128);
            var protocol = RequiredEvidenceString(root, "protocol", 16);
            var securityProfileId =
                RequiredEvidenceString(root, "security_profile_id", 100);
            var gatewayIdentity =
                RequiredEvidenceString(
                    root,
                    "authenticated_gateway_identity",
                    100);
            var authenticatedClientIkeIdentity = RequiredEvidenceString(
                root,
                "authenticated_client_ike_identity",
                62);
            var authenticatedClientCertificateSha256 = RequiredEvidenceString(
                root,
                "authenticated_client_certificate_sha256",
                64);
            var assignedVirtualIp =
                RequiredEvidenceString(root, "assigned_virtual_ip", 45);
            var negotiatedProposal =
                RequiredEvidenceString(root, "negotiated_proposal", 256);
            var pqcProfile =
                RequiredEvidenceString(root, "pqc_profile", 32);
            var interfaceIndex = root.GetProperty("interface_index").GetUInt32();
            var port = root.GetProperty("port").GetInt32();
            if (tunnelInstanceId == Guid.Empty ||
                port != 500 ||
                interfaceIndex == 0 ||
                !string.Equals(protocol, "ikev2", StringComparison.Ordinal) ||
                !IPAddress.TryParse(address, out _) ||
                !IPAddress.TryParse(assignedVirtualIp, out _) ||
                !string.Equals(pqcProfile, "classical", StringComparison.Ordinal) ||
                !DeviceIkeIdentity.TryGetDeviceId(
                    authenticatedClientIkeIdentity,
                    out _) ||
                authenticatedClientCertificateSha256.Length != 64 ||
                authenticatedClientCertificateSha256.Any(
                    character => !char.IsAsciiHexDigit(character)))
            {
                throw new SecurityException(
                    "IKEv2/IPsec session evidence is invalid.");
            }

            return new Ikev2IpsecSessionEvidence(
                tunnelInstanceId,
                new TunnelGatewayEndpoint(
                    gatewayId,
                    address,
                    500,
                    TunnelTransportProtocol.Ikev2),
                securityProfileId,
                gatewayIdentity,
                interfaceIndex,
                assignedVirtualIp,
                negotiatedProposal,
                pqcProfile,
                authenticatedClientIkeIdentity,
                authenticatedClientCertificateSha256.ToUpperInvariant());
        }
        catch (Exception exception) when (
            exception is JsonException or FormatException or
                InvalidOperationException or OverflowException)
        {
            throw new SecurityException(
                "IKEv2/IPsec session evidence is invalid.",
                exception);
        }
    }

    private static void RequireExactEvidenceProperties(JsonElement root)
    {
        var expected = new HashSet<string>(StringComparer.Ordinal)
        {
            "address",
            "assigned_virtual_ip",
            "authenticated_gateway_identity",
            "authenticated_client_ike_identity",
            "authenticated_client_certificate_sha256",
            "gateway_id",
            "interface_index",
            "negotiated_proposal",
            "pqc_profile",
            "port",
            "protocol",
            "security_profile_id",
            "tunnel_instance_id",
        };
        foreach (var property in root.EnumerateObject())
        {
            if (!expected.Remove(property.Name))
            {
                throw new SecurityException(
                    "IKEv2/IPsec session evidence contains an unsupported field.");
            }
        }

        if (expected.Count != 0)
        {
            throw new SecurityException(
                "IKEv2/IPsec session evidence is missing required fields.");
        }
    }

    private static string RequiredEvidenceString(
        JsonElement root,
        string name,
        int maximumLength)
    {
        var value = root.GetProperty(name).GetString();
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > maximumLength ||
            value.Contains('\0', StringComparison.Ordinal))
        {
            throw new SecurityException(
                "IKEv2/IPsec session evidence is invalid.");
        }

        return value;
    }

    private static void RemoveForbiddenLaunchEnvironment(
        IDictionary<string, string?> environment)
    {
        foreach (var variable in ForbiddenLaunchEnvironmentVariables)
        {
            environment.Remove(variable);
        }
    }

    private static async Task DisconnectNativeProfileAsync(
        Ikev2IpsecConnectRequest request,
        CancellationToken cancellationToken)
    {
        using var timeout =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var disconnect = new Process
        {
            StartInfo = BuildDisconnectStartInfo(request),
            EnableRaisingEvents = true,
        };
        try
        {
            if (!disconnect.Start())
            {
                return;
            }

            await disconnect.WaitForExitAsync(timeout.Token)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is Win32Exception or InvalidOperationException or
                OperationCanceledException)
        {
            // The outer fail-closed WFP policy remains active. The caller
            // still terminates the helper process tree below.
        }
    }

    private static ProcessStartInfo BuildDisconnectStartInfo(
        Ikev2IpsecConnectRequest request)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = request.ExecutablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(request.ExecutablePath),
        };
        RemoveForbiddenLaunchEnvironment(startInfo.Environment);
        startInfo.ArgumentList.Add("disconnect");
        startInfo.ArgumentList.Add("--profile-name");
        startInfo.ArgumentList.Add(request.ProfileName);
        return startInfo;
    }
}

internal sealed class WindowsIkev2IpsecTunnelDriver :
    ITunnelDriver,
    ITunnelUnexpectedExitSource
{
    private const string ApprovedNegotiatedProposal =
        "ike:aes256-sha384-prfsha384-ecp384;esp:aes256gcm16-ecp384";
    private readonly Ikev2IpsecDriverConfiguration _configuration;
    private readonly IIkev2IpsecSessionRunner _runner;
    private readonly string _ikeIdentity;
    private readonly object _stateLock = new();
    private bool _connected;
    private bool _connecting;
    private bool _stopping;
    private bool _exitDuringConnect;
    private bool _unexpectedExitPublished;

    public WindowsIkev2IpsecTunnelDriver(
        Ikev2IpsecDriverConfiguration configuration,
        string ikeIdentity)
        : this(configuration, new Ikev2IpsecProcessRunner(), ikeIdentity)
    {
    }

    internal WindowsIkev2IpsecTunnelDriver(
        Ikev2IpsecDriverConfiguration configuration,
        IIkev2IpsecSessionRunner runner,
        string ikeIdentity)
    {
        _configuration = configuration ??
                         throw new ArgumentNullException(nameof(configuration));
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _runner.UnexpectedExit += OnUnexpectedRunnerExit;
        _ikeIdentity = ikeIdentity;
        _configuration.Validate();
        if (!DeviceIkeIdentity.TryGetDeviceId(
                _ikeIdentity,
                out _))
        {
            throw new SecurityException(
                "The commissioned IKE client identity is invalid.");
        }
    }

    public event Action? UnexpectedExit;

    public async Task<NegotiatedTunnelEvidence> ConnectAsync(
        TunnelConnectionPlan plan,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(plan);
        lock (_stateLock)
        {
            if (_connected || _connecting || _stopping)
            {
                throw new SecurityException(
                    "The IKEv2/IPsec tunnel is already connected or changing state.");
            }

            _connecting = true;
            _exitDuringConnect = false;
            _unexpectedExitPublished = false;
        }

        var runnerStarted = false;
        try
        {
            if (plan.GatewayEndpoint.Protocol != TunnelTransportProtocol.Ikev2 ||
                plan.GatewayEndpoint.Port != 500)
            {
                throw new SecurityException(
                    "The tunnel plan does not target the commissioned IKEv2/IPsec gateway tuple.");
            }

            if (!string.Equals(
                    plan.ApprovedSecurityProfileId,
                    _configuration.SecurityProfileId,
                    StringComparison.Ordinal))
            {
                throw new SecurityException(
                    "The tunnel plan does not match the commissioned IKEv2/IPsec security profile.");
            }

            if (!DeviceIkeIdentity.IsCanonicalForDevice(
                    _ikeIdentity,
                    plan.TunnelAssertion.DeviceId))
            {
                throw new SecurityException(
                    "The commissioned IKE identity belongs to another device.");
            }

            if (!plan.TunnelAssertion.ProtectedNetworks.SequenceEqual(
                    _configuration.ProtectedNetworks,
                    StringComparer.Ordinal))
            {
                throw new SecurityException(
                    "The signed tunnel traffic selectors do not match the commissioned IKEv2/IPsec protected networks.");
            }

            var request = new Ikev2IpsecConnectRequest(
                _configuration.FullExecutablePath,
                plan.GatewayEndpoint.Address,
                500,
                4500,
                plan.ApprovedSecurityProfileId,
                plan.ExpectedGatewayIdentity,
                plan.TunnelInstanceId,
                _configuration.StartupTimeout,
                plan.TunnelAssertion.CertificateThumbprintSha256,
                _configuration.ProfileName,
                plan.TunnelAssertion.ProtectedNetworks,
                _configuration.AdmissionPort,
                _configuration.AdmissionServerTrustAnchorSha256,
                plan.TunnelAssertion.DeviceId,
                plan.TunnelAssertion.ClientNonce,
                _ikeIdentity);
            var evidence = await _runner.StartAsync(
                request,
                plan.TunnelAssertion.Value,
                cancellationToken).ConfigureAwait(false);
            runnerStarted = true;
            if (evidence.TunnelInstanceId != plan.TunnelInstanceId ||
                evidence.GatewayEndpoint != plan.GatewayEndpoint ||
                !string.Equals(
                    evidence.SecurityProfileId,
                    plan.ApprovedSecurityProfileId,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    evidence.AuthenticatedGatewayIdentity,
                    plan.ExpectedGatewayIdentity,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    evidence.AuthenticatedClientIkeIdentity,
                    _ikeIdentity,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    evidence.AuthenticatedClientCertificateSha256,
                    request.CertificateThumbprintSha256,
                    StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(
                    evidence.NegotiatedProposal,
                    ApprovedNegotiatedProposal,
                    StringComparison.Ordinal) ||
                evidence.InterfaceIndex == 0)
            {
                throw new SecurityException(
                    "IKEv2/IPsec did not prove the exact commissioned tunnel identity.");
            }

            lock (_stateLock)
            {
                if (_exitDuringConnect)
                {
                    throw new SecurityException(
                        "The commissioned IKEv2/IPsec client exited before the connection became established.");
                }

                _connecting = false;
                _connected = true;
            }

            return new NegotiatedTunnelEvidence(
                evidence.TunnelInstanceId,
                plan.ApplicationId,
                evidence.GatewayEndpoint,
                evidence.SecurityProfileId,
                evidence.AuthenticatedGatewayIdentity,
                evidence.InterfaceIndex,
                PrimaryKeyExchange: "ECP-384",
                AdditionalKeyExchange: null,
                TrafficCipher: "AES-256-GCM",
                ApprovedProposalMatched: true,
                DowngradeRejectionRecorded: false);
        }
        catch
        {
            lock (_stateLock)
            {
                _connecting = false;
                _connected = false;
            }

            if (runnerStarted)
            {
                await _runner.StopAsync(CancellationToken.None)
                    .ConfigureAwait(false);
            }

            throw;
        }
    }

    public async Task DisconnectAsync(CancellationToken cancellationToken)
    {
        lock (_stateLock)
        {
            if (!_connected && !_connecting)
            {
                return;
            }

            _stopping = true;
            _connected = false;
            _connecting = false;
        }

        try
        {
            await _runner.StopAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            lock (_stateLock)
            {
                _stopping = false;
                _exitDuringConnect = false;
                _unexpectedExitPublished = false;
            }
        }
    }

    private void OnUnexpectedRunnerExit()
    {
        Action? handler = null;
        lock (_stateLock)
        {
            if (_stopping)
            {
                return;
            }

            if (_connecting)
            {
                _exitDuringConnect = true;
                return;
            }

            if (_connected && !_unexpectedExitPublished)
            {
                _unexpectedExitPublished = true;
                handler = UnexpectedExit;
            }
        }

        handler?.Invoke();
    }
}


internal interface INetshCommandRunner
{
    Task RunAsync(
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken);
}

internal sealed class NetshCommandRunner : INetshCommandRunner
{
    public async Task RunAsync(
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        if (arguments.Count == 0 ||
            arguments.Any(string.IsNullOrWhiteSpace))
        {
            throw new SecurityException(
                "The protected DNS command arguments are invalid.");
        }

        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = Path.Combine(
                    Environment.SystemDirectory,
                    "netsh.exe"),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
            },
            EnableRaisingEvents = true,
        };
        foreach (var argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        try
        {
            if (!process.Start())
            {
                throw new SecurityException(
                    "The protected DNS command could not be started.");
            }

            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Win32Exception exception)
        {
            throw new SecurityException(
                "The protected DNS command failed to start.",
                exception);
        }

        if (process.ExitCode != 0)
        {
            throw new SecurityException(
                "The protected DNS command was rejected by Windows.");
        }
    }
}

internal sealed record WindowsProtectedDnsConfiguration(
    string InterfaceAlias,
    IReadOnlyList<string> ProtectedDnsServers)
{
    private const int MaximumServersPerFamily = 8;

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(InterfaceAlias) ||
            InterfaceAlias.Length > 128 ||
            InterfaceAlias.Any(character =>
                char.IsControl(character) ||
                character is '"' or '\'' or '`' or '\r' or '\n'))
        {
            throw new SecurityException(
                "The commissioned protected DNS interface is invalid.");
        }

        ArgumentNullException.ThrowIfNull(ProtectedDnsServers);
        if (ProtectedDnsServers.Count is < 1 or > MaximumServersPerFamily)
        {
            throw new SecurityException(
                "The commissioned protected DNS server list is invalid.");
        }

        var unique = new HashSet<IPAddress>();
        foreach (var server in ProtectedDnsServers)
        {
            if (!IPAddress.TryParse(server, out var address) ||
                !IsUsableUnicast(address) ||
                !unique.Add(address))
            {
                throw new SecurityException(
                    "The commissioned protected DNS server list is invalid.");
            }
        }
    }

    public IReadOnlyList<IPAddress> ParsedServers
    {
        get
        {
            Validate();
            return ProtectedDnsServers
                .Select(IPAddress.Parse)
                .ToArray();
        }
    }

    private static bool IsUsableUnicast(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) ||
            address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) ||
            address.Equals(IPAddress.None))
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        return address.AddressFamily switch
        {
            System.Net.Sockets.AddressFamily.InterNetwork =>
                bytes[0] is < 224 or > 239,
            System.Net.Sockets.AddressFamily.InterNetworkV6 =>
                !address.IsIPv6Multicast &&
                !address.IsIPv6LinkLocal &&
                !address.IsIPv6SiteLocal,
            _ => false,
        };
    }
}

internal sealed class WindowsProtectedDnsController : IProtectedDnsController
{
    private readonly WindowsProtectedDnsConfiguration _configuration;
    private readonly INetshCommandRunner _runner;
    private readonly ProtectedDnsRuntimeState _runtimeState;

    public WindowsProtectedDnsController(
        WindowsProtectedDnsConfiguration configuration)
        : this(configuration, new NetshCommandRunner(), null)
    {
    }

    internal WindowsProtectedDnsController(
        WindowsProtectedDnsConfiguration configuration,
        INetshCommandRunner runner,
        ProtectedDnsRuntimeState? runtimeState = null)
    {
        _configuration = configuration ??
                         throw new ArgumentNullException(nameof(configuration));
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _runtimeState = runtimeState ?? new ProtectedDnsRuntimeState();
        _configuration.Validate();
    }

    public async Task EnableAsync(CancellationToken cancellationToken)
    {
        var appliedAny = false;
        try
        {
            foreach (var family in DnsFamilies(_configuration.ParsedServers))
            {
                await ApplyFamilyAsync(
                    family.Name,
                    family.Servers,
                    cancellationToken).ConfigureAwait(false);
                appliedAny = true;
            }

            _runtimeState.Publish(true);
        }
        catch
        {
            _runtimeState.Publish(false);
            if (appliedAny)
            {
                await BestEffortDisableAsync().ConfigureAwait(false);
            }

            throw;
        }
    }

    public Task DisableAsync(CancellationToken cancellationToken)
    {
        // Publish uncertainty before attempting the mutation. A failed clear
        // must not be reported as a verified protected-DNS state.
        _runtimeState.Publish(false);
        return ClearAllFamiliesAsync(cancellationToken);
    }

    private async Task ApplyFamilyAsync(
        string family,
        IReadOnlyList<IPAddress> servers,
        CancellationToken cancellationToken)
    {
        if (servers.Count == 0)
        {
            return;
        }

        await _runner.RunAsync(
            [
                "interface",
                family,
                "set",
                "dnsservers",
                $"name={_configuration.InterfaceAlias}",
                "static",
                servers[0].ToString(),
                "primary",
                "validate=no",
            ],
            cancellationToken).ConfigureAwait(false);

        for (var index = 1; index < servers.Count; index++)
        {
            await _runner.RunAsync(
                [
                    "interface",
                    family,
                    "add",
                    "dnsservers",
                    $"name={_configuration.InterfaceAlias}",
                    servers[index].ToString(),
                    $"index={index + 1}",
                    "validate=no",
                ],
                cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task ClearAllFamiliesAsync(CancellationToken cancellationToken)
    {
        Exception? firstFailure = null;
        foreach (var family in new[] { "ipv4", "ipv6" })
        {
            try
            {
                await ClearFamilyAsync(family, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception exception) when (
                exception is SecurityException or InvalidOperationException or
                    IOException or UnauthorizedAccessException)
            {
                firstFailure ??= exception;
            }
        }

        if (firstFailure is not null)
        {
            throw new SecurityException(
                "One or more protected DNS families could not be restored to DHCP.",
                firstFailure);
        }
    }

    private Task ClearFamilyAsync(
        string family,
        CancellationToken cancellationToken) =>
        _runner.RunAsync(
            [
                "interface",
                family,
                "set",
                "dnsservers",
                $"name={_configuration.InterfaceAlias}",
                "source=dhcp",
            ],
            cancellationToken);

    private async Task BestEffortDisableAsync()
    {
        try
        {
            await ClearAllFamiliesAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // WFP remains active; best-effort DNS cleanup must not mask the
            // original protected-DNS transition failure.
        }
    }

    private static IReadOnlyList<DnsFamily> DnsFamilies(
        IReadOnlyList<IPAddress> servers) =>
    [
        new(
            "ipv4",
            servers
                .Where(server =>
                    server.AddressFamily ==
                    System.Net.Sockets.AddressFamily.InterNetwork)
                .ToArray()),
        new(
            "ipv6",
            servers
                .Where(server =>
                    server.AddressFamily ==
                    System.Net.Sockets.AddressFamily.InterNetworkV6)
                .ToArray()),
    ];

    private sealed record DnsFamily(
        string Name,
        IReadOnlyList<IPAddress> Servers);
}

internal interface IApplicationCatalogSource
{
    Task<ApplicationCatalogV1> ListAsync(
        ValidatedOidcSession session,
        CancellationToken cancellationToken);
}

internal sealed class StaticApplicationCatalogSource : IApplicationCatalogSource
{
    private readonly IReadOnlyList<ApplicationCatalogItemV1> _items;

    public StaticApplicationCatalogSource(
        IReadOnlyList<ApplicationCatalogItemV1>? items = null)
    {
        _items = items ?? [];
    }

    public Task<ApplicationCatalogV1> ListAsync(
        ValidatedOidcSession session,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(
            new ApplicationCatalogV1(1, DateTimeOffset.UtcNow, _items));
    }
}

internal sealed class MutualTlsApplicationCatalogSource : IApplicationCatalogSource
{
    private readonly Guid _deviceId;
    private readonly IOidcBrokerSessionBridge _sessionBridge;
    private readonly IMachineTunnelCertificateSource _certificateSource;
    private readonly TunnelBrokerConfiguration _configuration;

    public MutualTlsApplicationCatalogSource(
        Guid deviceId,
        IOidcBrokerSessionBridge sessionBridge,
        IMachineTunnelCertificateSource certificateSource,
        TunnelBrokerConfiguration configuration)
    {
        if (deviceId == Guid.Empty)
        {
            throw new ArgumentException("A commissioned device ID is required.", nameof(deviceId));
        }

        _deviceId = deviceId;
        _sessionBridge = sessionBridge ??
                         throw new ArgumentNullException(nameof(sessionBridge));
        _certificateSource = certificateSource ??
                             throw new ArgumentNullException(nameof(certificateSource));
        _configuration = configuration ??
                         throw new ArgumentNullException(nameof(configuration));
        _configuration.Validate();
        _configuration.TlsPolicy.ValidateEndpoint(
            _configuration.ApplicationCatalogEndpoint,
            nameof(configuration));
    }

    public async Task<ApplicationCatalogV1> ListAsync(
        ValidatedOidcSession session,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        try
        {
            var serverSession = await _sessionBridge
                .CreateCurrentServerSessionAsync(session, cancellationToken)
                .ConfigureAwait(false);
            if (serverSession.Origin != _configuration.Origin)
            {
                throw new SecurityException(
                    "The application catalog session is bound to an unexpected origin.");
            }

            using var transport = await MachineCertificateHttpTransport.CreateAsync(
                    _deviceId,
                    _certificateSource,
                    _configuration.TlsPolicy,
                    TimeProvider.System,
                    cancellationToken)
                .ConfigureAwait(false);
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                _configuration.ApplicationCatalogEndpoint);
            request.Headers.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.TryAddWithoutValidation(
                "Cookie",
                $"st_session={serverSession.SessionCookie}");
            PinnedHttpClientFactory.RequireExactHttp2(request);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);
            timeout.CancelAfter(_configuration.RequestTimeout);
            using var response = await transport.SendAsync(request, timeout.Token)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new ClientCommandDeniedException(
                    $"application_catalog_http_{(int)response.StatusCode}");
            }

            if (!string.Equals(
                    response.Content.Headers.ContentType?.MediaType,
                    "application/json",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new ClientCommandDeniedException(
                    "application_catalog_content_type");
            }

            var bytes = await BoundedHttpContent.ReadAsync(
                    response.Content,
                    _configuration.MaximumResponseBytes,
                    "application_catalog",
                    timeout.Token)
                .ConfigureAwait(false);
            return ClientApplicationCatalogParser.Parse(bytes);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw new ClientCommandDeniedException("application_catalog_timeout");
        }
        catch (ClientCommandDeniedException)
        {
            throw;
        }
        catch (TunnelBrokerException exception)
        {
            throw new ClientCommandDeniedException(exception.SafeCode);
        }
        catch (OidcProtocolException exception)
        {
            throw new ClientCommandDeniedException(exception.SafeCode);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException or SecurityException or
                InvalidOperationException or UnauthorizedAccessException or
                Win32Exception)
        {
            throw new ClientCommandDeniedException(
                "application_catalog_unavailable");
        }
    }
}

internal static partial class ClientApplicationCatalogParser
{
    private const int MaximumApplications = 200;
    private static readonly Regex ApplicationIdPattern =
        ApplicationIdRegex();
    private static readonly Regex SupportCodePattern =
        SupportCodeRegex();
    private static readonly Regex ProtocolPattern =
        ProtocolRegex();

    public static ApplicationCatalogV1 Parse(ReadOnlyMemory<byte> encoded)
    {
        try
        {
            using var document = JsonDocument.Parse(
                encoded,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 12,
                });
            var root = document.RootElement;
            RequireObject(root);
            RequireOnlyProperties(
                root,
                "schemaVersion",
                "generatedAt",
                "deviceContext",
                "pqcCapability",
                "items");
            if (root.GetProperty("schemaVersion").GetInt32() != 1 ||
                !DateTimeOffset.TryParse(
                    RequiredString(root, "generatedAt", 64),
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.RoundtripKind,
                    out var generatedAt) ||
                !string.Equals(
                    RequiredString(root, "deviceContext", 32),
                    "certificate",
                    StringComparison.Ordinal))
            {
                throw new SecurityException("The application catalog envelope is invalid.");
            }

            var itemElements = root.GetProperty("items");
            if (itemElements.ValueKind != JsonValueKind.Array ||
                itemElements.GetArrayLength() > MaximumApplications)
            {
                throw new SecurityException("The application catalog item set is invalid.");
            }

            var items = new List<ApplicationCatalogItemV1>(
                itemElements.GetArrayLength());
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var element in itemElements.EnumerateArray())
            {
                items.Add(ParseItem(element, ids));
            }

            var pqcCapability = ParsePqcCapability(
                root.GetProperty("pqcCapability"),
                generatedAt);
            return new ApplicationCatalogV1(
                1,
                generatedAt,
                items,
                pqcCapability);
        }
        catch (Exception exception) when (
            exception is JsonException or FormatException or OverflowException or
                InvalidOperationException)
        {
            throw new SecurityException(
                "The application catalog response is invalid.",
                exception);
        }
    }

    private static ApplicationCatalogItemV1 ParseItem(
        JsonElement element,
        HashSet<string> ids)
    {
        RequireObject(element);
        RequireOnlyProperties(
            element,
            "id",
            "applicationId",
            "displayName",
            "launchUri",
            "fqdn",
            "state",
            "unavailableReason",
            "policyGeneration",
            "firewallGeneration",
            "supportCode",
            "vip",
            "protocol",
            "port");
        var id = RequiredString(element, "id", 128);
        var applicationId = RequiredString(element, "applicationId", 128);
        var displayName = RequiredString(element, "displayName", 120);
        var fqdn = RequiredString(element, "fqdn", 253).ToLowerInvariant();
        var state = RequiredString(element, "state", 32);
        var supportCode = RequiredString(element, "supportCode", 64);
        var unavailableReason = OptionalString(
            element,
            "unavailableReason",
            160);
        if (!string.Equals(id, applicationId, StringComparison.Ordinal) ||
            !ApplicationIdPattern.IsMatch(applicationId) ||
            !ids.Add(applicationId) ||
            Uri.CheckHostName(fqdn) != UriHostNameType.Dns ||
            state is not ("available" or "unavailable") ||
            !SupportCodePattern.IsMatch(supportCode) ||
            (state == "unavailable" &&
             string.IsNullOrWhiteSpace(unavailableReason)))
        {
            throw new SecurityException("An application catalog item is invalid.");
        }

        var launchUriText = RequiredString(element, "launchUri", 2048);
        if (!Uri.TryCreate(launchUriText, UriKind.Absolute, out var launchUri) ||
            !string.Equals(
                launchUri.Scheme,
                Uri.UriSchemeHttps,
                StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(launchUri.IdnHost, fqdn, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(launchUri.UserInfo) ||
            !string.IsNullOrEmpty(launchUri.Fragment))
        {
            throw new SecurityException("An application launch URI is invalid.");
        }

        var vip = element.GetProperty("vip");
        if (vip.ValueKind != JsonValueKind.String ||
            !IPAddress.TryParse(vip.GetString(), out var vipAddress) ||
            vipAddress.AddressFamily !=
                System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new SecurityException("An application VIP is invalid.");
        }
        var protocol = element.GetProperty("protocol");
        if (protocol.ValueKind != JsonValueKind.String ||
            !string.Equals(protocol.GetString(), "tcp", StringComparison.Ordinal) ||
            !ProtocolPattern.IsMatch(protocol.GetString() ?? string.Empty))
        {
            throw new SecurityException("An application protocol is invalid.");
        }
        var port = element.GetProperty("port");
        if (port.ValueKind != JsonValueKind.Number ||
            !port.TryGetInt32(out var portNumber) ||
            portNumber is < 1 or > 65535)
        {
            throw new SecurityException("An application port is invalid.");
        }

        var policyGeneration = element.GetProperty("policyGeneration").GetInt64();
        var firewallGeneration =
            element.GetProperty("firewallGeneration").GetInt64();
        if (policyGeneration <= 0 || firewallGeneration <= 0)
        {
            throw new SecurityException(
                "An application policy or firewall generation is invalid.");
        }

        return new ApplicationCatalogItemV1(
            id,
            applicationId,
            displayName,
            launchUri,
            fqdn,
            state,
            unavailableReason,
            policyGeneration,
            firewallGeneration,
            supportCode);
    }

    private static PqcCapabilitySummaryV1 ParsePqcCapability(
        JsonElement element,
        DateTimeOffset generatedAt)
    {
        RequireObject(element);
        RequireOnlyProperties(
            element,
            new HashSet<string>(StringComparer.Ordinal) { "evidence" },
            "architecture_label",
            "verified",
            "state",
            "evidence",
            "production_integration");
        var architecture = RequiredString(element, "architecture_label", 64);
        var state = RequiredString(element, "state", 64);
        var verifiedProperty = element.GetProperty("verified");
        if (verifiedProperty.ValueKind is not (
                JsonValueKind.True or JsonValueKind.False) ||
            !string.Equals(
                architecture,
                "PQC-grade architecture",
                StringComparison.Ordinal))
        {
            throw new SecurityException(
                "The PQC capability summary is invalid.");
        }
        var verified = verifiedProperty.GetBoolean();
        var expectedState = verified
            ? "hybrid-pqc-capability-verified"
            : "verification-not-current";
        if (!string.Equals(state, expectedState, StringComparison.Ordinal))
        {
            throw new SecurityException(
                "The PQC capability state is inconsistent.");
        }

        RequireProductionIntegration(
            element.GetProperty("production_integration"));
        PqcCapabilityEvidenceSummaryV1? evidence = null;
        if (verified)
        {
            evidence = ParsePqcCapabilityEvidence(
                element.GetProperty("evidence"),
                generatedAt);
        }
        else if (element.TryGetProperty("evidence", out var staleEvidence) &&
                 staleEvidence.ValueKind is not (
                     JsonValueKind.Object or JsonValueKind.Null))
        {
            throw new SecurityException(
                "The PQC capability evidence shape is invalid.");
        }

        return new PqcCapabilitySummaryV1(
            architecture,
            verified,
            state,
            evidence);
    }

    private static PqcCapabilityEvidenceSummaryV1 ParsePqcCapabilityEvidence(
        JsonElement element,
        DateTimeOffset generatedAt)
    {
        RequireObject(element);
        RequireOnlyProperties(
            element,
            "artifact_sha256",
            "artifact_name",
            "base_key_exchange",
            "additional_key_exchange",
            "traffic_cipher",
            "rekey_verified",
            "downgrade_rejection_verified",
            "verifier_name",
            "verifier_key_id",
            "verified_at",
            "valid_until");
        var artifactSha256 = RequiredString(element, "artifact_sha256", 64);
        var baseKeyExchange = RequiredString(element, "base_key_exchange", 32);
        var additionalKeyExchange = RequiredString(
            element,
            "additional_key_exchange",
            32);
        var trafficCipher = RequiredString(element, "traffic_cipher", 32);
        _ = RequiredString(element, "artifact_name", 240);
        _ = RequiredString(element, "verifier_name", 160);
        _ = RequiredString(element, "verifier_key_id", 160);
        var rekey = element.GetProperty("rekey_verified");
        var downgrade = element.GetProperty("downgrade_rejection_verified");
        if (!Regex.IsMatch(
                artifactSha256,
                "^[a-f0-9]{64}$",
                RegexOptions.CultureInvariant) ||
            !string.Equals(baseKeyExchange, "X25519", StringComparison.Ordinal) ||
            !string.Equals(
                additionalKeyExchange,
                "ML-KEM-768",
                StringComparison.Ordinal) ||
            !string.Equals(trafficCipher, "AES-256-GCM", StringComparison.Ordinal) ||
            rekey.ValueKind != JsonValueKind.True ||
            downgrade.ValueKind != JsonValueKind.True ||
            !DateTimeOffset.TryParse(
                RequiredString(element, "verified_at", 64),
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind,
                out var verifiedAt) ||
            !DateTimeOffset.TryParse(
                RequiredString(element, "valid_until", 64),
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind,
                out var validUntil) ||
            verifiedAt > generatedAt.AddMinutes(1) ||
            validUntil <= generatedAt ||
            validUntil <= verifiedAt)
        {
            throw new SecurityException(
                "The verified PQC capability evidence is invalid or stale.");
        }
        return new PqcCapabilityEvidenceSummaryV1(
            artifactSha256,
            baseKeyExchange,
            additionalKeyExchange,
            trafficCipher,
            RekeyVerified: true,
            DowngradeRejectionVerified: true,
            verifiedAt,
            validUntil);
    }

    private static void RequireProductionIntegration(JsonElement element)
    {
        RequireObject(element);
        RequireOnlyProperties(
            element,
            "external_key_provider_contract",
            "signing_provider",
            "trust_roots",
            "rotation",
            "downgrade_policy");
        _ = RequiredString(element, "external_key_provider_contract", 500);
        _ = RequiredString(element, "signing_provider", 500);
        _ = RequiredString(element, "trust_roots", 500);
        _ = RequiredString(element, "rotation", 500);
        _ = RequiredString(element, "downgrade_policy", 500);
    }

    private static void RequireObject(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new SecurityException("The application catalog response is invalid.");
        }
    }

    private static void RequireOnlyProperties(
        JsonElement element,
        params string[] names)
    {
        RequireOnlyProperties(
            element,
            new HashSet<string>(StringComparer.Ordinal),
            names);
    }

    private static void RequireOnlyProperties(
        JsonElement element,
        HashSet<string> optional,
        params string[] names)
    {
        var expected = names.ToHashSet(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!expected.Remove(property.Name))
            {
                throw new SecurityException(
                    "The application catalog contains an unsupported field.");
            }
        }

        if (expected.Any(name => !optional.Contains(name)))
        {
            throw new SecurityException(
                "The application catalog is missing a required field.");
        }
    }

    private static string RequiredString(
        JsonElement element,
        string name,
        int maximumLength)
    {
        var value = element.GetProperty(name).GetString();
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > maximumLength ||
            value.Any(char.IsControl))
        {
            throw new SecurityException("An application catalog string is invalid.");
        }

        return value;
    }

    private static string? OptionalString(
        JsonElement element,
        string name,
        int maximumLength)
    {
        if (!element.TryGetProperty(name, out var property) ||
            property.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        var value = property.GetString();
        if (value is null || value.Length > maximumLength || value.Any(char.IsControl))
        {
            throw new SecurityException("An application catalog string is invalid.");
        }

        return value;
    }

    [GeneratedRegex(
        "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-8][0-9A-Fa-f]{3}-[89AaBb][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex ApplicationIdRegex();

    [GeneratedRegex(
        "^[A-Z0-9][A-Z0-9_-]{2,63}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex SupportCodeRegex();

    [GeneratedRegex(
        "^[a-z][a-z0-9_-]{1,15}$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex ProtocolRegex();
}

internal sealed class ClientServiceCommandHandler : IClientCommandHandler, IDisposable
{
    private readonly IInteractiveOidcSessionController _authentication;
    private readonly IServiceTunnelController _tunnel;
    private readonly WfpProtectionReconciler _protection;
    private readonly IApplicationCatalogSource _applicationCatalog;
    private readonly ClientSafetyOperationGate _operationGate;
    private readonly DevicePostureRuntimeState? _devicePosture;
    private readonly bool _ownsOperationGate;

    public ClientServiceCommandHandler(
        IInteractiveOidcSessionController authentication,
        IServiceTunnelController tunnel,
        WfpProtectionReconciler protection,
        IReadOnlyList<ApplicationCatalogItemV1>? applicationCatalog = null,
        ClientSafetyOperationGate? operationGate = null,
        DevicePostureRuntimeState? devicePosture = null)
        : this(
            authentication,
            tunnel,
            protection,
            new StaticApplicationCatalogSource(applicationCatalog),
            operationGate,
            devicePosture)
    {
    }

    public ClientServiceCommandHandler(
        IInteractiveOidcSessionController authentication,
        IServiceTunnelController tunnel,
        WfpProtectionReconciler protection,
        IApplicationCatalogSource applicationCatalog,
        ClientSafetyOperationGate? operationGate = null,
        DevicePostureRuntimeState? devicePosture = null)
    {
        _authentication = authentication;
        _tunnel = tunnel;
        _protection = protection;
        _applicationCatalog = applicationCatalog ??
                              throw new ArgumentNullException(nameof(applicationCatalog));
        _operationGate = operationGate ?? new ClientSafetyOperationGate();
        _devicePosture = devicePosture;
        _ownsOperationGate = operationGate is null;
    }

    public async Task<object?> HandleAsync(
        IpcOperation operation,
        System.Text.Json.JsonElement? payload,
        IpcCaller caller,
        CancellationToken cancellationToken)
    {
        if (operation != IpcOperation.Connect && payload is not null)
        {
            throw new ClientCommandDeniedException("unexpected_payload");
        }

        switch (operation)
        {
            case IpcOperation.GetStatus:
                {
                    if (!caller.IsExpectedInteractiveUser && !caller.IsLocalAdministrator)
                    {
                        throw new ClientCommandDeniedException("caller_not_authorized");
                    }

                    var authentication = caller.IsExpectedInteractiveUser
                        ? _authentication.GetSnapshot(caller)
                        : new InteractiveAuthenticationSnapshot(
                            InteractiveAuthenticationState.SignedOut,
                            null,
                            null);
                    var protection = _protection.Snapshot;
                    var postureCurrent = DevicePostureAllowsApplicationAccess();
                    var activeApplicationId =
                        RequireVerifiedActiveApplicationBinding(_tunnel);
                    var displayStatus = DisplayStatus(
                        _tunnel.State,
                        authentication.State,
                        authentication.LastFailureCode,
                        protection.IsActive,
                        postureCurrent,
                        activeApplicationId);
                    return new ClientStatusV2(
                        2,
                        displayStatus,
                        protection.IsActive,
                        protection.StatusCode,
                        protection.CheckedAt,
                        protection.ConfiguredPolicyGeneration,
                        protection.ObservedPolicyGenerations,
                        _tunnel.State.ToString(),
                        authentication.State.ToString(),
                        authentication.ExpiresAt,
                        authentication.LastFailureCode,
                        activeApplicationId,
                        PrimaryAction(
                            _tunnel.State,
                            authentication.State,
                            authentication.LastFailureCode,
                            protection.IsActive,
                            postureCurrent),
                        ConnectionSecurity(_tunnel),
                        DevicePosture: DevicePostureStatus());
                }
            case IpcOperation.BeginInteractiveSignIn:
                {
                    RequireExpectedInteractiveCaller(caller);
                    RequireCurrentDevicePosture();
                    await RequireVerifiedProtectionAsync(cancellationToken)
                        .ConfigureAwait(false);
                    var authorizationUrl = await _authentication.BeginAsync(
                        caller,
                        cancellationToken).ConfigureAwait(false);
                    return new
                    {
                        authorizationUrl = authorizationUrl.AbsoluteUri,
                    };
                }
            case IpcOperation.Connect:
                {
                    RequireExpectedInteractiveCaller(caller);
                    var applicationId = RequiredApplicationId(payload);
                    var safetyGeneration =
                        _operationGate.CaptureGeneration();
                    var tunnelSafetyEpoch =
                        _tunnel.CaptureSafetyEpoch();
                    RequireCurrentDevicePosture();
                    await RequireVerifiedProtectionAsync(cancellationToken)
                        .ConfigureAwait(false);
                    await _operationGate.EnterAsync(cancellationToken)
                        .ConfigureAwait(false);
                    try
                    {
                        if (!_operationGate.IsCurrent(safetyGeneration))
                        {
                            throw new ClientCommandDeniedException(
                                "safety_containment_in_progress");
                        }

                        var session = _authentication.GetRequiredSession(caller);
                        await RequireSelectedApplicationAsync(
                                session,
                                applicationId,
                                cancellationToken)
                            .ConfigureAwait(false);
                        if (!_operationGate.IsCurrent(safetyGeneration))
                        {
                            throw new ClientCommandDeniedException(
                                "safety_containment_in_progress");
                        }

                        await _tunnel.ConnectAsync(
                                session,
                                applicationId,
                                tunnelSafetyEpoch,
                                cancellationToken)
                            .ConfigureAwait(false);
                        try
                        {
                            if (!_operationGate.IsCurrent(safetyGeneration))
                            {
                                throw new ClientCommandDeniedException(
                                    "safety_containment_in_progress");
                            }

                            RequireCurrentDevicePosture();

                            var currentSession =
                                _authentication.GetRequiredSession(caller);
                            if (!ReferenceEquals(currentSession, session))
                            {
                                throw new ClientCommandDeniedException(
                                    "safety_containment_in_progress");
                            }

                            var activeApplicationId =
                                RequireVerifiedActiveApplicationBinding(_tunnel);
                            var evidence = _tunnel.CurrentEvidence;
                            if (activeApplicationId != applicationId ||
                                evidence is null ||
                                evidence.ApplicationId != applicationId ||
                                evidence.TunnelInstanceId == Guid.Empty)
                            {
                                throw new ClientCommandDeniedException(
                                    "tunnel_application_binding_invalid");
                            }
                        }
                        catch (ClientCommandDeniedException)
                        {
                            await DisconnectRejectedActivationAsync()
                                .ConfigureAwait(false);
                            throw;
                        }
                    }
                    catch (ClientCommandDeniedException)
                    {
                        throw;
                    }
                    catch (OidcProtocolException exception)
                    {
                        throw new ClientCommandDeniedException(exception.SafeCode);
                    }
                    catch (TunnelBrokerException exception)
                    {
                        throw new ClientCommandDeniedException(exception.SafeCode);
                    }
                    catch (SecurityException)
                    {
                        throw new ClientCommandDeniedException(
                            "security_prerequisite_unavailable");
                    }
                    catch (InvalidOperationException)
                    {
                        throw new ClientCommandDeniedException(
                            "tunnel_state_invalid");
                    }
                    finally
                    {
                        _operationGate.Exit();
                    }

                    var connectedEvidence = _tunnel.CurrentEvidence;
                    if (connectedEvidence is null)
                    {
                        await DisconnectRejectedActivationAsync()
                            .ConfigureAwait(false);
                        throw new ClientCommandDeniedException(
                            "tunnel_application_binding_invalid");
                    }

                    return new ApplicationTunnelConnectionV1(
                        1,
                        applicationId,
                        connectedEvidence.TunnelInstanceId);
                }
            case IpcOperation.Disconnect:
                RequireExpectedInteractiveCaller(caller);
                InvalidateActiveTunnelRecovery();
                await _operationGate.EnterAsync(cancellationToken)
                    .ConfigureAwait(false);
                try
                {
                    await _tunnel.DisconnectAsync(cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    _operationGate.Exit();
                }
                return null;
            case IpcOperation.SignOut:
                {
                    RequireExpectedInteractiveCaller(caller);
                    InvalidateActiveTunnelRecovery();
                    await _operationGate.EnterAsync(cancellationToken)
                        .ConfigureAwait(false);
                    var localTeardownConfirmed = true;
                    var localCompletionCode = "signed_out";
                    AuthenticationSignOutResult authentication;
                    try
                    {
                        try
                        {
                            await _tunnel.DisconnectAsync(CancellationToken.None)
                                .ConfigureAwait(false);
                        }
                        catch (Exception exception) when (
                            exception is InvalidOperationException or SecurityException or
                                IOException or UnauthorizedAccessException or Win32Exception)
                        {
                            localTeardownConfirmed = false;
                            localCompletionCode = "signout_local_teardown_failed";
                        }

                        authentication = await _authentication.SignOutAsync(
                                caller,
                                CancellationToken.None)
                            .ConfigureAwait(false);
                    }
                    finally
                    {
                        _operationGate.Exit();
                    }

                    return new
                    {
                        portalUrl = authentication.PortalUri.AbsoluteUri,
                        localTeardownConfirmed,
                        serverSessionRevoked = authentication.ServerSessionRevoked,
                        completionCode = localTeardownConfirmed
                            ? authentication.CompletionCode
                            : localCompletionCode,
                    };
                }
            case IpcOperation.ListApplications:
                RequireExpectedInteractiveCaller(caller);
                RequireCurrentDevicePosture();
                return await _applicationCatalog.ListAsync(
                        _authentication.GetRequiredSession(caller),
                        cancellationToken)
                    .ConfigureAwait(false);
            default:
                throw new ClientCommandDeniedException("operation_not_supported");
        }
    }

    private DevicePostureStatusV1? DevicePostureStatus()
    {
        var snapshot = _devicePosture?.Read();
        return snapshot is null
            ? null
            : new DevicePostureStatusV1(
                snapshot.State,
                snapshot.LastAcceptedGeneration,
                snapshot.LastAcceptedAt,
                snapshot.PendingGeneration,
                snapshot.LastFailureCode,
                snapshot.LastAssessment,
                snapshot.LastServerAction,
                snapshot.RemoteAttestationVerified,
                snapshot.RawIdentifiersUploaded);
    }

    private bool DevicePostureAllowsApplicationAccess() =>
        _devicePosture?.IsApplicationAccessCurrent(DateTimeOffset.UtcNow) ?? true;

    private void RequireCurrentDevicePosture()
    {
        if (!DevicePostureAllowsApplicationAccess())
        {
            throw new ClientCommandDeniedException(
                "device_posture_report_required");
        }
    }

    private static string DisplayStatus(
        ClientConnectionState connection,
        InteractiveAuthenticationState authentication,
        string? authenticationFailureCode,
        bool protectionActive,
        bool postureCurrent,
        Guid? activeApplicationId) =>
        !protectionActive
            ? "Network protection could not be verified; tunnel connection is disabled."
            : !postureCurrent
                ? "Device safety check must complete before sign-in or application access."
            : authenticationFailureCode ==
                  "network_connection_lost_sign_in_required" &&
              authentication == InteractiveAuthenticationState.Failed
                ? "Approved network connection lost; the previous sign-in was cleared and access remains protected."
            : authenticationFailureCode ==
                  "network_connection_lost_sign_in_required" &&
              authentication == InteractiveAuthenticationState.SignedOut
                ? "Approved network connection restored; sign in again before reconnecting an application."
            :
        connection switch
        {
            ClientConnectionState.Connected =>
                $"Secure application tunnel connected for {activeApplicationId:D}.",
            ClientConnectionState.RecoveringProtected =>
                "The tunnel helper exited; safely reconnecting the same approved application with a fresh binding.",
            ClientConnectionState.RecoveryExhaustedProtected =>
                "Automatic tunnel recovery stopped safely; choose the approved application to try again.",
            ClientConnectionState.FaultedProtected =>
                "Tunnel unavailable; network access remains protected.",
            _ when authentication == InteractiveAuthenticationState.Authenticated =>
                "Authenticated; protected tunnel is disconnected.",
            _ => "Network access is protected; sign in with MFA to connect.",
        };

    private static string PrimaryAction(
        ClientConnectionState connection,
        InteractiveAuthenticationState authentication,
        string? authenticationFailureCode,
        bool protectionActive,
        bool postureCurrent) =>
        !protectionActive ||
        !postureCurrent ||
        authenticationFailureCode is
            "device_install_binding_review_required" or
            "device_posture_review_required" ||
        (authenticationFailureCode ==
             "network_connection_lost_sign_in_required" &&
         authentication != InteractiveAuthenticationState.SignedOut)
            ? "wait"
            : connection is
                ClientConnectionState.ApplyingProtection or
                ClientConnectionState.Connecting or
                ClientConnectionState.Disconnecting or
                ClientConnectionState.RecoveringProtected
                ? "wait"
            : connection == ClientConnectionState.Connected
                ? "disconnect"
                : authentication == InteractiveAuthenticationState.Authenticated
                    ? "selectApplication"
                    : "signIn";

    private static ConnectionSecurityTelemetryV1 ConnectionSecurity(
        IServiceTunnelController tunnel)
    {
        var evidence = tunnel.CurrentEvidence;
        if (tunnel.State != ClientConnectionState.Connected || evidence is null)
        {
            return new ConnectionSecurityTelemetryV1(
                "disconnected",
                null,
                null,
                null,
                ApprovedProposalMatched: false,
                DowngradeRejectionRecorded: false,
                HybridPqcConnectionVerified: false);
        }

        var hybridVerified =
            string.Equals(
                evidence.PrimaryKeyExchange,
                "X25519",
                StringComparison.Ordinal) &&
            string.Equals(
                evidence.AdditionalKeyExchange,
                "ML-KEM-768",
                StringComparison.Ordinal) &&
            string.Equals(
                evidence.TrafficCipher,
                "AES-256-GCM",
                StringComparison.Ordinal) &&
            evidence.ApprovedProposalMatched &&
            evidence.DowngradeRejectionRecorded;
        return new ConnectionSecurityTelemetryV1(
            "connected",
            evidence.PrimaryKeyExchange,
            evidence.AdditionalKeyExchange,
            evidence.TrafficCipher,
            evidence.ApprovedProposalMatched,
            evidence.DowngradeRejectionRecorded,
            hybridVerified);
    }

    private async Task RequireSelectedApplicationAsync(
        ValidatedOidcSession session,
        Guid applicationId,
        CancellationToken cancellationToken)
    {
        var catalog = await _applicationCatalog.ListAsync(
                session,
                cancellationToken)
            .ConfigureAwait(false);
        var expectedId = applicationId.ToString("D");
        var matches = catalog.Items
            .Where(item => string.Equals(
                item.ApplicationId,
                expectedId,
                StringComparison.OrdinalIgnoreCase))
            .ToArray();
        if (matches.Length != 1 ||
            !string.Equals(
                matches[0].Id,
                expectedId,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ClientCommandDeniedException(
                "application_selection_not_authorized");
        }

        if (!string.Equals(
                matches[0].State,
                "available",
                StringComparison.Ordinal))
        {
            throw new ClientCommandDeniedException(
                "application_tunnel_not_available");
        }
    }

    private static Guid RequiredApplicationId(JsonElement? payload)
    {
        if (payload is not { ValueKind: JsonValueKind.Object } value)
        {
            throw new ClientCommandDeniedException(
                "application_selection_required");
        }

        var properties = value.EnumerateObject().ToArray();
        if (properties.Length != 1 ||
            !string.Equals(
                properties[0].Name,
                "applicationId",
                StringComparison.Ordinal) ||
            properties[0].Value.ValueKind != JsonValueKind.String)
        {
            throw new ClientCommandDeniedException(
                "application_selection_invalid");
        }

        var text = properties[0].Value.GetString();
        if (text is null ||
            text.Length != 36 ||
            text[14] is < '1' or > '8' ||
            char.ToLowerInvariant(text[19]) is not ('8' or '9' or 'a' or 'b') ||
            !Guid.TryParseExact(text, "D", out var applicationId) ||
            applicationId == Guid.Empty ||
            !string.Equals(
                applicationId.ToString("D"),
                text,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ClientCommandDeniedException(
                "application_selection_invalid");
        }

        return applicationId;
    }

    private static Guid? RequireVerifiedActiveApplicationBinding(
        IServiceTunnelController tunnel)
    {
        var evidence = tunnel.CurrentEvidence;
        var activeApplicationId = tunnel.ActiveApplicationId;
        if (tunnel.State == ClientConnectionState.Connected)
        {
            if (activeApplicationId is null ||
                activeApplicationId == Guid.Empty ||
                evidence is null ||
                evidence.ApplicationId != activeApplicationId ||
                evidence.TunnelInstanceId == Guid.Empty)
            {
                throw new ClientCommandDeniedException(
                    "tunnel_application_binding_invalid");
            }

            return activeApplicationId;
        }

        if (activeApplicationId is not null || evidence is not null)
        {
            throw new ClientCommandDeniedException(
                "tunnel_application_binding_invalid");
        }

        return null;
    }

    public void Dispose()
    {
        if (_ownsOperationGate)
        {
            _operationGate.Dispose();
        }
    }

    private async Task DisconnectRejectedActivationAsync()
    {
        try
        {
            await _tunnel.DisconnectAsync(CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or SecurityException or
                IOException or UnauthorizedAccessException or Win32Exception)
        {
            // WFP remains fail closed and the hosted containment path performs
            // a second teardown attempt after it acquires this same gate.
        }
    }

    private void InvalidateActiveTunnelRecovery()
    {
        if (_tunnel is IServiceTunnelRecoveryController recovery)
        {
            recovery.InvalidateRecovery();
        }

        _operationGate.InvalidateActiveOperations();
    }

    private async Task RequireVerifiedProtectionAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            await _protection.EnsureActiveAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (
            cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or SecurityException or
            UnauthorizedAccessException or IOException or Win32Exception)
        {
            throw new ClientCommandDeniedException(
                "network_protection_unavailable");
        }
    }

    private static void RequireExpectedInteractiveCaller(IpcCaller caller)
    {
        if (!caller.IsExpectedInteractiveUser ||
            string.IsNullOrWhiteSpace(caller.LogonAuthenticationId))
        {
            throw new ClientCommandDeniedException(
                "expected_interactive_user_required");
        }
    }
}

internal interface IIpcRequestServer
{
    Task ServeOneAsync(CancellationToken cancellationToken);
}

internal sealed class IpcAuthorizedSessionUnavailableException :
    InvalidOperationException
{
    public IpcAuthorizedSessionUnavailableException()
        : base("No commissioned interactive user currently has an active Windows session.")
    {
    }
}

internal sealed class IpcSessionDiscoveryUnavailableException : IOException
{
    public IpcSessionDiscoveryUnavailableException(Win32Exception innerException)
        : base("Windows interactive-session discovery failed.", innerException)
    {
        NativeErrorCode = innerException.NativeErrorCode;
    }

    public int NativeErrorCode { get; }
}

internal interface IAuthorizedInteractiveSessionSource
{
    IReadOnlyList<SecurePipeEndpoint> CurrentEndpoints();
}

internal sealed record WindowsInteractiveSessionSnapshot(
    SecurityIdentifier User,
    int SessionId,
    bool IsActive);

internal interface IWindowsInteractiveSessionInventory
{
    IReadOnlyList<WindowsInteractiveSessionSnapshot> CurrentSessions();
}

internal sealed class WtsAuthorizedInteractiveSessionSource :
    IAuthorizedInteractiveSessionSource
{
    private const int MaximumAuthorizedEndpoints = 16;
    private readonly HashSet<string> _authorizedUserSids;
    private readonly IWindowsInteractiveSessionInventory _inventory;

    public WtsAuthorizedInteractiveSessionSource(
        IReadOnlyList<AuthorizedInteractiveSession> authorizedSessions,
        IWindowsInteractiveSessionInventory inventory)
    {
        ArgumentNullException.ThrowIfNull(authorizedSessions);
        _inventory = inventory ?? throw new ArgumentNullException(nameof(inventory));
        if (authorizedSessions.Count == 0)
        {
            throw new ArgumentException(
                "At least one commissioned interactive user is required.",
                nameof(authorizedSessions));
        }

        _authorizedUserSids = authorizedSessions
            .Select(session => session.ExpectedUser.Value)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public IReadOnlyList<SecurePipeEndpoint> CurrentEndpoints()
    {
        var endpoints = new List<SecurePipeEndpoint>();
        var uniqueSessions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var session in _inventory.CurrentSessions())
        {
            if (!session.IsActive ||
                session.SessionId <= 0 ||
                !_authorizedUserSids.Contains(session.User.Value))
            {
                continue;
            }

            var uniqueKey = $"{session.User.Value}|{session.SessionId}";
            if (!uniqueSessions.Add(uniqueKey))
            {
                continue;
            }

            endpoints.Add(
                new SecurePipeEndpoint(
                    IpcProtocol.PipeNameForSession(session.SessionId),
                    session.User,
                    session.SessionId));
            if (endpoints.Count == MaximumAuthorizedEndpoints)
            {
                break;
            }
        }

        return endpoints;
    }
}

internal sealed partial class WtsInteractiveSessionInventory :
    IWindowsInteractiveSessionInventory
{
    private const int CurrentServer = 0;
    private const int EnumerateReserved = 0;
    private const int EnumerateVersion = 1;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorNoToken = 1008;
    private const int TokenUserInformationClass = 1;
    private const uint MaximumTokenInformationBytes = 1024 * 1024;

    public unsafe IReadOnlyList<WindowsInteractiveSessionSnapshot> CurrentSessions()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Windows WTS session discovery requires Windows.");
        }

        if (!WtsEnumerateSessions(
                new IntPtr(CurrentServer),
                EnumerateReserved,
                EnumerateVersion,
                out var sessionBuffer,
                out var sessionCount))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        try
        {
            var sessions =
                new List<WindowsInteractiveSessionSnapshot>(sessionCount);
            var sessionInfoSize = sizeof(WtsSessionInfo);
            for (var index = 0; index < sessionCount; index++)
            {
                var sessionInfo =
                    ((WtsSessionInfo*)sessionBuffer)[index];
                var isActive =
                    sessionInfo.State is WtsConnectState.Active or
                        WtsConnectState.Connected;
                if (!isActive || sessionInfo.SessionId == 0)
                {
                    continue;
                }

                var sid = QuerySessionUserSid(sessionInfo.SessionId);
                if (sid is null)
                {
                    continue;
                }

                sessions.Add(
                    new WindowsInteractiveSessionSnapshot(
                        sid,
                        checked((int)sessionInfo.SessionId),
                        true));
            }

            return sessions;
        }
        finally
        {
            if (sessionBuffer != IntPtr.Zero)
            {
                WtsFreeMemory(sessionBuffer);
            }
        }
    }

    private static SecurityIdentifier? QuerySessionUserSid(uint sessionId)
    {
        if (!WtsQueryUserToken(sessionId, out var token))
        {
            var error = Marshal.GetLastPInvokeError();
            if (IsIgnorableUserTokenQueryError(error))
            {
                return null;
            }

            throw new Win32Exception(error);
        }

        using (token)
        {
            return ReadTokenUserSidForTest(token);
        }
    }

    internal static unsafe SecurityIdentifier ReadTokenUserSidForTest(
        SafeAccessTokenHandle token)
    {
        ArgumentNullException.ThrowIfNull(token);
        _ = GetTokenInformation(
            token,
            TokenUserInformationClass,
            IntPtr.Zero,
            0,
            out var requiredBytes);
        var error = Marshal.GetLastPInvokeError();
        if (error != ErrorInsufficientBuffer ||
            requiredBytes < sizeof(TokenUser) ||
            requiredBytes > MaximumTokenInformationBytes)
        {
            throw error == ErrorInsufficientBuffer
                ? new InvalidDataException(
                    "The WTS user token information size is invalid.")
                : new Win32Exception(error);
        }

        var buffer = Marshal.AllocHGlobal(checked((int)requiredBytes));
        try
        {
            if (!GetTokenInformation(
                    token,
                    TokenUserInformationClass,
                    buffer,
                    requiredBytes,
                    out var returnedBytes))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
            if (returnedBytes < sizeof(TokenUser) ||
                returnedBytes > requiredBytes)
            {
                throw new InvalidDataException(
                    "The WTS user token record is truncated.");
            }

            var tokenUser = (TokenUser*)buffer;
            if (tokenUser->User.Sid == IntPtr.Zero)
            {
                throw new InvalidDataException(
                    "The WTS user token has no user SID.");
            }

            return new SecurityIdentifier(tokenUser->User.Sid);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    internal static bool IsIgnorableUserTokenQueryErrorForTest(int error) =>
        IsIgnorableUserTokenQueryError(error);

    private static bool IsIgnorableUserTokenQueryError(int error) =>
        error == ErrorNoToken;

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WtsEnumerateSessions(
        IntPtr serverHandle,
        int reserved,
        int version,
        out IntPtr sessionInfo,
        out int count);

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSFreeMemory")]
    private static partial void WtsFreeMemory(IntPtr memory);

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSQueryUserToken",
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WtsQueryUserToken(
        uint sessionId,
        out SafeAccessTokenHandle token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(
        SafeAccessTokenHandle token,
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

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct WtsSessionInfo
    {
        public readonly uint SessionId;
        public readonly IntPtr StationName;
        public readonly WtsConnectState State;
    }

    private enum WtsConnectState
    {
        Active = 0,
        Connected = 1,
        ConnectQuery = 2,
        Shadow = 3,
        Disconnected = 4,
        Idle = 5,
        Listen = 6,
        Reset = 7,
        Down = 8,
        Init = 9,
    }
}

internal sealed class CommissionedInteractiveSessionSource :
    IAuthorizedInteractiveSessionSource
{
    private readonly SecurePipeEndpoint[] _endpoints;

    public CommissionedInteractiveSessionSource(
        IReadOnlyList<AuthorizedInteractiveSession> sessions)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        if (sessions.Count == 0)
        {
            throw new ArgumentException(
                "At least one commissioned interactive session is required.",
                nameof(sessions));
        }

        _endpoints = sessions
            .Select(session =>
                new SecurePipeEndpoint(
                    IpcProtocol.PipeNameForSession(session.ExpectedSessionId),
                    session.ExpectedUser,
                    session.ExpectedSessionId))
            .ToArray();
    }

    public IReadOnlyList<SecurePipeEndpoint> CurrentEndpoints() => _endpoints;
}

internal sealed class NamedPipeRequestServer : IIpcRequestServer
{
    private readonly IAuthorizedInteractiveSessionSource _sessionSource;
    private readonly IpcDispatcher _dispatcher;

    public NamedPipeRequestServer(
        IAuthorizedInteractiveSessionSource sessionSource,
        IpcDispatcher dispatcher)
    {
        _sessionSource = sessionSource ??
                         throw new ArgumentNullException(nameof(sessionSource));
        _dispatcher = dispatcher ??
                      throw new ArgumentNullException(nameof(dispatcher));
    }

    public async Task ServeOneAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<SecurePipeEndpoint> endpoints;
        try
        {
            endpoints = _sessionSource.CurrentEndpoints();
        }
        catch (Win32Exception exception)
        {
            throw new IpcSessionDiscoveryUnavailableException(exception);
        }

        var hosts = endpoints
            .Select(endpoint => new NamedPipeIpcHost(endpoint, _dispatcher))
            .ToArray();
        if (hosts.Length == 0)
        {
            throw new IpcAuthorizedSessionUnavailableException();
        }

        if (hosts.Length == 1)
        {
            await hosts[0].ServeOneAsync(cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        using var linkedCancellation =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var pending = hosts
            .Select(host => host.ServeOneAsync(linkedCancellation.Token))
            .ToArray();
        var completed = await Task.WhenAny(pending).ConfigureAwait(false);
        await linkedCancellation.CancelAsync().ConfigureAwait(false);
        try
        {
            await Task.WhenAll(
                    pending.Where(task => !ReferenceEquals(task, completed)))
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (
            linkedCancellation.IsCancellationRequested)
        {
        }

        await completed.ConfigureAwait(false);
    }
}

internal sealed class FailClosedClientHostedService : BackgroundService
{
    private static readonly TimeSpan RejectedPeerBackoff =
        TimeSpan.FromMilliseconds(50);
    private static readonly TimeSpan MaximumRejectedPeerBackoff =
        TimeSpan.FromSeconds(1);
    private static readonly TimeSpan DefaultHealthCheckInterval =
        TimeSpan.FromSeconds(5);
    private static readonly TimeSpan DefaultStartupRecoveryInterval =
        TimeSpan.FromSeconds(1);
    private static readonly TimeSpan DefaultNetworkLossConfirmationInterval =
        TimeSpan.FromMilliseconds(750);
    private static readonly TimeSpan DefaultNetworkAvailabilityPollInterval =
        TimeSpan.FromSeconds(2);
    private static readonly TimeSpan DefaultDeviceBindingCheckInterval =
        TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DefaultTunnelRecoveryInterval =
        TimeSpan.FromSeconds(1);
    private const int DefaultStartupRecoveryAttempts = 12;
    private const int DefaultMaximumConsecutiveRejectedPeers = 20;
    private const int DefaultTunnelRecoveryAttempts = 3;
    private readonly WfpProtectionReconciler _protection;
    private readonly IIpcRequestServer _ipcServer;
    private readonly IServiceTunnelController _tunnel;
    private readonly IServiceEventSink _events;
    private readonly IInteractiveOidcSessionController? _authentication;
    private readonly INetworkAvailabilitySource? _networkAvailability;
    private readonly IDeviceInstallationBindingMonitor? _deviceBinding;
    private readonly DevicePostureRuntimeState? _devicePosture;
    private readonly IServiceTunnelRecoveryController? _tunnelRecovery;
    private readonly ClientSafetyOperationGate _operationGate;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _healthCheckInterval;
    private readonly TimeSpan _startupRecoveryInterval;
    private readonly TimeSpan _networkLossConfirmationInterval;
    private readonly TimeSpan _networkAvailabilityPollInterval;
    private readonly TimeSpan _deviceBindingCheckInterval;
    private readonly TimeSpan _tunnelRecoveryInterval;
    private readonly int _startupRecoveryAttempts;
    private readonly int _maximumConsecutiveRejectedPeers;
    private readonly int _tunnelRecoveryAttempts;
    private readonly bool _ownsProtection;
    private readonly bool _ownsOperationGate;
    private readonly SemaphoreSlim _networkAvailabilitySignal = new(0, 1);
    private readonly SemaphoreSlim _safetyContainmentLock = new(1, 1);
    private readonly SemaphoreSlim _tunnelRecoverySignal = new(0, 1);
    private int _emergencyContainmentActive;
    private int _consecutiveRejectedPeers;
    private int _ipcRejectionContainmentActive;
    private int _networkAvailabilityCheckPending;
    private int _networkLossContained;
    private int _networkMonitorActive;
    private int _deviceBindingContainmentActive;
    private int _tunnelRecoveryMonitorActive;
    private int _tunnelRecoverySignalPending;
    private string? _lastIpcAvailabilityFailureCode;

    internal int MaximumConsecutiveRejectedPeers =>
        _maximumConsecutiveRejectedPeers;

    public FailClosedClientHostedService(
        WfpProtectionReconciler protection,
        IIpcRequestServer ipcServer,
        IServiceTunnelController tunnel,
        IServiceEventSink events,
        TimeSpan? healthCheckInterval = null,
        int? startupRecoveryAttempts = null,
        TimeSpan? startupRecoveryInterval = null,
        int? maximumConsecutiveRejectedPeers = null,
        IInteractiveOidcSessionController? authentication = null,
        INetworkAvailabilitySource? networkAvailability = null,
        IDeviceInstallationBindingMonitor? deviceBinding = null,
        TimeSpan? networkLossConfirmationInterval = null,
        TimeSpan? networkAvailabilityPollInterval = null,
        TimeSpan? deviceBindingCheckInterval = null,
        ClientSafetyOperationGate? operationGate = null,
        DevicePostureRuntimeState? devicePosture = null,
        int? tunnelRecoveryAttempts = null,
        TimeSpan? tunnelRecoveryInterval = null,
        TimeProvider? timeProvider = null)
    {
        _protection = protection;
        _ipcServer = ipcServer;
        _tunnel = tunnel;
        _events = events;
        _authentication = authentication;
        _networkAvailability = networkAvailability;
        _deviceBinding = deviceBinding;
        _devicePosture = devicePosture;
        _tunnelRecovery = tunnel as IServiceTunnelRecoveryController;
        _operationGate = operationGate ?? new ClientSafetyOperationGate();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _ownsOperationGate = operationGate is null;
        if ((_networkAvailability is not null ||
             _deviceBinding?.IsEnforced == true) &&
            _authentication is null)
        {
            throw new ArgumentException(
                "Runtime safety monitoring requires an interactive-session controller.",
                nameof(authentication));
        }

        if (_tunnelRecovery is not null &&
            (_authentication is null ||
             _networkAvailability is null ||
             _devicePosture is null))
        {
            throw new ArgumentException(
                "Automatic tunnel recovery requires session, approved-network, and posture safety sources.",
                nameof(tunnel));
        }

        _healthCheckInterval =
            healthCheckInterval ?? DefaultHealthCheckInterval;
        if (_healthCheckInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(healthCheckInterval));
        }

        _startupRecoveryAttempts =
            startupRecoveryAttempts ?? DefaultStartupRecoveryAttempts;
        _startupRecoveryInterval =
            startupRecoveryInterval ?? DefaultStartupRecoveryInterval;
        if (_startupRecoveryAttempts <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(startupRecoveryAttempts));
        }

        if (_startupRecoveryInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(startupRecoveryInterval));
        }


        _networkLossConfirmationInterval =
            networkLossConfirmationInterval ??
            DefaultNetworkLossConfirmationInterval;
        if (_networkLossConfirmationInterval < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(networkLossConfirmationInterval));
        }

        _networkAvailabilityPollInterval =
            networkAvailabilityPollInterval ??
            DefaultNetworkAvailabilityPollInterval;
        if (_networkAvailabilityPollInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(networkAvailabilityPollInterval));
        }

        _deviceBindingCheckInterval =
            deviceBindingCheckInterval ?? DefaultDeviceBindingCheckInterval;
        if (_deviceBindingCheckInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(deviceBindingCheckInterval));
        }

        _tunnelRecoveryAttempts =
            tunnelRecoveryAttempts ?? DefaultTunnelRecoveryAttempts;
        if (_tunnelRecoveryAttempts <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tunnelRecoveryAttempts));
        }

        _tunnelRecoveryInterval =
            tunnelRecoveryInterval ?? DefaultTunnelRecoveryInterval;
        if (_tunnelRecoveryInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tunnelRecoveryInterval));
        }

        _maximumConsecutiveRejectedPeers =
            maximumConsecutiveRejectedPeers ??
            DefaultMaximumConsecutiveRejectedPeers;
        if (_maximumConsecutiveRejectedPeers <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maximumConsecutiveRejectedPeers));
        }
    }

    internal FailClosedClientHostedService(
        IWfpController wfp,
        FailClosedNetworkPolicy networkPolicy,
        IIpcRequestServer ipcServer,
        IServiceTunnelController tunnel,
        IServiceEventSink events,
        TimeSpan? healthCheckInterval = null,
        int? startupRecoveryAttempts = null,
        TimeSpan? startupRecoveryInterval = null,
        int? maximumConsecutiveRejectedPeers = null,
        IInteractiveOidcSessionController? authentication = null,
        INetworkAvailabilitySource? networkAvailability = null,
        IDeviceInstallationBindingMonitor? deviceBinding = null,
        TimeSpan? networkLossConfirmationInterval = null,
        TimeSpan? networkAvailabilityPollInterval = null,
        TimeSpan? deviceBindingCheckInterval = null,
        ClientSafetyOperationGate? operationGate = null,
        DevicePostureRuntimeState? devicePosture = null,
        int? tunnelRecoveryAttempts = null,
        TimeSpan? tunnelRecoveryInterval = null,
        TimeProvider? timeProvider = null)
        : this(
            new WfpProtectionReconciler(
                wfp,
                networkPolicy,
                new WfpProtectionState(networkPolicy.PolicyGeneration)),
            ipcServer,
            tunnel,
            events,
            healthCheckInterval,
            startupRecoveryAttempts,
            startupRecoveryInterval,
            maximumConsecutiveRejectedPeers,
            authentication,
            networkAvailability,
            deviceBinding,
            networkLossConfirmationInterval,
            networkAvailabilityPollInterval,
            deviceBindingCheckInterval,
            operationGate,
            devicePosture,
            tunnelRecoveryAttempts,
            tunnelRecoveryInterval,
            timeProvider)
    {
        _ownsProtection = true;
    }

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        // Host readiness is never reported until the persistent WFP policy has
        // been atomically applied and verified. BFE/WFP can lag service start
        // during boot, so startup retries are bounded and IPC stays closed.
        await ApplyInitialWithBootRecoveryAsync(cancellationToken)
            .ConfigureAwait(false);
        _events.Write("fail_closed_policy_applied");
        if (_deviceBinding?.IsEnforced == true)
        {
            await CheckDeviceBindingAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        StartNetworkMonitor();
        StartTunnelRecoveryMonitor();
        try
        {
            await base.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            StopTunnelRecoveryMonitor();
            StopNetworkMonitor();
            throw;
        }
    }

    private async Task ApplyInitialWithBootRecoveryAsync(
        CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await _protection.ApplyInitialAsync(cancellationToken)
                    .ConfigureAwait(false);
                return;
            }
            catch (Exception exception) when (
                IsRecoverableStartupProtectionFailure(exception))
            {
                var safeCode = ServiceStartupFailureCode.For(exception);
                if (attempt >= _startupRecoveryAttempts)
                {
                    _events.WriteFailure(
                        $"wfp_initial_apply_failed_{safeCode}");
                    throw;
                }

                _events.Write("wfp_initial_recovery_wait");
                await Task.Delay(_startupRecoveryInterval, cancellationToken)
                    .ConfigureAwait(false);
            }
        }
    }

    private static bool IsRecoverableStartupProtectionFailure(Exception exception) =>
        exception is UnauthorizedAccessException or IOException or
            InvalidOperationException or SecurityException or Win32Exception;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var tasks = new List<Task>
        {
            ServeIpcAsync(stoppingToken),
            MonitorProtectionAsync(stoppingToken),
        };
        if (_networkAvailability is not null)
        {
            tasks.Add(MonitorNetworkAvailabilityAsync(stoppingToken));
        }

        if (_deviceBinding?.IsEnforced == true)
        {
            tasks.Add(MonitorDeviceBindingAsync(stoppingToken));
        }

        if (_tunnelRecovery is not null)
        {
            tasks.Add(MonitorTunnelRecoveryAsync(stoppingToken));
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private async Task ServeIpcAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _ipcServer.ServeOneAsync(stoppingToken)
                    .ConfigureAwait(false);
                Interlocked.Exchange(ref _consecutiveRejectedPeers, 0);
                Interlocked.Exchange(ref _ipcRejectionContainmentActive, 0);
                _lastIpcAvailabilityFailureCode = null;
            }
            catch (OperationCanceledException) when (
                stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (IpcAuthorizedSessionUnavailableException)
            {
                await HandleIpcAvailabilityFailureAsync(
                        "ipc_no_authorized_active_session",
                        stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (IpcSessionDiscoveryUnavailableException exception)
            {
                await HandleIpcAvailabilityFailureAsync(
                        $"ipc_session_discovery_unavailable_win32_{exception.NativeErrorCode}",
                        stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (IpcListenerUnavailableException exception)
            {
                await HandleIpcAvailabilityFailureAsync(
                        $"ipc_listener_unavailable_win32_{exception.NativeErrorCode}",
                        stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await HandleRejectedIpcPeerAsync(stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (Exception exception) when (
                exception is UnauthorizedAccessException or InvalidDataException or
                EndOfStreamException or IOException or Win32Exception or
                SecurityException)
            {
                await HandleRejectedIpcPeerAsync(stoppingToken)
                    .ConfigureAwait(false);
            }
        }
    }

    private async Task HandleIpcAvailabilityFailureAsync(
        string safeCode,
        CancellationToken stoppingToken)
    {
        Interlocked.Exchange(ref _consecutiveRejectedPeers, 0);
        Interlocked.Exchange(ref _ipcRejectionContainmentActive, 0);
        if (!string.Equals(
                _lastIpcAvailabilityFailureCode,
                safeCode,
                StringComparison.Ordinal))
        {
            _events.Write(safeCode);
            _lastIpcAvailabilityFailureCode = safeCode;
        }

        await Task.Delay(_startupRecoveryInterval, stoppingToken)
            .ConfigureAwait(false);
    }

    private async Task HandleRejectedIpcPeerAsync(
        CancellationToken stoppingToken)
    {
        _lastIpcAvailabilityFailureCode = null;
        var rejectedPeers =
            Interlocked.Increment(ref _consecutiveRejectedPeers);
        _events.Write("ipc_peer_rejected");
        if (rejectedPeers >= _maximumConsecutiveRejectedPeers &&
            Interlocked.Exchange(ref _ipcRejectionContainmentActive, 1) == 0)
        {
            _events.Write("ipc_rejection_budget_exhausted");
            await DisconnectTunnelProtectedAsync(CancellationToken.None)
                .ConfigureAwait(false);
        }

        var delay = TimeSpan.FromMilliseconds(
            Math.Min(
                MaximumRejectedPeerBackoff.TotalMilliseconds,
                RejectedPeerBackoff.TotalMilliseconds * rejectedPeers));
        await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
    }

    private async Task MonitorProtectionAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_healthCheckInterval, stoppingToken)
                    .ConfigureAwait(false);
                await _protection.EnsureActiveAsync(stoppingToken)
                    .ConfigureAwait(false);
                Interlocked.Exchange(ref _emergencyContainmentActive, 0);
            }
            catch (OperationCanceledException) when (
                stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception) when (
                exception is UnauthorizedAccessException or IOException or
                InvalidOperationException or SecurityException or Win32Exception)
            {
                _events.Write("wfp_health_recovery_failed");
                await ContainTunnelAfterProtectionFailureAsync(
                        CancellationToken.None)
                    .ConfigureAwait(false);
            }
        }
    }

    private void StartTunnelRecoveryMonitor()
    {
        if (_tunnelRecovery is null ||
            Interlocked.Exchange(
                ref _tunnelRecoveryMonitorActive,
                1) != 0)
        {
            return;
        }

        _tunnelRecovery.UnexpectedExit += OnUnexpectedTunnelExit;
    }

    private void StopTunnelRecoveryMonitor()
    {
        if (_tunnelRecovery is null ||
            Interlocked.Exchange(
                ref _tunnelRecoveryMonitorActive,
                0) == 0)
        {
            return;
        }

        _tunnelRecovery.UnexpectedExit -= OnUnexpectedTunnelExit;
    }

    private void OnUnexpectedTunnelExit()
    {
        if (Volatile.Read(ref _tunnelRecoveryMonitorActive) == 0)
        {
            return;
        }

        _events.Write("tunnel_helper_exited_unexpectedly_protected");
        if (Interlocked.CompareExchange(
                ref _tunnelRecoverySignalPending,
                1,
                0) != 0)
        {
            return;
        }

        try
        {
            _tunnelRecoverySignal.Release();
        }
        catch (ObjectDisposedException)
        {
            // Dispose can race a final process-exit notification.
        }
    }

    private async Task MonitorTunnelRecoveryAsync(
        CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _tunnelRecoverySignal.WaitAsync(stoppingToken)
                    .ConfigureAwait(false);
                Interlocked.Exchange(
                    ref _tunnelRecoverySignalPending,
                    0);
                await AttemptAutomaticTunnelRecoveryAsync(stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (
                stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception)
            {
                Interlocked.Exchange(
                    ref _tunnelRecoverySignalPending,
                    0);
                _events.WriteFailure(
                    "tunnel_automatic_recovery_monitor_failed_protected");
            }
        }
    }

    private async Task AttemptAutomaticTunnelRecoveryAsync(
        CancellationToken stoppingToken)
    {
        if (_tunnelRecovery is null ||
            !_tunnelRecovery.TryGetRecoveryCandidate(out var candidate) ||
            candidate is null)
        {
            return;
        }

        using var recoveryCancellation =
            CancellationTokenSource.CreateLinkedTokenSource(
                stoppingToken,
                candidate.RecoveryCancellation);
        var recoveryToken = recoveryCancellation.Token;
        try
        {
            for (var attempt = 1;
                 attempt <= _tunnelRecoveryAttempts;
                 attempt++)
            {
                var attemptFailed = false;
                await _operationGate.EnterAsync(recoveryToken)
                    .ConfigureAwait(false);
                try
                {
                    if (!_tunnelRecovery.IsRecoveryCandidateCurrent(candidate))
                    {
                        return;
                    }

                    if (!AutomaticRecoverySafetyStateIsCurrent(
                            candidate.UserSession))
                    {
                        await DisconnectTunnelProtectedAsync(
                                CancellationToken.None)
                            .ConfigureAwait(false);
                        _events.Write(
                            "tunnel_automatic_recovery_cancelled_safety_state");
                        return;
                    }

                    var safetyGeneration = _operationGate.CaptureGeneration();
                    _events.Write("tunnel_automatic_recovery_attempt_started");
                    NegotiatedTunnelEvidence? evidence = null;
                    try
                    {
                        evidence = await _tunnelRecovery.RecoverAsync(
                                candidate,
                                recoveryToken)
                            .ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (
                        stoppingToken.IsCancellationRequested ||
                        !_tunnelRecovery.IsRecoveryCandidateCurrent(candidate))
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        attemptFailed = true;
                        _events.WriteFailure(
                            "tunnel_automatic_recovery_attempt_failed_protected");
                    }

                    if (!attemptFailed &&
                        (!_operationGate.IsCurrent(safetyGeneration) ||
                         !_tunnelRecovery.IsRecoveryCandidateCurrent(candidate) ||
                         !AutomaticRecoverySafetyStateIsCurrent(
                             candidate.UserSession) ||
                         evidence is null ||
                         evidence.ApplicationId != candidate.ApplicationId ||
                         evidence.TunnelInstanceId ==
                             candidate.FailedTunnelInstanceId))
                    {
                        await DisconnectTunnelProtectedAsync(
                                CancellationToken.None)
                            .ConfigureAwait(false);
                        _events.Write(
                            "tunnel_automatic_recovery_cancelled_safety_state");
                        return;
                    }

                    if (!attemptFailed &&
                        !_tunnelRecovery.CompleteRecovery(
                            candidate,
                            evidence!))
                    {
                        await DisconnectTunnelProtectedAsync(
                                CancellationToken.None)
                            .ConfigureAwait(false);
                        _events.Write(
                            "tunnel_automatic_recovery_cancelled_safety_state");
                        return;
                    }

                    if (!attemptFailed)
                    {
                        _events.Write("tunnel_automatic_recovery_completed");
                        return;
                    }
                }
                finally
                {
                    _operationGate.Exit();
                }

                if (attemptFailed && attempt < _tunnelRecoveryAttempts)
                {
                    await Task.Delay(_tunnelRecoveryInterval, recoveryToken)
                        .ConfigureAwait(false);
                }
            }

            await _operationGate.EnterAsync(recoveryToken)
                .ConfigureAwait(false);
            try
            {
                if (_tunnelRecovery.IsRecoveryCandidateCurrent(candidate) &&
                    AutomaticRecoverySafetyStateIsCurrent(
                        candidate.UserSession))
                {
                    _tunnelRecovery.MarkRecoveryExhausted(candidate);
                    _events.WriteFailure(
                        "tunnel_automatic_recovery_exhausted_protected");
                }
                else
                {
                    await DisconnectTunnelProtectedAsync(CancellationToken.None)
                        .ConfigureAwait(false);
                    _events.Write(
                        "tunnel_automatic_recovery_cancelled_safety_state");
                }
            }
            finally
            {
                _operationGate.Exit();
            }
        }
        catch (OperationCanceledException) when (
            !stoppingToken.IsCancellationRequested &&
            !_tunnelRecovery.IsRecoveryCandidateCurrent(candidate))
        {
            // An explicit safety action synchronously invalidated this
            // candidate. That action owns the protected teardown and UI state.
        }
    }

    private bool AutomaticRecoverySafetyStateIsCurrent(
        ValidatedOidcSession session) =>
        _authentication?.IsCurrentSession(session) == true &&
        _networkAvailability?.IsAvailable == true &&
        _devicePosture?.IsApplicationAccessCurrent(
            _timeProvider.GetUtcNow()) == true &&
        _protection.Snapshot.IsActive &&
        Volatile.Read(ref _emergencyContainmentActive) == 0 &&
        Volatile.Read(ref _ipcRejectionContainmentActive) == 0 &&
        Volatile.Read(ref _networkLossContained) == 0 &&
        Volatile.Read(ref _deviceBindingContainmentActive) == 0;

    private void StartNetworkMonitor()
    {
        if (_networkAvailability is null ||
            Interlocked.Exchange(ref _networkMonitorActive, 1) != 0)
        {
            return;
        }

        _networkAvailability.AvailabilityChanged +=
            OnNetworkAvailabilityChanged;
        try
        {
            _networkAvailability.Start();
            if (!_networkAvailability.IsAvailable)
            {
                QueueNetworkAvailabilityCheck();
            }
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or
                NetworkInformationException or PlatformNotSupportedException)
        {
            _networkAvailability.AvailabilityChanged -=
                OnNetworkAvailabilityChanged;
            Interlocked.Exchange(ref _networkMonitorActive, 0);
            _events.WriteFailure("network_availability_monitor_start_failed");
            throw new SecurityException(
                "The network-availability safety monitor could not start.",
                exception);
        }
    }

    private void StopNetworkMonitor()
    {
        if (_networkAvailability is null ||
            Interlocked.Exchange(ref _networkMonitorActive, 0) == 0)
        {
            return;
        }

        _networkAvailability.AvailabilityChanged -=
            OnNetworkAvailabilityChanged;
        try
        {
            _networkAvailability.Stop();
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or
                NetworkInformationException or PlatformNotSupportedException)
        {
            _events.WriteFailure("network_availability_monitor_stop_failed");
        }
    }

    private void OnNetworkAvailabilityChanged(bool isAvailable)
    {
        // This callback may run on a networking callback thread. It only
        // coalesces a signal; all confirmation and teardown work is performed
        // by the hosted-service loop.
        if (Volatile.Read(ref _networkMonitorActive) == 0)
        {
            return;
        }

        QueueNetworkAvailabilityCheck();
    }

    private void QueueNetworkAvailabilityCheck()
    {
        if (Interlocked.CompareExchange(
                ref _networkAvailabilityCheckPending,
                1,
                0) != 0)
        {
            return;
        }

        try
        {
            _networkAvailabilitySignal.Release();
        }
        catch (ObjectDisposedException)
        {
            // Dispose can race a late process-wide NetworkChange callback.
        }
    }

    private async Task MonitorNetworkAvailabilityAsync(
        CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _networkAvailabilitySignal.WaitAsync(
                        _networkAvailabilityPollInterval,
                        stoppingToken)
                    .ConfigureAwait(false);
                if (_networkAvailability?.IsAvailable == false &&
                    _networkLossConfirmationInterval > TimeSpan.Zero)
                {
                    await Task.Delay(
                            _networkLossConfirmationInterval,
                            stoppingToken)
                        .ConfigureAwait(false);
                }

                var available = _networkAvailability?.IsAvailable == true;
                Interlocked.Exchange(
                    ref _networkAvailabilityCheckPending,
                    0);
                if (available)
                {
                    if (Interlocked.Exchange(
                            ref _networkLossContained,
                            0) != 0)
                    {
                        _authentication?.RestoreAfterNetworkRecovery();
                    }
                    continue;
                }

                if (Interlocked.Exchange(ref _networkLossContained, 1) == 0)
                {
                    await ContainSafetyConditionAsync(
                            InteractiveSessionInvalidationReason
                                .NetworkUnavailable,
                            "network_unavailable_fail_closed_started",
                            "network_unavailable_fail_closed_completed",
                            CancellationToken.None)
                        .ConfigureAwait(false);
                }

                // A recovery notification can arrive while containment is in
                // flight and be coalesced with the loss notification.
                if (_networkAvailability?.IsAvailable == true)
                {
                    Interlocked.Exchange(ref _networkLossContained, 0);
                    _authentication?.RestoreAfterNetworkRecovery();
                }
            }
            catch (OperationCanceledException) when (
                stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or SecurityException or
                    UnauthorizedAccessException or IOException or Win32Exception)
            {
                Interlocked.Exchange(
                    ref _networkAvailabilityCheckPending,
                    0);
                _events.WriteFailure(
                    "network_unavailable_containment_failed_protected");
            }
        }
    }

    private async Task MonitorDeviceBindingAsync(
        CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested &&
               Volatile.Read(ref _deviceBindingContainmentActive) == 0)
        {
            try
            {
                await Task.Delay(_deviceBindingCheckInterval, stoppingToken)
                    .ConfigureAwait(false);
                await CheckDeviceBindingAsync(stoppingToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (
                stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private async Task CheckDeviceBindingAsync(
        CancellationToken cancellationToken)
    {
        if (_deviceBinding?.IsEnforced != true ||
            Volatile.Read(ref _deviceBindingContainmentActive) != 0)
        {
            return;
        }

        DeviceInstallationBindingInspection inspection;
        try
        {
            inspection = _deviceBinding.Inspect();
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or SecurityException or
                UnauthorizedAccessException or IOException or
                NetworkInformationException)
        {
            inspection = new DeviceInstallationBindingInspection(
                false,
                Guid.Empty,
                "device_install_binding_inspection_failed");
        }

        if (!inspection.IsValid &&
            string.Equals(
                inspection.StatusCode,
                "device_install_network_identity_mismatch",
                StringComparison.Ordinal) &&
            _deviceBinding.InspectApprovedNetworkAdapter() ==
                CommissionedNetworkAdapterStatus.AdapterUnavailable)
        {
            // A cable pull or Wi-Fi loss is a temporary network-loss event,
            // not a permanent fingerprint change. The network monitor still
            // tears down the tunnel and requires a fresh sign-in.
            return;
        }

        if (inspection.IsValid ||
            Interlocked.Exchange(
                ref _deviceBindingContainmentActive,
                1) != 0)
        {
            return;
        }

        var boundedStatus = BoundedDeviceBindingStatus(
            inspection.StatusCode);
        await ContainSafetyConditionAsync(
                InteractiveSessionInvalidationReason
                    .DeviceInstallationBindingInvalid,
                $"device_install_binding_fail_closed_{boundedStatus}",
                "device_install_binding_admin_review_required",
                CancellationToken.None)
            .ConfigureAwait(false);
    }

    private async Task ContainSafetyConditionAsync(
        InteractiveSessionInvalidationReason reason,
        string startEventCode,
        string completionEventCode,
        CancellationToken cancellationToken)
    {
        if (_authentication is null)
        {
            return;
        }

        await _safetyContainmentLock.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        try
        {
            _events.Write(startEventCode);
            _tunnelRecovery?.InvalidateRecovery();
            _operationGate.InvalidateActiveOperations();
            Task invalidation;
            try
            {
                // The production controller clears every locally usable
                // session before its first asynchronous server-revocation
                // wait, closing the reconnect race before tunnel teardown.
                invalidation = _authentication.InvalidateAllAsync(
                    reason,
                    CancellationToken.None);
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or SecurityException or
                    UnauthorizedAccessException or IOException or Win32Exception)
            {
                invalidation = Task.CompletedTask;
                _events.WriteFailure(
                    "interactive_session_invalidation_failed_protected");
            }

            await _operationGate.EnterAsync(CancellationToken.None)
                .ConfigureAwait(false);
            try
            {
                await DisconnectTunnelProtectedAsync(CancellationToken.None)
                    .ConfigureAwait(false);
            }
            finally
            {
                _operationGate.Exit();
            }
            try
            {
                await invalidation.ConfigureAwait(false);
            }
            catch (Exception exception) when (
                exception is InvalidOperationException or SecurityException or
                    UnauthorizedAccessException or IOException or Win32Exception)
            {
                _events.WriteFailure(
                    "interactive_session_revocation_failed_deferred");
            }

            _events.Write(completionEventCode);
        }
        finally
        {
            _safetyContainmentLock.Release();
        }
    }

    private static string BoundedDeviceBindingStatus(string statusCode) =>
        statusCode switch
        {
            "device_install_hostname_mismatch" => "hostname_mismatch",
            "device_install_network_identity_mismatch" =>
                "network_identity_mismatch",
            "device_install_package_identity_mismatch" =>
                "package_identity_mismatch",
            "device_install_binding_manifest_invalid" => "manifest_invalid",
            "device_install_binding_inspection_failed" =>
                "inspection_failed",
            "device_install_hostname_invalid" => "hostname_invalid",
            "windows_required" => "windows_required",
            _ => "inspection_failed",
        };

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        StopTunnelRecoveryMonitor();
        StopNetworkMonitor();
        _tunnelRecovery?.InvalidateRecovery();
        _operationGate.InvalidateActiveOperations();
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        await DisconnectTunnelProtectedAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task ContainTunnelAfterProtectionFailureAsync(
        CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _emergencyContainmentActive, 1) != 0)
        {
            return;
        }

        _events.Write("emergency_tunnel_containment_requested");
        _tunnelRecovery?.InvalidateRecovery();
        _operationGate.InvalidateActiveOperations();
        await DisconnectTunnelProtectedAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task DisconnectTunnelProtectedAsync(
        CancellationToken cancellationToken)
    {
        _tunnelRecovery?.InvalidateRecovery();
        try
        {
            await _tunnel.DisconnectAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or SecurityException or
            IOException or UnauthorizedAccessException or Win32Exception)
        {
            // Persistent WFP filters remain installed. A failed external
            // driver teardown must never turn into a kill-switch removal.
            _events.Write("tunnel_shutdown_failed_protected");
        }
    }

    public override void Dispose()
    {
        StopTunnelRecoveryMonitor();
        StopNetworkMonitor();
        base.Dispose();
        if (_ownsProtection)
        {
            _protection.Dispose();
        }

        if (_ownsOperationGate)
        {
            _operationGate.Dispose();
        }

        _networkAvailabilitySignal.Dispose();
        _safetyContainmentLock.Dispose();
        _tunnelRecoverySignal.Dispose();
    }
}
