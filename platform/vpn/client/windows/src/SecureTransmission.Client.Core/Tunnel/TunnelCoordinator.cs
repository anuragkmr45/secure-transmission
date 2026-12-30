using SecureTransmission.Client.Security;

namespace SecureTransmission.Client.Tunnel;

public enum ClientConnectionState
{
    DisconnectedProtected,
    ApplyingProtection,
    Connecting,
    Connected,
    Disconnecting,
    FaultedProtected,
    RecoveringProtected,
    RecoveryExhaustedProtected,
}

public enum TunnelTransportProtocol
{
    Ikev2,
    Tcp,
    Udp,
}

public sealed record TunnelGatewayEndpoint(
    string GatewayId,
    string Address,
    ushort Port,
    TunnelTransportProtocol Protocol);

/// <summary>
/// Describes why an exact physical-network TCP endpoint must remain reachable
/// while the kill switch is active. These roles are deliberately separate
/// from tunnel gateways and determine which exact executable-path inventory
/// may use the endpoint at the WFP ALE authorization layers.
/// </summary>
public enum ControlEndpointRole
{
    PolicyControlPlane,
    OidcBackChannel,
    OidcInteractiveBrowser,
    TunnelBroker,
    TunnelAdmission,
    DeviceEnrollment,
    CertificateRenewal,
    CertificateTrust,
}

public sealed record ControlEndpoint(
    ControlEndpointRole Role,
    string Address,
    ushort Port);

public sealed record BootstrapDnsEndpoint(string Address);

/// <summary>
/// Assigns an exact executable path to one narrowly defined pre-tunnel network
/// role. WFP application identities are derived from these paths when filters
/// are installed; the signed installer and executable-signature inventory are
/// separate release controls.
/// </summary>
public enum KillSwitchApplicationRole
{
    ClientService,
    TunnelTransport,
    DnsResolver,
    OidcInteractiveBrowser,
}

public sealed record KillSwitchApplicationPath(
    KillSwitchApplicationRole Role,
    string ExecutablePath);

public sealed record FailClosedNetworkPolicy(
    long PolicyGeneration,
    IReadOnlyList<TunnelGatewayEndpoint> TunnelGatewayEndpoints,
    IReadOnlyList<ControlEndpoint> ControlEndpoints,
    IReadOnlyList<BootstrapDnsEndpoint> BootstrapDnsEndpoints,
    IReadOnlyList<KillSwitchApplicationPath> ApplicationPaths,
    IReadOnlyList<string> ProtectedNetworks,
    uint TunnelInterfaceIndex,
    bool ProtectedResolverEstablished,
    IReadOnlyList<string> ProtectedDnsServers);

/// <summary>
/// The deliberately smaller policy installed before a machine is commissioned.
/// It has no tunnel gateway or protected-application permit surface: only exact
/// enrollment/trust/control-plane tuples, bootstrap DNS, DHCP, and loopback are
/// reachable. The normal commissioned policy replaces it atomically.
/// </summary>
public sealed record PreEnrollmentNetworkPolicy(
    long PolicyGeneration,
    IReadOnlyList<ControlEndpoint> ControlEndpoints,
    IReadOnlyList<BootstrapDnsEndpoint> BootstrapDnsEndpoints,
    IReadOnlyList<KillSwitchApplicationPath> ApplicationPaths);

public sealed class BoundTunnelAssertion
{
    public BoundTunnelAssertion(
        Guid tunnelInstanceId,
        Guid applicationId,
        string gatewayId,
        string clientNonce,
        Guid deviceId,
        string certificateThumbprintSha256,
        ReadOnlyMemory<byte> value,
        IReadOnlyList<string>? protectedNetworks = null,
        IReadOnlyList<string>? protectedDnsServers = null)
    {
        TunnelInstanceId = tunnelInstanceId;
        ApplicationId = applicationId;
        GatewayId = gatewayId;
        ClientNonce = clientNonce;
        DeviceId = deviceId;
        CertificateThumbprintSha256 = certificateThumbprintSha256;
        Value = value;
        ProtectedNetworks = Array.AsReadOnly(
            protectedNetworks?.ToArray() ?? []);
        ProtectedDnsServers = Array.AsReadOnly(
            protectedDnsServers?.ToArray() ?? []);
    }

    public Guid TunnelInstanceId { get; }

    public Guid ApplicationId { get; }

    public string GatewayId { get; }

    public string ClientNonce { get; }

    public Guid DeviceId { get; }

    public string CertificateThumbprintSha256 { get; }

    public ReadOnlyMemory<byte> Value { get; }

    /// <summary>
    /// Exact protected traffic selectors signed into this one-use assertion.
    /// The coordinator requires these to equal the locally commissioned
    /// policy before either WFP or the tunnel driver is invoked.
    /// </summary>
    public IReadOnlyList<string> ProtectedNetworks { get; }

    /// <summary>
    /// Exact protected resolver addresses signed into this assertion. They
    /// are deliberately carried separately from local configuration so a
    /// broker or gateway configuration drift fails closed.
    /// </summary>
    public IReadOnlyList<string> ProtectedDnsServers { get; }

    public override string ToString() =>
        $"BoundTunnelAssertion {{ TunnelInstanceId = {TunnelInstanceId}, ApplicationId = {ApplicationId}, GatewayId = {GatewayId}, DeviceId = {DeviceId}, <assertion-and-nonce-redacted> }}";
}

public sealed record TunnelConnectionPlan(
    BoundTunnelAssertion TunnelAssertion,
    TunnelGatewayEndpoint GatewayEndpoint,
    string ApprovedSecurityProfileId,
    string ExpectedGatewayIdentity)
{
    public Guid TunnelInstanceId => TunnelAssertion.TunnelInstanceId;

    public Guid ApplicationId => TunnelAssertion.ApplicationId;
}

public sealed record NegotiatedTunnelEvidence(
    Guid TunnelInstanceId,
    Guid ApplicationId,
    TunnelGatewayEndpoint GatewayEndpoint,
    string SecurityProfileId,
    string AuthenticatedGatewayIdentity,
    uint InterfaceIndex,
    string? PrimaryKeyExchange = null,
    string? AdditionalKeyExchange = null,
    string? TrafficCipher = null,
    bool ApprovedProposalMatched = false,
    bool DowngradeRejectionRecorded = false);

public sealed record WfpProtectionHealth(
    bool IsActive,
    long ExpectedPolicyGeneration,
    IReadOnlyCollection<long> ObservedPolicyGenerations,
    string StatusCode);

public interface IWfpController
{
    /// <summary>
    /// Atomically applies or replaces fail-closed Windows Filtering Platform
    /// policy. There is intentionally no general-purpose "remove" operation;
    /// only the signed elevated uninstaller may remove protection.
    /// </summary>
    Task ApplyFailClosedAsync(
        FailClosedNetworkPolicy policy,
        CancellationToken cancellationToken);

    /// <summary>
    /// Verifies that the complete commissioned fail-closed inventory remains
    /// present. Implementations that cannot verify must report inactive.
    /// </summary>
    Task<WfpProtectionHealth> InspectFailClosedAsync(
        FailClosedNetworkPolicy policy,
        CancellationToken cancellationToken) =>
        Task.FromResult(
            new WfpProtectionHealth(
                false,
                policy.PolicyGeneration,
                [],
                "wfp_health_verification_unavailable"));
}

public interface ITunnelDriver
{
    /// <summary>
    /// Starts an externally reviewed tunnel implementation using a signed,
    /// administrator-approved profile. This API does not accept raw directives
    /// or cryptographic key material from the UI.
    /// </summary>
    Task<NegotiatedTunnelEvidence> ConnectAsync(
        TunnelConnectionPlan plan,
        CancellationToken cancellationToken);

    Task DisconnectAsync(CancellationToken cancellationToken);
}

public interface IProtectedDnsController
{
    Task EnableAsync(CancellationToken cancellationToken);

    Task DisableAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Orders WFP, tunnel, and protected-DNS changes so every failure state remains
/// fail closed. A disconnect never removes the protected-network block.
/// </summary>
public sealed class TunnelCoordinator : IAsyncDisposable
{
    private const int MaximumTunnelAssertionBytes = 32 * 1024;
    private readonly IWfpController _wfp;
    private readonly ITunnelDriver _tunnel;
    private readonly IProtectedDnsController _dns;
    private readonly SemaphoreSlim _transitionLock = new(1, 1);
    private FailClosedNetworkPolicy? _disconnectedPolicy;
    private bool _tunnelPolicyMayBeActive;
    private bool _disposed;

    public TunnelCoordinator(
        IWfpController wfp,
        ITunnelDriver tunnel,
        IProtectedDnsController dns)
    {
        _wfp = wfp;
        _tunnel = tunnel;
        _dns = dns;
    }

    public ClientConnectionState State { get; private set; } =
        ClientConnectionState.DisconnectedProtected;

    public NegotiatedTunnelEvidence? CurrentEvidence { get; private set; }

    public async Task ConnectAsync(
        FailClosedNetworkPolicy networkPolicy,
        TunnelConnectionPlan connectionPlan,
        CancellationToken cancellationToken = default)
    {
        Validate(networkPolicy, connectionPlan);
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _transitionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (State == ClientConnectionState.Connected)
            {
                throw new InvalidOperationException("The tunnel is already connected.");
            }

            _disconnectedPolicy = networkPolicy;
            State = ClientConnectionState.ApplyingProtection;
            await _wfp.ApplyFailClosedAsync(networkPolicy, cancellationToken).ConfigureAwait(false);
            var protectionHealth = await _wfp.InspectFailClosedAsync(
                networkPolicy,
                cancellationToken).ConfigureAwait(false);
            VerifyFailClosedProtection(networkPolicy, protectionHealth);

            State = ClientConnectionState.Connecting;
            var evidence = await _tunnel.ConnectAsync(
                connectionPlan,
                cancellationToken).ConfigureAwait(false);
            VerifyNegotiatedSecurity(connectionPlan, evidence);

            var connectedPolicy = networkPolicy with
            {
                TunnelInterfaceIndex = evidence.InterfaceIndex,
            };
            _tunnelPolicyMayBeActive = true;
            await _wfp.ApplyFailClosedAsync(connectedPolicy, cancellationToken)
                .ConfigureAwait(false);
            protectionHealth = await _wfp.InspectFailClosedAsync(
                connectedPolicy,
                cancellationToken).ConfigureAwait(false);
            VerifyFailClosedProtection(connectedPolicy, protectionHealth);

            await _dns.EnableAsync(cancellationToken).ConfigureAwait(false);
            CurrentEvidence = evidence;
            State = ClientConnectionState.Connected;
        }
        catch
        {
            CurrentEvidence = null;
            await BestEffortDisableDnsAndTunnelAsync().ConfigureAwait(false);
            State = ClientConnectionState.FaultedProtected;
            throw;
        }
        finally
        {
            _transitionLock.Release();
        }
    }

    public async Task DisconnectAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _transitionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            CurrentEvidence = null;
            State = ClientConnectionState.Disconnecting;
            await _dns.DisableAsync(cancellationToken).ConfigureAwait(false);
            await RestoreDisconnectedProtectionAsync(cancellationToken)
                .ConfigureAwait(false);
            await _tunnel.DisconnectAsync(cancellationToken).ConfigureAwait(false);
            State = ClientConnectionState.DisconnectedProtected;
        }
        catch
        {
            CurrentEvidence = null;
            await BestEffortDisableDnsAndTunnelAsync().ConfigureAwait(false);
            State = ClientConnectionState.FaultedProtected;
            throw;
        }
        finally
        {
            _transitionLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        await _transitionLock.WaitAsync().ConfigureAwait(false);
        try
        {
            CurrentEvidence = null;
            await BestEffortDisableDnsAndTunnelAsync().ConfigureAwait(false);
            _disposed = true;
        }
        finally
        {
            _transitionLock.Release();
            _transitionLock.Dispose();
        }

        GC.SuppressFinalize(this);
    }

    private static void Validate(
        FailClosedNetworkPolicy networkPolicy,
        TunnelConnectionPlan connectionPlan)
    {
        ArgumentNullException.ThrowIfNull(networkPolicy);
        ArgumentNullException.ThrowIfNull(connectionPlan);
        WfpKillSwitchRuleCompiler.Validate(networkPolicy);

        if (networkPolicy.TunnelInterfaceIndex != 0)
        {
            throw new ArgumentException(
                "A tunnel connection must start from the disconnected fail-closed policy.",
                nameof(networkPolicy));
        }

        if (connectionPlan.TunnelAssertion is null ||
            connectionPlan.TunnelInstanceId == Guid.Empty ||
            connectionPlan.ApplicationId == Guid.Empty ||
            connectionPlan.TunnelAssertion.Value.IsEmpty ||
            connectionPlan.TunnelAssertion.Value.Length > MaximumTunnelAssertionBytes ||
            connectionPlan.TunnelAssertion.DeviceId == Guid.Empty ||
            !IsCanonicalTunnelNonce(connectionPlan.TunnelAssertion.ClientNonce) ||
            !IsSha256Thumbprint(
                connectionPlan.TunnelAssertion.CertificateThumbprintSha256) ||
            !connectionPlan.TunnelAssertion.ProtectedNetworks.SequenceEqual(
                networkPolicy.ProtectedNetworks,
                StringComparer.Ordinal) ||
            !connectionPlan.TunnelAssertion.ProtectedDnsServers.SequenceEqual(
                networkPolicy.ProtectedDnsServers,
                StringComparer.Ordinal) ||
            connectionPlan.GatewayEndpoint is null ||
            !networkPolicy.TunnelGatewayEndpoints.Contains(connectionPlan.GatewayEndpoint) ||
            !string.Equals(
                connectionPlan.TunnelAssertion.GatewayId,
                connectionPlan.GatewayEndpoint.GatewayId,
                StringComparison.Ordinal) ||
            !string.Equals(
                connectionPlan.ExpectedGatewayIdentity,
                connectionPlan.GatewayEndpoint.GatewayId,
                StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(connectionPlan.ApprovedSecurityProfileId) ||
            string.IsNullOrWhiteSpace(connectionPlan.ExpectedGatewayIdentity))
        {
            throw new ArgumentException("A complete tunnel connection plan is required.");
        }
    }

    private static void VerifyNegotiatedSecurity(
        TunnelConnectionPlan plan,
        NegotiatedTunnelEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (evidence.TunnelInstanceId != plan.TunnelInstanceId ||
            evidence.ApplicationId == Guid.Empty ||
            evidence.ApplicationId != plan.ApplicationId ||
            evidence.GatewayEndpoint != plan.GatewayEndpoint ||
            !string.Equals(
                evidence.SecurityProfileId,
                plan.ApprovedSecurityProfileId,
                StringComparison.Ordinal) ||
            !string.Equals(
                evidence.AuthenticatedGatewayIdentity,
                plan.ExpectedGatewayIdentity,
                StringComparison.Ordinal) ||
            (evidence.AdditionalKeyExchange is not null &&
             (!string.Equals(
                  evidence.PrimaryKeyExchange,
                  "X25519",
                  StringComparison.Ordinal) ||
              !string.Equals(
                  evidence.AdditionalKeyExchange,
                  "ML-KEM-768",
                  StringComparison.Ordinal) ||
              !string.Equals(
                  evidence.TrafficCipher,
                  "AES-256-GCM",
                  StringComparison.Ordinal) ||
              !evidence.ApprovedProposalMatched ||
              !evidence.DowngradeRejectionRecorded)) ||
            evidence.InterfaceIndex == 0)
        {
            throw new SecurityInvariantException(
                "The tunnel driver did not prove the exact approved security profile and gateway identity.");
        }
    }

    private static void VerifyFailClosedProtection(
        FailClosedNetworkPolicy networkPolicy,
        WfpProtectionHealth health)
    {
        ArgumentNullException.ThrowIfNull(health);
        if (!health.IsActive ||
            health.ExpectedPolicyGeneration != networkPolicy.PolicyGeneration ||
            health.ObservedPolicyGenerations.Count != 1 ||
            !health.ObservedPolicyGenerations.Contains(
                networkPolicy.PolicyGeneration))
        {
            throw new SecurityInvariantException(
                "The complete fail-closed WFP policy could not be verified.");
        }
    }

    private static bool IsCanonicalTunnelNonce(string value)
    {
        if (string.IsNullOrEmpty(value) ||
            value.Length is < 43 or > 171 ||
            value.Any(character =>
                !char.IsAsciiLetterOrDigit(character) &&
                character is not ('-' or '_')))
        {
            return false;
        }

        byte[]? decoded = null;
        try
        {
            var padding = (value.Length % 4) switch
            {
                0 => string.Empty,
                2 => "==",
                3 => "=",
                _ => null,
            };
            if (padding is null)
            {
                return false;
            }

            decoded = Convert.FromBase64String(
                value.Replace('-', '+').Replace('_', '/') + padding);
            return decoded.Length is >= 32 and <= 128 &&
                   string.Equals(
                       Convert.ToBase64String(decoded)
                           .TrimEnd('=')
                           .Replace('+', '-')
                           .Replace('/', '_'),
                       value,
                       StringComparison.Ordinal);
        }
        catch (FormatException)
        {
            return false;
        }
        finally
        {
            if (decoded is not null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(decoded);
            }
        }
    }

    private static bool IsSha256Thumbprint(string value) =>
        value is not null &&
        value.Length == 64 &&
        value.All(char.IsAsciiHexDigit);

    private async Task BestEffortDisableDnsAndTunnelAsync()
    {
        try
        {
            await _dns.DisableAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Continue to tunnel teardown. The WFP block remains in force.
        }

        if (_tunnelPolicyMayBeActive)
        {
            try
            {
                await RestoreDisconnectedProtectionAsync(CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch
            {
                // The last atomically committed WFP policy remains in force.
            }
        }

        try
        {
            await _tunnel.DisconnectAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // WFP remains in force even if the external tunnel driver is stuck.
        }
    }

    private async Task RestoreDisconnectedProtectionAsync(
        CancellationToken cancellationToken)
    {
        if (!_tunnelPolicyMayBeActive || _disconnectedPolicy is null)
        {
            return;
        }

        await _wfp.ApplyFailClosedAsync(_disconnectedPolicy, cancellationToken)
            .ConfigureAwait(false);
        var protectionHealth = await _wfp.InspectFailClosedAsync(
            _disconnectedPolicy,
            cancellationToken).ConfigureAwait(false);
        VerifyFailClosedProtection(_disconnectedPolicy, protectionHealth);
        _tunnelPolicyMayBeActive = false;
    }
}
