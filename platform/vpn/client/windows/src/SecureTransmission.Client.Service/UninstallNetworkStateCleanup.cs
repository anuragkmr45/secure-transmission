using System.ComponentModel;
using System.Diagnostics;
using System.Security;

namespace SecureTransmission.Client.Service;

internal sealed record UninstallNetworkStateCleanupResult(
    bool IsValid,
    bool DnsResetToDhcp,
    bool TunnelProfileRemoved,
    int TerminatedTunnelProcessCount,
    string StatusCode);

internal interface IUninstallTunnelProfileCleanup
{
    Task<(bool Removed, int TerminatedProcessCount)> RemoveAsync(
        Ikev2IpsecDriverConfiguration configuration,
        CancellationToken cancellationToken);
}

internal sealed class UninstallNetworkStateCleanup
{
    private readonly INetshCommandRunner _netsh;
    private readonly IUninstallTunnelProfileCleanup _tunnel;

    public UninstallNetworkStateCleanup()
        : this(new NetshCommandRunner(), new WindowsUninstallTunnelProfileCleanup())
    {
    }

    internal UninstallNetworkStateCleanup(
        INetshCommandRunner netsh,
        IUninstallTunnelProfileCleanup tunnel)
    {
        _netsh = netsh ?? throw new ArgumentNullException(nameof(netsh));
        _tunnel = tunnel ?? throw new ArgumentNullException(nameof(tunnel));
    }

    public async Task<UninstallNetworkStateCleanupResult> RestoreAsync(
        ValidatedClientServiceConfiguration configuration,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var dnsReset = false;
        var tunnelRemoved = false;
        var terminatedProcesses = 0;
        var firstFailure = string.Empty;

        try
        {
            var dns = new WindowsProtectedDnsController(
                configuration.ProtectedDnsConfiguration,
                _netsh);
            await dns.DisableAsync(cancellationToken).ConfigureAwait(false);
            dnsReset = true;
        }
        catch (Exception exception) when (
            exception is SecurityException or InvalidOperationException or
                IOException or UnauthorizedAccessException or
                OperationCanceledException)
        {
            firstFailure = exception is OperationCanceledException
                ? "uninstall_dns_reset_cancelled"
                : "uninstall_dns_reset_failed";
        }

        try
        {
            var result = await _tunnel.RemoveAsync(
                    configuration.Ikev2IpsecConfiguration,
                    cancellationToken)
                .ConfigureAwait(false);
            tunnelRemoved = result.Removed;
            terminatedProcesses = result.TerminatedProcessCount;
            if (!tunnelRemoved && string.IsNullOrEmpty(firstFailure))
            {
                firstFailure = "uninstall_tunnel_profile_removal_failed";
            }
        }
        catch (Exception exception) when (
            exception is SecurityException or InvalidOperationException or
                IOException or UnauthorizedAccessException or
                OperationCanceledException or Win32Exception)
        {
            if (string.IsNullOrEmpty(firstFailure))
            {
                firstFailure = exception is OperationCanceledException
                    ? "uninstall_tunnel_cleanup_cancelled"
                    : "uninstall_tunnel_cleanup_failed";
            }
        }

        var valid = dnsReset && tunnelRemoved;
        return new UninstallNetworkStateCleanupResult(
            valid,
            dnsReset,
            tunnelRemoved,
            terminatedProcesses,
            valid ? "ok" : firstFailure);
    }
}

internal sealed class WindowsUninstallTunnelProfileCleanup
    : IUninstallTunnelProfileCleanup
{
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(30);

    public async Task<(bool Removed, int TerminatedProcessCount)> RemoveAsync(
        Ikev2IpsecDriverConfiguration configuration,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        configuration.Validate();
        var profileRemoved = await TryRemoveProfileAsync(
                configuration,
                cancellationToken)
            .ConfigureAwait(false);
        using var processCleanupTimeout = new CancellationTokenSource(
            CommandTimeout);
        var terminated = await TerminateManagedProcessesAsync(
                configuration.FullExecutablePath,
                processCleanupTimeout.Token)
            .ConfigureAwait(false);
        return (profileRemoved, terminated);
    }

    private static async Task<bool> TryRemoveProfileAsync(
        Ikev2IpsecDriverConfiguration configuration,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        timeout.CancelAfter(CommandTimeout);
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = configuration.FullExecutablePath,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(
                    configuration.FullExecutablePath),
            },
        };
        process.StartInfo.ArgumentList.Add("disconnect");
        process.StartInfo.ArgumentList.Add("--profile-name");
        process.StartInfo.ArgumentList.Add(configuration.ProfileName);
        try
        {
            if (!process.Start())
            {
                return false;
            }

            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return process.ExitCode == 0;
        }
        catch (Exception exception) when (
            exception is Win32Exception or OperationCanceledException or
                InvalidOperationException or IOException or
                UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static async Task<int> TerminateManagedProcessesAsync(
        string expectedExecutablePath,
        CancellationToken cancellationToken)
    {
        var terminated = 0;
        var processName = Path.GetFileNameWithoutExtension(expectedExecutablePath);
        foreach (var candidate in Process.GetProcessesByName(processName))
        {
            using (candidate)
            {
                string? actualPath;
                try
                {
                    actualPath = candidate.MainModule?.FileName;
                }
                catch (Exception exception) when (
                    exception is Win32Exception or InvalidOperationException or
                        NotSupportedException)
                {
                    throw new SecurityException(
                        "A managed tunnel process could not be identified.",
                        exception);
                }

                if (!string.Equals(
                        Path.GetFullPath(actualPath ?? string.Empty),
                        expectedExecutablePath,
                        StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!candidate.HasExited)
                {
                    candidate.Kill(entireProcessTree: true);
                    await candidate.WaitForExitAsync(cancellationToken)
                        .ConfigureAwait(false);
                    terminated++;
                }
            }
        }

        return terminated;
    }
}
