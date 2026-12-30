using System.Net;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.ComponentModel;
using Microsoft.Win32;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SecureTransmission.Client.Enrollment;
using SecureTransmission.Client.Ipc;
using SecureTransmission.Client.Platform.Windows.Authentication;
using SecureTransmission.Client.Platform.Windows.Broker;
using SecureTransmission.Client.Platform.Windows.Enrollment;
using SecureTransmission.Client.Platform.Windows.Firewall;
using SecureTransmission.Client.Platform.Windows.Ipc;
using SecureTransmission.Client.Platform.Windows.Security;
using SecureTransmission.Client.Security;
using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Service;

internal static class Program
{
    private const int ConfigurationError = 78;
    private const string ServiceName = "Secure Transmission VPN Client";
    private static readonly JsonSerializerOptions LocalEnrollmentJsonOptions =
        new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 1 &&
            string.Equals(args[0], "--self-check", StringComparison.Ordinal))
        {
            return SelfCheck();
        }

        if (args.Length is 1 or 2 &&
            string.Equals(args[0], "--wfp-self-check", StringComparison.Ordinal))
        {
            return WfpSelfCheck(
                args.Length == 2
                    ? args[1]
                    : DefaultConfigurationPath());
        }

        if (args.Length == 1 &&
            string.Equals(
                args[0],
                "--wfp-enumeration-self-check",
                StringComparison.Ordinal))
        {
            return WfpEnumerationSelfCheck();
        }

        if (args.Length is 1 or 2 &&
            string.Equals(
                args[0],
                "--wfp-policy-transaction-self-check",
                StringComparison.Ordinal))
        {
            return WfpPolicyTransactionSelfCheck(
                args.Length == 2
                    ? args[1]
                    : DefaultConfigurationPath());
        }

        if (args.Length == 1 &&
            string.Equals(
                args[0],
                "--wfp-uninstall-cleanup",
                StringComparison.Ordinal))
        {
            return await WfpUninstallCleanupAsync()
                .ConfigureAwait(false);
        }

        if (args.Length == 1 &&
            string.Equals(
                args[0],
                "--wfp-break-glass-cleanup",
                StringComparison.Ordinal))
        {
            return await WfpBreakGlassCleanupAsync()
                .ConfigureAwait(false);
        }

        if (args.Length == 1 &&
            string.Equals(
                args[0],
                "--generic-wfp-uninstall-cleanup",
                StringComparison.Ordinal))
        {
            return await GenericWfpUninstallCleanupAsync()
                .ConfigureAwait(false);
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--authorize-uninstall",
                StringComparison.Ordinal))
        {
            return AuthorizeUninstall(args[1]);
        }

        if (args.Length is >= 1 and <= 3 &&
            string.Equals(
                args[0],
                "--verify-install-device-binding",
                StringComparison.Ordinal))
        {
            return VerifyInstallDeviceBinding(
                args.Length == 2
                    ? args[1]
                    : args.Length == 3
                        ? args[1]
                        : DefaultDeviceBindingManifestPath(),
                args.Length == 3 ? args[2] : null);
        }

        if (args.Length is 1 or 2 &&
            string.Equals(
                args[0],
                "--executable-inventory-self-check",
                StringComparison.Ordinal))
        {
            return ExecutableInventorySelfCheck(
                args.Length == 2
                    ? args[1]
                    : DefaultConfigurationPath());
        }

        if (args.Length is 1 or 2 &&
            string.Equals(
                args[0],
                "--service-context-self-check",
                StringComparison.Ordinal))
        {
            return ServiceContextSelfCheck(
                args.Length == 2
                    ? args[1]
                    : DefaultConfigurationPath());
        }

        if (args.Length is 1 or 2 &&
            string.Equals(
                args[0],
                "--tpm-key-self-check",
                StringComparison.Ordinal))
        {
            return await TpmKeySelfCheck(
                    args.Length == 2
                        ? args[1]
                        : DefaultConfigurationPath())
                .ConfigureAwait(false);
        }

        if (args.Length is 1 or 2 &&
            string.Equals(
                args[0],
                "--wts-session-self-check",
                StringComparison.Ordinal))
        {
            return WtsSessionSelfCheck(
                args.Length == 2
                    ? args[1]
                    : DefaultConfigurationPath());
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--ipc-readiness-self-check",
                StringComparison.Ordinal))
        {
            return await IpcReadinessSelfCheckAsync(args[1])
                .ConfigureAwait(false);
        }

        if (args.Length == 3 &&
            string.Equals(
                args[0],
                "--validate-installer-manifest",
                StringComparison.Ordinal))
        {
            return ValidateInstallerManifest(args[1], args[2]);
        }

        if (args.Length == 2 &&
            string.Equals(args[0], "--validate-config", StringComparison.Ordinal))
        {
            return ValidateConfiguration(args[1]);
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--validate-config-content",
                StringComparison.Ordinal))
        {
            return ValidateConfigurationContent(args[1]);
        }

        if (args.Length == 1 &&
            string.Equals(
                args[0],
                "--validate-config-content-stdin",
                StringComparison.Ordinal))
        {
            return ValidateConfigurationContentFromStandardInput();
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--validate-config-content-base64",
                StringComparison.Ordinal))
        {
            return ValidateConfigurationContentBase64(args[1]);
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--enroll-local-validation",
                StringComparison.Ordinal))
        {
            return await EnrollLocalValidationAsync(args[1])
                .ConfigureAwait(false);
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--validate-pre-enrollment-config",
                StringComparison.Ordinal))
        {
            return ValidatePreEnrollmentConfiguration(args[1]);
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--local-enrollment-network-self-check",
                StringComparison.Ordinal))
        {
            return await LocalEnrollmentNetworkSelfCheckAsync(args[1])
                .ConfigureAwait(false);
        }

        if (args.Length == 2 &&
            string.Equals(
                args[0],
                "--pre-enrollment-wfp-self-check",
                StringComparison.Ordinal))
        {
            return await PreEnrollmentWfpSelfCheckAsync(args[1])
                .ConfigureAwait(false);
        }

        if (args.Length == 4 &&
            string.Equals(
                args[0],
                "--enroll-generic-pre-enrollment",
                StringComparison.Ordinal))
        {
            return await EnrollGenericPreEnrollmentAsync(
                    args[1],
                    args[2],
                    args[3])
                .ConfigureAwait(false);
        }

        string configurationPath;
        if (args.Length == 0)
        {
            configurationPath = DefaultConfigurationPath();
            if (!File.Exists(configurationPath) &&
                File.Exists(DefaultPreEnrollmentConfigurationPath()))
            {
                return await RunPreEnrollmentServiceAsync(
                        DefaultPreEnrollmentConfigurationPath())
                    .ConfigureAwait(false);
            }
        }
        else if (args.Length == 2 &&
                 string.Equals(args[0], "--config", StringComparison.Ordinal))
        {
            configurationPath = args[1];
        }
        else
        {
            Console.Error.WriteLine(
                "Secure Transmission VPN Client refused to start: invalid service arguments.");
            return ConfigurationError;
        }

        IHost? host = null;
        try
        {
            var builder = Host.CreateApplicationBuilder(args: []);
            builder.Services.AddWindowsService(options =>
            {
                options.ServiceName = ServiceName;
            });
            ConfigureServices(
                builder.Services,
                () => LoadRuntimeConfiguration(configurationPath));
            host = builder.Build();
            await host.RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (ServiceConfigurationException exception)
        {
            TryWriteFatalStartupEvent(exception.SafeCode);
            await TryStopAfterPermanentStartupFailureAsync(host)
                .ConfigureAwait(false);
            Console.Error.WriteLine(
                $"Secure Transmission VPN Client refused to start: {exception.SafeCode}.");
            return ConfigurationError;
        }
        catch (Exception exception)
        {
            var safeCode = ServiceStartupFailureCode.For(exception);
            TryWriteFatalStartupEvent(safeCode);
            Console.Error.WriteLine(
                $"Secure Transmission VPN Client refused to start: {safeCode}.");
            return ConfigurationError;
        }
        finally
        {
            host?.Dispose();
        }
    }

    private static async Task TryStopAfterPermanentStartupFailureAsync(IHost? host)
    {
        if (host is null)
        {
            return;
        }

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await host.StopAsync(deadline.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is OperationCanceledException or InvalidOperationException)
        {
        }
    }

    internal static void ConfigureServices(
        IServiceCollection services,
        ValidatedClientServiceConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ConfigureServices(services, () => configuration);
    }

    internal static void ConfigureServices(
        IServiceCollection services,
        Func<ValidatedClientServiceConfiguration> configurationFactory)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configurationFactory);
        services.AddSingleton(_ => configurationFactory());
        services.AddSingleton<IServiceEventSink, LoggingServiceEventSink>();
        services.AddSingleton<ClientSafetyOperationGate>();
        services.AddSingleton<IDeviceInstallationBindingMonitor>(provider =>
        {
            var configuration = provider.GetRequiredService<
                ValidatedClientServiceConfiguration>();
            return new OptionalDeviceInstallationBindingMonitor(
                DefaultDeviceBindingManifestPath(),
                configuration.Source.DeviceId,
                allowUnboundPackage:
                    IsGenericUnboundPackageInstallation());
        });
        services.AddSingleton<INetworkAvailabilitySource>(provider =>
            new SystemNetworkAvailabilitySource(
                provider.GetRequiredService<
                    IDeviceInstallationBindingMonitor>()));
        services.AddSingleton<WindowsFilteringPlatformKillSwitch>();
        services.AddSingleton<IWfpController>(provider =>
            provider.GetRequiredService<WindowsFilteringPlatformKillSwitch>());
        services.AddSingleton(provider =>
            new WfpProtectionState(
                provider.GetRequiredService<ValidatedClientServiceConfiguration>()
                    .Source.NetworkPolicy.PolicyGeneration));
        services.AddSingleton(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new WfpProtectionReconciler(
                provider.GetRequiredService<IWfpController>(),
                configuration.Source.NetworkPolicy,
                provider.GetRequiredService<WfpProtectionState>());
        });

        services.AddSingleton(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return PinnedHttpClientFactory.CreateClient(
                configuration.OidcTlsPolicy);
        });
        services.AddSingleton<IMachineTunnelCertificateSource>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new LocalMachineTunnelCertificateSource(
                configuration.MachineCertificateConfiguration ??
                throw new ServiceConfigurationException(
                    "machine_certificate_selector_unavailable"));
        });
        services.AddSingleton<IDeviceControlPlaneClient>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new MutualTlsDeviceControlPlaneClient(
                configuration.Source.DeviceId,
                provider.GetRequiredService<IMachineTunnelCertificateSource>(),
                configuration.BrokerConfiguration,
                configuration.OidcPolicy.EffectiveAccessPortalUri);
        });
        services.AddSingleton(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new OidcProtocolClient(
                provider.GetRequiredService<HttpClient>(),
                configuration.OidcTlsPolicy,
                configuration.OidcPolicy);
        });
        services.AddSingleton(provider =>
            new OidcTokenValidator(
                provider.GetRequiredService<ValidatedClientServiceConfiguration>()
                    .OidcPolicy,
                provider.GetRequiredService<ValidatedClientServiceConfiguration>()
                    .OidcTlsPolicy));
        services.AddSingleton<IOidcLoopbackCallbackListener,
            WindowsLoopbackOidcCallbackListener>();
        services.AddSingleton<IInteractiveOidcSessionController>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new OidcInteractiveSessionController(
                provider.GetRequiredService<OidcProtocolClient>(),
                provider.GetRequiredService<OidcTokenValidator>(),
                provider.GetRequiredService<IOidcLoopbackCallbackListener>(),
                configuration.OidcPolicy,
                provider.GetRequiredService<IDeviceControlPlaneClient>(),
                provider.GetRequiredService<HttpClient>(),
                provider.GetRequiredService<IServiceEventSink>(),
                provider.GetRequiredService<WfpProtectionReconciler>(),
                provider.GetRequiredService<IOidcBrokerSessionBridge>(),
                new LocalMachineProtectedBrokerSessionRevocationStore(
                    LocalMachineProtectedBrokerSessionRevocationStore
                        .DefaultPath()));
        });

        services.AddSingleton<IOidcBrokerSessionBridge>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new OidcBrokerSessionBridge(
                configuration.Source.DeviceId,
                provider.GetRequiredService<IMachineTunnelCertificateSource>(),
                configuration.BrokerConfiguration);
        });
        services.AddSingleton<IDeviceKeyStore, CngTpmDeviceKeyStore>();
        services.AddSingleton<ITpmAttestationProvider,
            UnavailableTpmAttestationProvider>();
        services.AddSingleton(provider =>
            provider.GetRequiredService<ValidatedClientServiceConfiguration>()
                .CertificateChainValidator);
        services.AddSingleton(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new HttpDeviceCertificateLifecycleClient(
                PinnedHttpClientFactory.CreateClient(
                    configuration.CertificateLifecycleTlsPolicy),
                configuration.CertificateLifecycleConfiguration,
                configuration.Source.DeviceId,
                provider.GetRequiredService<IMachineTunnelCertificateSource>(),
                configuration.BrokerConfiguration,
                ownsHttpClient: true);
        });
        services.AddSingleton<IDeviceEnrollmentClient>(provider =>
            provider.GetRequiredService<HttpDeviceCertificateLifecycleClient>());
        services.AddSingleton<IDeviceCertificateRenewalClient>(provider =>
            provider.GetRequiredService<HttpDeviceCertificateLifecycleClient>());
        services.AddSingleton<IDeviceCertificateRevocationClient>(provider =>
            provider.GetRequiredService<HttpDeviceCertificateLifecycleClient>());
        services.AddSingleton(provider =>
            new DeviceEnrollmentCoordinator(
                provider.GetRequiredService<IDeviceKeyStore>(),
                provider.GetRequiredService<ITpmAttestationProvider>(),
                provider.GetRequiredService<IDeviceEnrollmentClient>(),
                provider.GetRequiredService<
                    IIssuedDeviceCertificateChainValidator>(),
                expectedAttestationKeyId: null));
        services.AddSingleton<IApplicationCatalogSource>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new MutualTlsApplicationCatalogSource(
                configuration.Source.DeviceId,
                provider.GetRequiredService<IOidcBrokerSessionBridge>(),
                provider.GetRequiredService<IMachineTunnelCertificateSource>(),
                configuration.BrokerConfiguration);
        });
        services.AddSingleton<ITunnelConnectionPlanSource>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new BrokerTunnelConnectionPlanSource(
                configuration.Source.DeviceId,
                configuration.Source.NetworkPolicy,
                configuration.Source.ApprovedSecurityProfileId,
                provider.GetRequiredService<IOidcBrokerSessionBridge>(),
                provider.GetRequiredService<IMachineTunnelCertificateSource>(),
                configuration.BrokerConfiguration);
        });

        services.AddSingleton<ITunnelDriver>(provider =>
        {
            var configuration = provider.GetRequiredService<
                ValidatedClientServiceConfiguration>();
            return new WindowsIkev2IpsecTunnelDriver(
                configuration.Ikev2IpsecConfiguration,
                configuration.MachineCertificateConfiguration?.IkeIdentity ??
                    throw new SecurityException(
                        "A commissioned IKE identity is required."));
        });
        services.AddSingleton<ProtectedDnsRuntimeState>();
        services.AddSingleton(provider =>
            new WindowsProtectedDnsController(
                provider.GetRequiredService<ValidatedClientServiceConfiguration>()
                    .ProtectedDnsConfiguration,
                new NetshCommandRunner(),
                provider.GetRequiredService<ProtectedDnsRuntimeState>()));
        services.AddSingleton<IProtectedDnsController>(provider =>
            provider.GetRequiredService<WindowsProtectedDnsController>());
        services.AddSingleton(provider =>
            new TunnelCoordinator(
                provider.GetRequiredService<WfpProtectionReconciler>(),
                provider.GetRequiredService<ITunnelDriver>(),
                provider.GetRequiredService<IProtectedDnsController>()));
        services.AddSingleton<IServiceTunnelController>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new ConfiguredTunnelController(
                configuration.Source.NetworkPolicy,
                provider.GetRequiredService<ITunnelConnectionPlanSource>(),
                provider.GetRequiredService<TunnelCoordinator>(),
                provider.GetRequiredService<WfpProtectionReconciler>(),
                tunnelExitSource: provider.GetRequiredService<ITunnelDriver>()
                    as ITunnelUnexpectedExitSource);
        });
        services.AddSingleton<DevicePostureRuntimeState>();
        services.AddSingleton<IDevicePostureTransport>(provider =>
        {
            var configuration = provider.GetRequiredService<
                ValidatedClientServiceConfiguration>();
            return new MutualTlsDevicePostureTransport(
                configuration.Source.DeviceId,
                provider.GetRequiredService<IMachineTunnelCertificateSource>(),
                configuration.BrokerConfiguration);
        });
        services.AddSingleton<IDeviceFingerprintProvider>(provider =>
        {
            var configuration = provider.GetRequiredService<
                ValidatedClientServiceConfiguration>();
            var keyStore = new LocalMachineDeviceFingerprintKeyStore(
                configuration.Source.DeviceId,
                LocalMachineDeviceFingerprintKeyStore.DefaultPath(
                    configuration.Source.DeviceId));
            return new KeyedDeviceFingerprintProvider(
                keyStore,
                new WindowsDeviceFingerprintSignalSource());
        });
        services.AddSingleton<IDevicePostureCollector>(provider =>
        {
            var configuration = provider.GetRequiredService<
                ValidatedClientServiceConfiguration>();
            return new WindowsDevicePostureCollector(
                configuration.Source.DeviceId,
                DefaultDeviceBindingManifestPath(),
                provider.GetRequiredService<IMachineTunnelCertificateSource>(),
                configuration.Source.NetworkPolicy,
                provider.GetRequiredService<WfpProtectionState>(),
                provider.GetRequiredService<IServiceTunnelController>(),
                provider.GetRequiredService<ProtectedDnsRuntimeState>(),
                configuration.ProtectedDnsConfiguration,
                configuration.Source.ExecutableInventory,
                provider.GetRequiredService<IDeviceFingerprintProvider>());
        });
        services.AddSingleton<IDevicePostureStateStore>(provider =>
        {
            var configuration = provider.GetRequiredService<
                ValidatedClientServiceConfiguration>();
            return new LocalMachineDevicePostureStateStore(
                LocalMachineDevicePostureStateStore.DefaultPath(
                    configuration.Source.DeviceId));
        });
        services.AddSingleton<IDevicePostureContainment>(provider =>
            new ClientDevicePostureContainment(
                provider.GetRequiredService<
                    IInteractiveOidcSessionController>(),
                provider.GetRequiredService<IServiceTunnelController>(),
                provider.GetRequiredService<ClientSafetyOperationGate>(),
                provider.GetRequiredService<IServiceEventSink>()));
        services.AddSingleton(provider =>
        {
            var configuration = provider.GetRequiredService<
                ValidatedClientServiceConfiguration>();
            return new DevicePostureReporter(
                configuration.Source.DeviceId,
                provider.GetRequiredService<IDevicePostureTransport>(),
                provider.GetRequiredService<IDevicePostureCollector>(),
                provider.GetRequiredService<IDevicePostureStateStore>(),
                provider.GetRequiredService<IDevicePostureContainment>(),
                provider.GetRequiredService<DevicePostureRuntimeState>(),
                provider.GetRequiredService<IServiceEventSink>());
        });

        services.AddSingleton<IClientCommandHandler>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return new ClientServiceCommandHandler(
                provider.GetRequiredService<IInteractiveOidcSessionController>(),
                provider.GetRequiredService<IServiceTunnelController>(),
                provider.GetRequiredService<WfpProtectionReconciler>(),
                provider.GetRequiredService<IApplicationCatalogSource>(),
                provider.GetRequiredService<ClientSafetyOperationGate>(),
                provider.GetRequiredService<DevicePostureRuntimeState>());
        });
        services.AddSingleton(provider =>
            new IpcDispatcher(
                provider.GetRequiredService<IClientCommandHandler>()));
        services.AddSingleton<
            IWindowsInteractiveSessionInventory,
            WtsInteractiveSessionInventory>();
        services.AddSingleton<IAuthorizedInteractiveSessionSource>(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return configuration.SessionDiscoveryMode ==
                   LocalIpcSessionDiscoveryMode.WindowsWtsActiveSessions
                ? new WtsAuthorizedInteractiveSessionSource(
                    configuration.AuthorizedInteractiveSessions,
                    provider.GetRequiredService<
                        IWindowsInteractiveSessionInventory>())
                : new CommissionedInteractiveSessionSource(
                    configuration.AuthorizedInteractiveSessions);
        });

        services.AddSingleton<IIpcRequestServer, NamedPipeRequestServer>();
        services.AddHostedService(provider =>
        {
            var configuration =
                provider.GetRequiredService<ValidatedClientServiceConfiguration>();
            return
            new FailClosedClientHostedService(
                provider.GetRequiredService<WfpProtectionReconciler>(),
                provider.GetRequiredService<IIpcRequestServer>(),
                provider.GetRequiredService<IServiceTunnelController>(),
                provider.GetRequiredService<IServiceEventSink>(),
                maximumConsecutiveRejectedPeers:
                    configuration.MaximumConsecutiveRejectedPeers,
                authentication: provider.GetRequiredService<
                    IInteractiveOidcSessionController>(),
                networkAvailability: provider.GetRequiredService<
                    INetworkAvailabilitySource>(),
                deviceBinding: provider.GetRequiredService<
                    IDeviceInstallationBindingMonitor>(),
                devicePosture: provider.GetRequiredService<
                    DevicePostureRuntimeState>(),
                operationGate: provider.GetRequiredService<
                    ClientSafetyOperationGate>());
        });
        // The primary hosted service applies and verifies persistent WFP
        // first. The reporter starts afterwards and can then use the exact
        // broker permit surface without weakening fail-closed startup.
        services.AddHostedService<DevicePostureHostedService>();
    }

    internal static ValidatedClientServiceConfiguration LoadRuntimeConfiguration(
        string configurationPath)
    {
        var configuration =
            ClientServiceConfigurationLoader.LoadCommissionedFile(
                configurationPath);
        var executablePath = Environment.ProcessPath ??
            throw new ServiceConfigurationException(
                "service_executable_path_unavailable");
        configuration.Source.ValidateRuntimeExecutablePath(executablePath);
        configuration.Source.ValidateRuntimeExecutableInventory(
            new FileExecutableInventoryEvidenceProvider());
        var serviceContext = InspectServiceContextForTest(
            configuration,
            ServiceProcessContextSnapshot.Capture());
        if (!serviceContext.IsValid)
        {
            throw new ServiceConfigurationException(serviceContext.StatusCode);
        }

        return configuration;
    }

    private static void TryWriteFatalStartupEvent(string safeCode)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            EventLog.WriteEntry(
                ServiceName,
                $"Secure Transmission fatal startup: {safeCode}.",
                EventLogEntryType.Error,
                1001);
        }
        catch (Exception exception) when (
            exception is SecurityException or UnauthorizedAccessException or
                InvalidOperationException or Win32Exception)
        {
        }
    }

    private static int SelfCheck()
    {
        var failures = new List<string>();
        if (!OperatingSystem.IsWindows())
        {
            failures.Add("Windows is required.");
        }

        if (!Environment.Is64BitOperatingSystem || !Environment.Is64BitProcess)
        {
            failures.Add("A 64-bit Windows process is required.");
        }

        if (!AesGcm.IsSupported)
        {
            failures.Add(
                "The operating system cryptographic provider does not report AES-GCM support.");
        }

        if (failures.Count > 0)
        {
            foreach (var failure in failures)
            {
                Console.Error.WriteLine($"FAIL: {failure}");
            }

            return ConfigurationError;
        }

        Console.WriteLine("PASS: base Windows runtime prerequisites are available.");
        Console.WriteLine(
            "PASS: fail-closed service composition is present; commissioned configuration and LocalSystem/session-zero execution are required.");
        Console.WriteLine(
            "PENDING: target strongSwan/IKEv2 IPsec acceptance, TPM enrollment lifecycle, signed installer/updater, and independent DNS/WFP bypass gates.");
        return 0;
    }

    private static int WfpSelfCheck(string configurationPath)
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    configurationPath);
            var inspection = WindowsFilteringPlatformInspector.Inspect();
            var health =
                WindowsFilteringPlatformKillSwitch.EvaluateInspectionWithNativeApplicationIds(
                configuration.Source.NetworkPolicy,
                inspection);
            Console.WriteLine(
                JsonSerializer.Serialize(
                    new
                    {
                        health,
                        inspection,
                    }));
            return WfpHealthExitCodeForTest(health);
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static int WfpEnumerationSelfCheck()
    {
        var inspection =
            WindowsFilteringPlatformInspector.ProbeManagedFilterEnumeration();
        Console.WriteLine(JsonSerializer.Serialize(inspection));
        return WfpEnumerationExitCodeForTest(inspection);
    }

    private static int WfpPolicyTransactionSelfCheck(string configurationPath)
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    configurationPath);
            var inspection =
                WindowsFilteringPlatformInspector.ProbePolicyTransaction(
                    configuration.Source.NetworkPolicy);
            Console.WriteLine(JsonSerializer.Serialize(inspection));
            return WfpPolicyTransactionExitCodeForTest(inspection);
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> WfpUninstallCleanupAsync()
    {
        try
        {
            EnsureLocalSystemUninstallContext();
            var authorization =
                UninstallAuthorizationWorkflow.ValidateCleanupReceipt(
                    DefaultUninstallAuthorizationManifestPath(),
                    DefaultDeviceBindingManifestPath(),
                    DefaultUninstallAuthorizationReceiptPath(),
                    DefaultUninstallAuditPath());
            if (!authorization.IsAuthorized)
            {
                Console.Error.WriteLine(
                    $"FAIL: {authorization.StatusCode}.");
                return ConfigurationError;
            }

            var network = await RestoreNetworkStateForUninstallAsync()
                .ConfigureAwait(false);
            using var killSwitch = new WindowsFilteringPlatformKillSwitch();
            var result = await killSwitch.RemoveManagedObjectsForUninstallAsync(
                    CancellationToken.None)
                .ConfigureAwait(false);
            var trustAnchorsRemoved =
                GenericPinnedTrustAnchorManager.CreateDefault(
                        DefaultGenericTrustOwnershipReceiptPath())
                    .RemoveOwned();
            var localDeviceState = network.IsValid && result.IsValid
                ? LocalDeviceSecurityStateCleanup.Remove(authorization.DeviceId)
                : new LocalDeviceSecurityStateCleanupResult(
                    false,
                    false,
                    false,
                    "uninstall_network_or_wfp_cleanup_failed");
            var succeeded =
                network.IsValid && result.IsValid && localDeviceState.IsValid;
            var statusCode = !network.IsValid
                ? network.StatusCode
                : !result.IsValid
                    ? result.StatusCode
                    : localDeviceState.StatusCode;
            UninstallAuthorizationWorkflow.CompleteCleanup(
                DefaultUninstallAuthorizationReceiptPath(),
                DefaultUninstallAuditPath(),
                authorization.DeviceId,
                succeeded,
                statusCode);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                authorization = new
                {
                    authorization.DeviceId,
                    authorization.StatusCode,
                },
                network,
                wfp = result,
                local_device_security_state = localDeviceState,
                generic_trust_anchors_removed = trustAnchorsRemoved,
            }));
            return UninstallCleanupExitCodeForTest(
                network,
                result,
                localDeviceState);
        }
        catch (Exception exception) when (
            exception is ServiceConfigurationException or
                PlatformNotSupportedException or CryptographicException or
                UnauthorizedAccessException or IOException or
                InvalidOperationException or SecurityException or
                ArgumentException)
        {
            var code = exception is ServiceConfigurationException configuration
                ? configuration.SafeCode
                : "uninstall_cleanup_failed";
            Console.Error.WriteLine($"FAIL: {code}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> WfpBreakGlassCleanupAsync()
    {
        try
        {
            EnsureLocalSystemUninstallContext();
            var network = await RestoreNetworkStateForUninstallAsync()
                .ConfigureAwait(false);
            using var killSwitch = new WindowsFilteringPlatformKillSwitch();
            var wfp = await killSwitch.RemoveManagedObjectsForUninstallAsync(
                    CancellationToken.None)
                .ConfigureAwait(false);
            var succeeded = network.IsValid && wfp.IsValid;
            var statusCode = !network.IsValid
                ? network.StatusCode
                : wfp.StatusCode;
            UninstallAuthorizationWorkflow.AppendBreakGlassAudit(
                DefaultUninstallAuditPath(),
                succeeded,
                statusCode);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                kind =
                    "secure-transmission.windows-client.break-glass-cleanup.v1",
                network,
                wfp,
            }));
            return UninstallCleanupExitCodeForTest(network, wfp);
        }
        catch (Exception exception) when (
            exception is ServiceConfigurationException or SecurityException or
                PlatformNotSupportedException or CryptographicException or
                UnauthorizedAccessException or IOException or
                InvalidOperationException or ArgumentException)
        {
            var code = exception is ServiceConfigurationException configuration
                ? configuration.SafeCode
                : "break_glass_cleanup_failed";
            Console.Error.WriteLine($"FAIL: {code}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> GenericWfpUninstallCleanupAsync()
    {
        try
        {
            EnsureLocalSystemUninstallContext();
            var network = File.Exists(DefaultConfigurationPath())
                ? await RestoreNetworkStateForUninstallAsync()
                    .ConfigureAwait(false)
                : new UninstallNetworkStateCleanupResult(
                    true,
                    true,
                    true,
                    0,
                    "not_commissioned");
            using var killSwitch = new WindowsFilteringPlatformKillSwitch();
            var wfp = await killSwitch.RemoveManagedObjectsForUninstallAsync(
                    CancellationToken.None)
                .ConfigureAwait(false);
            _ = GenericPinnedTrustAnchorManager.CreateDefault(
                    DefaultGenericTrustOwnershipReceiptPath())
                .RemoveOwned();
            return UninstallCleanupExitCodeForTest(network, wfp);
        }
        catch (Exception exception) when (
            exception is SecurityException or PlatformNotSupportedException or
                CryptographicException or UnauthorizedAccessException or
                IOException or InvalidOperationException or ArgumentException)
        {
            var code = exception is ServiceConfigurationException configuration
                ? configuration.SafeCode
                : "generic_uninstall_cleanup_failed";
            Console.Error.WriteLine($"FAIL: {code}.");
            return ConfigurationError;
        }
    }

    private static int AuthorizeUninstall(string keyFilePath)
    {
        try
        {
            EnsureLocalSystemUninstallContext();
            var result =
                UninstallAuthorizationWorkflow.AuthorizeFromKeyFile(
                    keyFilePath,
                    DefaultUninstallAuthorizationManifestPath(),
                    DefaultDeviceBindingManifestPath(),
                    DefaultUninstallAttemptStatePath(),
                    DefaultUninstallAuthorizationReceiptPath(),
                    DefaultUninstallAuditPath());
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                kind =
                    "secure-transmission.windows-client.uninstall-authorization-result.v1",
                authorized = result.IsAuthorized,
                device_id = result.DeviceId,
                status = result.StatusCode,
            }));
            return result.IsAuthorized ? 0 : ConfigurationError;
        }
        catch (Exception exception) when (
            exception is ServiceConfigurationException or SecurityException or
                UnauthorizedAccessException or IOException or
                InvalidOperationException or ArgumentException or
                CryptographicException)
        {
            var code = exception is ServiceConfigurationException configuration
                ? configuration.SafeCode
                : "uninstall_authorization_failed";
            Console.Error.WriteLine($"FAIL: {code}.");
            return ConfigurationError;
        }
    }

    private static int VerifyInstallDeviceBinding(
        string manifestPath,
        string? expectedDeviceIdText)
    {
        var inspection = DeviceInstallationBindingVerifier.VerifyCurrentDevice(
            manifestPath);
        if (expectedDeviceIdText is not null)
        {
            inspection = DeviceInstallationBindingVerifier.RequirePackageDevice(
                inspection,
                expectedDeviceIdText);
        }
        Console.WriteLine(JsonSerializer.Serialize(inspection));
        return inspection.IsValid ? 0 : ConfigurationError;
    }

    private static async Task<UninstallNetworkStateCleanupResult>
        RestoreNetworkStateForUninstallAsync()
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    DefaultConfigurationPath());
            return await new UninstallNetworkStateCleanup()
                .RestoreAsync(configuration, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (ServiceConfigurationException exception)
        {
            return new UninstallNetworkStateCleanupResult(
                false,
                false,
                false,
                0,
                exception.SafeCode);
        }
    }

    private static void EnsureLocalSystemUninstallContext()
    {
        if (!WfpIdentitySnapshot.Capture().MutationIdentityAccepted)
        {
            throw new SecurityException(
                "Uninstall network cleanup requires LocalSystem in session zero.");
        }
    }

    internal static int WfpHealthExitCodeForTest(
        WfpProtectionHealth health) =>
        health.IsActive ? 0 : ConfigurationError;

    internal static int WfpEnumerationExitCodeForTest(
        WfpEnumerationPreflight inspection) =>
        inspection.IsValid ? 0 : ConfigurationError;

    internal static int WfpPolicyTransactionExitCodeForTest(
        WfpPolicyTransactionPreflight inspection) =>
        inspection.IsValid && inspection.TransactionAborted
            ? 0
            : ConfigurationError;

    internal static int WfpUninstallCleanupExitCodeForTest(
        WfpUninstallCleanupResult result) =>
        result.IsValid ? 0 : ConfigurationError;

    internal static int UninstallCleanupExitCodeForTest(
        UninstallNetworkStateCleanupResult network,
        WfpUninstallCleanupResult wfp) =>
        network.IsValid && wfp.IsValid ? 0 : ConfigurationError;

    internal static int UninstallCleanupExitCodeForTest(
        UninstallNetworkStateCleanupResult network,
        WfpUninstallCleanupResult wfp,
        LocalDeviceSecurityStateCleanupResult localDeviceState) =>
        network.IsValid && wfp.IsValid && localDeviceState.IsValid
            ? 0
            : ConfigurationError;

    internal static int ExecutableInventoryExitCodeForTest(
        ExecutableInventoryInspection inspection) =>
        inspection.IsValid ? 0 : ConfigurationError;

    internal static int InstallerManifestExitCodeForTest(
        InstallerManifestValidationResult validation) =>
        validation.IsValid ? 0 : ConfigurationError;

    internal static int WtsSessionDiscoveryExitCodeForTest(
        WtsSessionDiscoveryInspection inspection) =>
        inspection.IsValid ? 0 : ConfigurationError;

    internal static int IpcReadinessExitCodeForTest(
        IpcResponse response,
        Guid expectedRequestId) =>
        response.Version == IpcProtocol.Version &&
        response.RequestId == expectedRequestId &&
        response.Success &&
        string.Equals(response.Code, "ok", StringComparison.Ordinal)
            ? 0
            : ConfigurationError;

    internal static string IpcReadinessFailureCodeForTest(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return exception switch
        {
            OperationCanceledException or TimeoutException =>
                "ipc_endpoint_timeout",
            UnauthorizedAccessException => "ipc_server_not_trusted",
            SecurityException => "ipc_server_security_invalid",
            Win32Exception win32 =>
                $"ipc_client_win32_{win32.NativeErrorCode}",
            IOException => "ipc_io_unavailable",
            InvalidOperationException => "ipc_server_invalid",
            JsonException => "ipc_response_invalid",
            _ => "ipc_readiness_unavailable",
        };
    }

    internal static int ServiceContextExitCodeForTest(
        ServiceContextInspection inspection) =>
        inspection.IsValid ? 0 : ConfigurationError;

    internal static ServiceContextInspection InspectServiceContextForTest(
        ValidatedClientServiceConfiguration configuration,
        ServiceProcessContextSnapshot context)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(context);

        var processPathMatchesCommissionedService = false;
        if (!string.IsNullOrWhiteSpace(context.ProcessPath))
        {
            try
            {
                configuration.Source.ValidateRuntimeExecutablePath(
                    context.ProcessPath);
                processPathMatchesCommissionedService = true;
            }
            catch (ServiceConfigurationException)
            {
                processPathMatchesCommissionedService = false;
            }
        }

        var statusCode =
            !context.IsWindows
                ? "service_context_windows_required"
                : !context.Is64BitOperatingSystem || !context.Is64BitProcess
                    ? "service_context_64_bit_required"
                    : context.Identity.CaptureStatusCode != "ok"
                        ? $"service_context_{context.Identity.CaptureStatusCode}"
                        : !context.Identity.IsSystem
                            ? "service_context_not_localsystem"
                            : !context.Identity.IsElevatedAdministrator
                                ? "service_context_administrator_sid_unavailable"
                                : !context.Identity.IsSessionZero
                                    ? "service_context_not_session_zero"
                                    : string.IsNullOrWhiteSpace(context.ProcessPath)
                            ? "service_context_process_path_unavailable"
                            : !processPathMatchesCommissionedService
                                ? "service_context_executable_mismatch"
                                : "ok";

        return new ServiceContextInspection(
            statusCode,
            context.IsWindows,
            context.Is64BitOperatingSystem,
            context.Is64BitProcess,
            context.Identity.IsSystem,
            context.Identity.IsElevatedAdministrator,
            context.Identity.IsSessionZero,
            context.Identity.MutationIdentityAccepted,
            !string.IsNullOrWhiteSpace(context.ProcessPath),
            processPathMatchesCommissionedService);
    }

    internal static async Task<TpmKeyProofInspection>
        InspectTpmKeyProofForTest(
            Guid deviceId,
            IDeviceKeyStore keyStore,
            CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keyStore);

        DeviceKeyDescriptor? key = null;
        var descriptorAccepted = false;
        var csrByteCount = 0;
        var deleteAttempted = false;
        var deleteSucceeded = false;
        string? failureStatus = null;
        try
        {
            if (deviceId == Guid.Empty)
            {
                failureStatus = "tpm_key_device_id_invalid";
            }
            else
            {
                key = await keyStore.CreateAsync(
                        new DeviceKeyCreationRequest(deviceId),
                        cancellationToken)
                    .ConfigureAwait(false);
                try
                {
                    DeviceKeyRequirements.Validate(key);
                    descriptorAccepted = true;
                }
                catch (SecurityInvariantException)
                {
                    failureStatus = "tpm_key_descriptor_invalid";
                }

                if (failureStatus is null)
                {
                    var csr = await keyStore.CreateCertificateSigningRequestAsync(
                            key,
                            new DeviceCertificateRequest(
                                deviceId,
                                $"device-{deviceId:D}.secure-transmission.local",
                                RequireTpmAttestation: true),
                            cancellationToken)
                        .ConfigureAwait(false);
                    csrByteCount = csr.Length;
                    if (csr.IsEmpty || csr.Length > 64 * 1024)
                    {
                        failureStatus = "tpm_key_csr_invalid";
                    }
                }
            }
        }
        catch (PlatformNotSupportedException)
        {
            failureStatus = "tpm_key_platform_unavailable";
        }
        catch (Exception exception) when (
            exception is CryptographicException or SecurityException or
                UnauthorizedAccessException or IOException or
                SecurityInvariantException or ArgumentException or
                InvalidOperationException)
        {
            failureStatus = "tpm_key_proof_failed";
        }
        finally
        {
            if (key is not null)
            {
                deleteAttempted = true;
                try
                {
                    await keyStore.DeleteAsync(key, cancellationToken)
                        .ConfigureAwait(false);
                    deleteSucceeded = true;
                }
                catch (Exception exception) when (
                    exception is CryptographicException or SecurityException or
                        UnauthorizedAccessException or IOException or
                        SecurityInvariantException or ArgumentException or
                        InvalidOperationException)
                {
                    deleteSucceeded = false;
                }
            }
        }

        var statusCode =
            failureStatus ??
            (!deleteAttempted || !deleteSucceeded
                ? "tpm_key_cleanup_failed"
                : "ok");
        return new TpmKeyProofInspection(
            statusCode,
            key?.Provider ?? string.Empty,
            key?.Algorithm ?? string.Empty,
            key?.IsMachineKey ?? false,
            key?.IsHardwareBacked ?? false,
            key?.IsExportable ?? true,
            descriptorAccepted,
            csrByteCount,
            deleteAttempted,
            deleteSucceeded);
    }

    internal static WtsSessionDiscoveryInspection
        InspectWtsSessionDiscoveryForTest(
            ValidatedClientServiceConfiguration configuration,
            IWindowsInteractiveSessionInventory inventory)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(inventory);

        var sessions = inventory.CurrentSessions();
        var activeSessionCount =
            sessions.Count(session => session.IsActive && session.SessionId > 0);
        var endpoints = new WtsAuthorizedInteractiveSessionSource(
                configuration.AuthorizedInteractiveSessions,
                new CapturedWindowsSessionInventory(sessions))
            .CurrentEndpoints();
        var statusCode =
            configuration.SessionDiscoveryMode !=
            LocalIpcSessionDiscoveryMode.WindowsWtsActiveSessions
                ? "wts_session_discovery_mode_disabled"
                : endpoints.Count == 0
                    ? "wts_no_authorized_active_sessions"
                    : "ok";

        return new WtsSessionDiscoveryInspection(
            statusCode,
            configuration.SessionDiscoveryMode,
            configuration.AuthorizedInteractiveSessions
                .Select(session => session.ExpectedUser.Value)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count(),
            activeSessionCount,
            endpoints.Count,
            endpoints.Select(endpoint => endpoint.PipeName).ToArray());
    }

    private static string DefaultConfigurationPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "client-service.json");

    private static string DefaultPreEnrollmentConfigurationPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "pre-enrollment.json");

    private static string DefaultGenericTrustOwnershipReceiptPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "generic-trust-anchor-ownership.json");

    private static string DefaultDeviceBindingManifestPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "device-install-binding.json");

    private static bool IsGenericUnboundPackageInstallation()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"Software\Secure Transmission\VpnClient",
                writable: false);
            return key?.GetValue(
                    "GenericActivationShortcut",
                    defaultValue: null,
                    RegistryValueOptions.DoNotExpandEnvironmentNames) is int marker &&
                marker == 1;
        }
        catch (Exception exception) when (
            exception is SecurityException or UnauthorizedAccessException or
                IOException)
        {
            // An unreadable package-mode marker cannot authorize an unbound
            // runtime. Commissioned binding therefore fails closed.
            return false;
        }
    }

    private static string DefaultUninstallAuthorizationManifestPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "uninstall-authorization.json");

    private static string DefaultUninstallAttemptStatePath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "uninstall-attempt-state.json");

    private static string DefaultUninstallAuthorizationReceiptPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "uninstall-authorization-receipt.json");

    private static string DefaultUninstallAuditPath() =>
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Secure Transmission",
            "uninstall-audit.jsonl");

    private static async Task<int> RunPreEnrollmentServiceAsync(
        string configurationPath)
    {
        IHost? host = null;
        try
        {
            var configuration =
                GenericPreEnrollmentConfigurationLoader.Load(configurationPath);
            var builder = Host.CreateApplicationBuilder(args: []);
            builder.Services.AddWindowsService(options =>
            {
                options.ServiceName = ServiceName;
            });
            builder.Services.AddSingleton(configuration);
            builder.Services.AddSingleton<WindowsFilteringPlatformKillSwitch>();
            builder.Services.AddHostedService<PreEnrollmentClientHostedService>();
            host = builder.Build();
            await host.RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (ServiceConfigurationException exception)
        {
            TryWriteFatalStartupEvent(exception.SafeCode);
            await TryStopAfterPermanentStartupFailureAsync(host)
                .ConfigureAwait(false);
            Console.Error.WriteLine(
                $"Secure Transmission pre-enrollment refused to start: {exception.SafeCode}.");
            return ConfigurationError;
        }
        catch (Exception exception)
        {
            var safeCode = ServiceStartupFailureCode.For(exception);
            TryWriteFatalStartupEvent(safeCode);
            Console.Error.WriteLine(
                $"Secure Transmission pre-enrollment refused to start: {safeCode}.");
            return ConfigurationError;
        }
        finally
        {
            host?.Dispose();
        }
    }

    private static async Task<int> IpcReadinessSelfCheckAsync(
        string sessionIdText)
    {
        if (!int.TryParse(
                sessionIdText,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var sessionId) ||
            sessionId <= 0)
        {
            Console.Error.WriteLine("FAIL: ipc_readiness_session_invalid.");
            return ConfigurationError;
        }

        var requestId = Guid.NewGuid();
        try
        {
            var response = await new NamedPipeIpcClient().SendAsync(
                    IpcProtocol.PipeNameForSession(sessionId),
                    new IpcRequest(
                        IpcProtocol.Version,
                        requestId,
                        IpcOperation.GetStatus,
                        null),
                    TimeSpan.FromSeconds(3))
                .ConfigureAwait(false);
            var exitCode = IpcReadinessExitCodeForTest(response, requestId);
            Console.WriteLine(
                JsonSerializer.Serialize(
                    new
                    {
                        statusCode = exitCode == 0
                            ? "ok"
                            : "ipc_response_invalid",
                        sessionId,
                        response.Version,
                        response.Success,
                        response.Code,
                        isValid = exitCode == 0,
                    }));
            return exitCode;
        }
        catch (Exception exception) when (
            exception is OperationCanceledException or TimeoutException or
                IOException or UnauthorizedAccessException or SecurityException or
                Win32Exception or InvalidOperationException or JsonException)
        {
            Console.Error.WriteLine(
                $"FAIL: {IpcReadinessFailureCodeForTest(exception)}.");
            return ConfigurationError;
        }
    }

    private static int ValidateConfiguration(string path)
    {
        try
        {
            _ = ClientServiceConfigurationLoader.LoadCommissionedFile(path);
            Console.WriteLine("PASS: commissioned service configuration is valid.");
            return 0;
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static int ValidateConfigurationContent(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) ||
                !Path.IsPathFullyQualified(path))
            {
                throw new ServiceConfigurationException(
                    "configuration_file_invalid");
            }

            _ = ClientServiceConfigurationLoader.Parse(
                File.ReadAllBytes(Path.GetFullPath(path)));
            Console.WriteLine(
                "PASS: service configuration content is valid.");
            return 0;
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
        catch (Exception exception) when (
            exception is ArgumentException or IOException or
                NotSupportedException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("FAIL: configuration_file_invalid.");
            return ConfigurationError;
        }
    }

    private static int ValidateConfigurationContentFromStandardInput()
    {
        try
        {
            using var input = Console.OpenStandardInput();
            using var buffer = new MemoryStream();
            input.CopyTo(buffer);
            return ValidateConfigurationBytes(buffer.ToArray());
        }
        catch (Exception exception) when (
            exception is ArgumentException or IOException or
                NotSupportedException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("FAIL: configuration_file_invalid.");
            return ConfigurationError;
        }
    }

    private static int ValidateConfigurationContentBase64(string encoded)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(encoded) ||
                encoded.Length > 700 * 1024)
            {
                throw new FormatException();
            }

            return ValidateConfigurationBytes(Convert.FromBase64String(encoded));
        }
        catch (FormatException)
        {
            Console.Error.WriteLine("FAIL: configuration_file_invalid.");
            return ConfigurationError;
        }
    }

    private static int ValidateConfigurationBytes(byte[] encoded)
    {
        try
        {
            _ = ClientServiceConfigurationLoader.Parse(encoded);
            Console.WriteLine(
                "PASS: service configuration content is valid.");
            return 0;
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> EnrollGenericPreEnrollmentAsync(
        string preEnrollmentPath,
        string interactiveUserSid,
        string interactiveSessionIdText)
    {
        try
        {
            var configuration =
                GenericPreEnrollmentConfigurationLoader.Load(
                    preEnrollmentPath);
            if (!int.TryParse(
                    interactiveSessionIdText,
                    System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out var interactiveSessionId) ||
                interactiveSessionId <= 0)
            {
                throw new ServiceConfigurationException(
                    "generic_interactive_session_invalid");
            }

            _ = new System.Security.Principal.SecurityIdentifier(
                interactiveUserSid);
            var activationInput = await ReadBoundedStandardInputAsync(128)
                .ConfigureAwait(false);
            var activationCode = GenericDeviceActivationCodeParser.Parse(
                activationInput);
            var deviceDnsName = Dns.GetHostName().ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(deviceDnsName) ||
                deviceDnsName.Length > 253 ||
                Uri.CheckHostName(deviceDnsName) != UriHostNameType.Dns)
            {
                throw new ServiceConfigurationException(
                    "generic_device_dns_name_invalid");
            }

            var tlsConfiguration = configuration.CreatePinnedTlsConfiguration();
            var tlsPolicy = tlsConfiguration.CreatePolicy();
            var lifecycleConfiguration =
                configuration.CreateCertificateLifecycleConfiguration();
            using var pinnedHttpClient =
                PinnedHttpClientFactory.CreateClient(tlsPolicy);
            var commissioningExchangeClient =
                new GenericClientCommissioningExchangeClient(
                    pinnedHttpClient,
                    configuration.ApiBaseUri,
                    tlsPolicy);
            var commissioning =
                await commissioningExchangeClient.ExchangeAsync(
                        activationCode,
                        CancellationToken.None)
                    .ConfigureAwait(false);
            var deviceId = commissioning.DeviceId;
            using var client = new HttpDeviceCertificateLifecycleClient(
                pinnedHttpClient,
                lifecycleConfiguration.CreateClientConfiguration(tlsPolicy),
                ownsHttpClient: false);
            var coordinator = new DeviceEnrollmentCoordinator(
                new CngTpmDeviceKeyStore(),
                new UnavailableTpmAttestationProvider(),
                client,
                lifecycleConfiguration.CreateChainValidator(),
                configuration.ExpectedRaVerifierKeyId);
            var enrollment = await coordinator.EnrollWithVerificationAsync(
                    new DeviceCertificateRequest(
                        deviceId,
                        deviceDnsName,
                        RequireTpmAttestation:
                            configuration.CommissioningAssuranceMode ==
                            MachineCertificateAssuranceMode.RaVerified),
                    commissioning.CommissioningAuthorization,
                    CancellationToken.None)
                .ConfigureAwait(false);

            var commissionedConfiguration =
                GenericCommissionedConfigurationComposer.Compose(
                    configuration.CommissionedConfigurationTemplate,
                    deviceId,
                    interactiveUserSid,
                    interactiveSessionId,
                    enrollment,
                    configuration.CommissioningAssuranceMode);
            var trustAnchorManager =
                GenericPinnedTrustAnchorManager.CreateDefault(
                    DefaultGenericTrustOwnershipReceiptPath());
            trustAnchorManager.Install(
                configuration.IssuingTrustAnchorsBase64Der);
            try
            {
                AtomicCommissionedConfigurationWriter.Write(
                    DefaultConfigurationPath(),
                    commissionedConfiguration);
            }
            catch
            {
                try
                {
                    trustAnchorManager.RemoveOwned();
                }
                catch (Exception cleanupException) when (
                    cleanupException is ServiceConfigurationException or
                        CryptographicException or UnauthorizedAccessException or
                        IOException or InvalidOperationException)
                {
                }

                throw;
            }
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                kind =
                    "secure-transmission.windows-client.generic-commissioning-result.v1",
                status = "commissioned",
                device_id = deviceId,
                certificate_thumbprint_sha256 =
                    enrollment.Certificate.Thumbprint.ToUpperInvariant(),
                enrollment_attestation_verified =
                    enrollment.EnrollmentAttestationVerified,
                commissioning_assurance_mode =
                    configuration.CommissioningAssuranceMode switch
                    {
                        MachineCertificateAssuranceMode.RaVerified =>
                            "raVerified",
                        MachineCertificateAssuranceMode.DemoLocalCaHardwareKey =>
                            "demoLocalCaHardwareKey",
                        _ => "invalid",
                    },
                attestation_verifier = enrollment.AttestationVerifier,
                attestation_key_id = enrollment.AttestationKeyId,
                issuing_trust_anchor_commissioned = true,
                commissioned_configuration_written = true,
            }));
            return 0;
        }
        catch (Exception exception) when (
            exception is ServiceConfigurationException or
                DeviceCertificateLifecycleException or
                PlatformNotSupportedException or
                SecurityException or CryptographicException or
                UnauthorizedAccessException or IOException or
                ArgumentException or InvalidOperationException)
        {
            var safeCode = LocalEnrollmentFailureCodeForTest(exception);
            Console.Error.WriteLine($"FAIL: {safeCode}.");
            return ConfigurationError;
        }
    }

    private static async Task<string> ReadBoundedStandardInputAsync(
        int maximumCharacters)
    {
        if (maximumCharacters is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumCharacters));
        }

        var buffer = new char[maximumCharacters + 1];
        var total = 0;
        try
        {
            while (total < buffer.Length)
            {
                var read = await Console.In.ReadAsync(
                        buffer.AsMemory(total, buffer.Length - total),
                        CancellationToken.None)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            if (total > maximumCharacters)
            {
                throw new ServiceConfigurationException(
                    "generic_activation_invalid");
            }

            return new string(buffer, 0, total);
        }
        finally
        {
            Array.Clear(buffer);
        }
    }

    private static int ValidatePreEnrollmentConfiguration(string path)
    {
        try
        {
            _ = GenericPreEnrollmentConfigurationLoader.Load(path);
            Console.WriteLine(
                "PASS: generic pre-enrollment configuration is valid and contains no device-bound material.");
            return 0;
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> PreEnrollmentWfpSelfCheckAsync(
        string preEnrollmentPath)
    {
        try
        {
            var configuration =
                GenericPreEnrollmentConfigurationLoader.Load(
                    preEnrollmentPath);
            using var killSwitch = new WindowsFilteringPlatformKillSwitch();
            var health = await killSwitch.InspectPreEnrollmentAsync(
                    configuration.PreEnrollmentNetworkPolicy.CreatePolicy(),
                    CancellationToken.None)
                .ConfigureAwait(false);
            Console.WriteLine(JsonSerializer.Serialize(health));
            return WfpHealthExitCodeForTest(health);
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> EnrollLocalValidationAsync(
        string commissioningPath)
    {
        try
        {
            var commissioning = LoadLocalValidationEnrollmentConfiguration(
                commissioningPath);

            var authorizationInput = await Console.In.ReadToEndAsync()
                .ConfigureAwait(false);
            var authorization = authorizationInput.TrimEnd('\r', '\n');
            if (authorization.Length is < 16 or > 8192 ||
                authorization.Any(char.IsWhiteSpace))
            {
                throw new ServiceConfigurationException(
                    "local_enrollment_authorization_invalid");
            }

            var tlsConfiguration = new PinnedTlsConfiguration(
                commissioning.ExpectedServerName,
                commissioning.TlsTrustAnchorsBase64Der,
                X509RevocationMode.NoCheck);
            var tlsPolicy = tlsConfiguration.CreatePolicy();
            var lifecycleConfiguration =
                new CertificateLifecycleServiceConfiguration(
                    commissioning.ApiBaseUri,
                    15,
                    64 * 1024,
                    tlsConfiguration,
                    commissioning.IssuingTrustAnchorsBase64Der,
                    X509RevocationMode.NoCheck);
            using var client = new HttpDeviceCertificateLifecycleClient(
                PinnedHttpClientFactory.CreateClient(tlsPolicy),
                lifecycleConfiguration.CreateClientConfiguration(tlsPolicy),
                ownsHttpClient: true);
            var coordinator = new DeviceEnrollmentCoordinator(
                new CngTpmDeviceKeyStore(),
                new UnavailableTpmAttestationProvider(),
                client,
                lifecycleConfiguration.CreateChainValidator(),
                expectedAttestationKeyId: null);
            var installed = await coordinator.EnrollAsync(
                    new DeviceCertificateRequest(
                        commissioning.DeviceId,
                        commissioning.DeviceDnsName,
                        RequireTpmAttestation: false),
                    new BootstrapAuthorization(authorization),
                    CancellationToken.None)
                .ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(installed.KeyName) ||
                installed.Thumbprint.Length != 64 ||
                installed.Thumbprint.Any(
                    character => !char.IsAsciiHexDigit(character)))
            {
                throw new ServiceConfigurationException(
                    "local_enrollment_result_invalid");
            }

            Console.WriteLine(JsonSerializer.Serialize(new
            {
                kind =
                    "secure-transmission.local-windows-enrollment-result.v1",
                certificate_thumbprint_sha256 =
                    installed.Thumbprint.ToUpperInvariant(),
                cng_key_name = installed.KeyName,
                not_after = installed.NotAfter,
                enrollment_attestation_verified = false,
            }));
            return 0;
        }
        catch (Exception exception) when (
            exception is ServiceConfigurationException or
                DeviceCertificateLifecycleException or
                PlatformNotSupportedException or
                SecurityException or CryptographicException or
                UnauthorizedAccessException or IOException or
                ArgumentException or InvalidOperationException)
        {
            var safeCode = LocalEnrollmentFailureCodeForTest(exception);
            Console.Error.WriteLine($"FAIL: {safeCode}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> LocalEnrollmentNetworkSelfCheckAsync(
        string commissioningPath)
    {
        var endpointText = string.Empty;
        var expectedServerName = string.Empty;
        try
        {
            var commissioning = LoadLocalValidationEnrollmentConfiguration(
                commissioningPath);
            expectedServerName = commissioning.ExpectedServerName;
            var tlsConfiguration = new PinnedTlsConfiguration(
                commissioning.ExpectedServerName,
                commissioning.TlsTrustAnchorsBase64Der,
                X509RevocationMode.NoCheck);
            var tlsPolicy = tlsConfiguration.CreatePolicy();
            var endpoint = new Uri(commissioning.ApiBaseUri, "health/ready");
            endpointText = endpoint.ToString();
            tlsPolicy.ValidateEndpoint(endpoint, nameof(endpoint));
            using var client = PinnedHttpClientFactory.CreateClient(tlsPolicy);
            using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
            PinnedHttpClientFactory.RequireExactHttp2(request);
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(15));
            using var response = await client.SendAsync(
                    request,
                    HttpCompletionOption.ResponseHeadersRead,
                    timeout.Token)
                .ConfigureAwait(false);
            var contentType =
                response.Content.Headers.ContentType?.MediaType ?? string.Empty;
            var statusCode = response.StatusCode == HttpStatusCode.OK
                ? "ok"
                : $"local_enrollment_network_http_{(int)response.StatusCode}";
            var inspection = new LocalEnrollmentNetworkInspection(
                "secure-transmission.local-windows-enrollment-network-self-check.v1",
                statusCode,
                endpoint.ToString(),
                commissioning.ExpectedServerName,
                (int)response.StatusCode,
                contentType);
            Console.WriteLine(JsonSerializer.Serialize(inspection));
            return inspection.IsValid ? 0 : ConfigurationError;
        }
        catch (Exception exception) when (
            exception is ServiceConfigurationException or
                PlatformNotSupportedException or HttpRequestException or
                TaskCanceledException or OperationCanceledException or
                SecurityException or CryptographicException or
                UnauthorizedAccessException or IOException or
                ArgumentException or InvalidOperationException)
        {
            var safeCode = LocalEnrollmentFailureCodeForTest(exception);
            var inspection = new LocalEnrollmentNetworkInspection(
                "secure-transmission.local-windows-enrollment-network-self-check.v1",
                safeCode,
                endpointText,
                expectedServerName,
                null,
                string.Empty);
            Console.WriteLine(JsonSerializer.Serialize(inspection));
            Console.Error.WriteLine($"FAIL: {safeCode}.");
            return ConfigurationError;
        }
    }

    internal static string LocalEnrollmentFailureCodeForTest(
        Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        if (exception is ServiceConfigurationException configured)
        {
            return configured.SafeCode;
        }

        if (exception is DeviceCertificateLifecycleException lifecycle)
        {
            return lifecycle.SafeCode;
        }

        if (exception is HttpRequestException requestException)
        {
            var transportCode = ToSafeCodeToken(
                requestException.HttpRequestError.ToString());
            return $"local_enrollment_network_{transportCode}";
        }

        return exception switch
        {
            TaskCanceledException => "local_enrollment_network_timeout",
            OperationCanceledException => "local_enrollment_network_timeout",
            PlatformNotSupportedException => "tpm_key_platform_unavailable",
            CryptographicException => "tpm_key_crypto_failed",
            UnauthorizedAccessException => "local_enrollment_access_denied",
            IOException => "local_enrollment_io_failed",
            SecurityException => "local_enrollment_security_failed",
            SecurityInvariantException =>
                "local_enrollment_security_invariant_failed",
            ArgumentException => "local_enrollment_argument_invalid",
            InvalidOperationException => "local_enrollment_failed",
            _ => "local_enrollment_failed",
        };
    }

    private static string ToSafeCodeToken(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "transport_failed";
        }

        var builder = new System.Text.StringBuilder(value.Length + 8);
        for (var index = 0; index < value.Length; index++)
        {
            var character = value[index];
            if (char.IsUpper(character))
            {
                if (builder.Length > 0)
                {
                    builder.Append('_');
                }
                builder.Append(char.ToLowerInvariant(character));
            }
            else if (char.IsAsciiLetterOrDigit(character))
            {
                builder.Append(char.ToLowerInvariant(character));
            }
        }

        return builder.Length == 0
            ? "transport_failed"
            : builder.ToString();
    }

    private static LocalValidationEnrollmentConfiguration
        LoadLocalValidationEnrollmentConfiguration(string commissioningPath)
    {
        var fullPath = Path.GetFullPath(commissioningPath);
        if (!Path.IsPathFullyQualified(fullPath) ||
            !File.Exists(fullPath) ||
            new FileInfo(fullPath).Length is <= 0 or > 256 * 1024)
        {
            throw new ServiceConfigurationException(
                "local_enrollment_metadata_invalid");
        }

        var commissioning =
            JsonSerializer.Deserialize<LocalValidationEnrollmentConfiguration>(
                File.ReadAllBytes(fullPath),
                LocalEnrollmentJsonOptions) ??
            throw new ServiceConfigurationException(
                "local_enrollment_metadata_invalid");
        commissioning.Validate();
        return commissioning;
    }

    private static int ExecutableInventorySelfCheck(string configurationPath)
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    configurationPath);
            var executablePath = Environment.ProcessPath ??
                throw new ServiceConfigurationException(
                    "service_executable_path_unavailable");
            configuration.Source.ValidateRuntimeExecutablePath(executablePath);
            var inspection = configuration.Source.InspectRuntimeExecutableInventory(
                new FileExecutableInventoryEvidenceProvider());
            Console.WriteLine(JsonSerializer.Serialize(inspection));
            return ExecutableInventoryExitCodeForTest(inspection);
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private sealed record LocalValidationEnrollmentConfiguration(
        int SchemaVersion,
        Guid DeviceId,
        string DeviceDnsName,
        Uri ApiBaseUri,
        string ExpectedServerName,
        IReadOnlyList<string> TlsTrustAnchorsBase64Der,
        IReadOnlyList<string> IssuingTrustAnchorsBase64Der)
    {
        public void Validate()
        {
            if (SchemaVersion != 1 ||
                DeviceId == Guid.Empty ||
                string.IsNullOrWhiteSpace(DeviceDnsName) ||
                Uri.CheckHostName(DeviceDnsName) != UriHostNameType.Dns ||
                ApiBaseUri is null ||
                !ApiBaseUri.IsAbsoluteUri ||
                !string.Equals(
                    ApiBaseUri.Scheme,
                    Uri.UriSchemeHttps,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    ApiBaseUri.IdnHost,
                    ExpectedServerName,
                    StringComparison.OrdinalIgnoreCase) ||
                !ApiBaseUri.AbsolutePath.EndsWith(
                    "/api/v1/",
                    StringComparison.Ordinal) ||
                !string.IsNullOrEmpty(ApiBaseUri.UserInfo) ||
                !string.IsNullOrEmpty(ApiBaseUri.Query) ||
                !string.IsNullOrEmpty(ApiBaseUri.Fragment) ||
                TlsTrustAnchorsBase64Der is null ||
                TlsTrustAnchorsBase64Der.Count is < 1 or > 8 ||
                IssuingTrustAnchorsBase64Der is null ||
                IssuingTrustAnchorsBase64Der.Count is < 1 or > 8)
            {
                throw new ServiceConfigurationException(
                    "local_enrollment_metadata_invalid");
            }
        }
    }

    private static int ServiceContextSelfCheck(string configurationPath)
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    configurationPath);
            var inspection = InspectServiceContextForTest(
                configuration,
                ServiceProcessContextSnapshot.Capture());
            Console.WriteLine(JsonSerializer.Serialize(inspection));
            return ServiceContextExitCodeForTest(inspection);
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static async Task<int> TpmKeySelfCheck(string configurationPath)
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    configurationPath);
            var inspection = await InspectTpmKeyProofForTest(
                    configuration.Source.DeviceId,
                    new CngTpmDeviceKeyStore(),
                    CancellationToken.None)
                .ConfigureAwait(false);
            Console.WriteLine(JsonSerializer.Serialize(inspection));
            return inspection.IsValid ? 0 : ConfigurationError;
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }

    private static int WtsSessionSelfCheck(string configurationPath)
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    configurationPath);
            var inspection = InspectWtsSessionDiscoveryForTest(
                configuration,
                new WtsInteractiveSessionInventory());
            Console.WriteLine(JsonSerializer.Serialize(inspection));
            return WtsSessionDiscoveryExitCodeForTest(inspection);
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
        catch (Exception exception) when (
            exception is PlatformNotSupportedException or Win32Exception or
                UnauthorizedAccessException or SecurityException)
        {
            Console.Error.WriteLine("FAIL: wts_session_discovery_unavailable.");
            return ConfigurationError;
        }
    }

    private static int ValidateInstallerManifest(
        string manifestPath,
        string configurationPath)
    {
        try
        {
            var configuration =
                ClientServiceConfigurationLoader.LoadCommissionedFile(
                    configurationPath);
            var validation = InstallerManifestVerifier.ValidateFile(
                manifestPath,
                configuration,
                configurationPath);
            Console.WriteLine(JsonSerializer.Serialize(validation));
            return InstallerManifestExitCodeForTest(validation);
        }
        catch (ServiceConfigurationException exception)
        {
            Console.Error.WriteLine($"FAIL: {exception.SafeCode}.");
            return ConfigurationError;
        }
    }
}

internal sealed record WtsSessionDiscoveryInspection(
    string StatusCode,
    LocalIpcSessionDiscoveryMode SessionDiscoveryMode,
    int CommissionedUserCount,
    int ActiveWindowsSessionCount,
    int AuthorizedActiveEndpointCount,
    IReadOnlyList<string> AuthorizedPipeNames)
{
    public bool IsValid => StatusCode == "ok";
}

internal sealed record ServiceProcessContextSnapshot(
    bool IsWindows,
    bool Is64BitOperatingSystem,
    bool Is64BitProcess,
    WfpIdentitySnapshot Identity,
    string? ProcessPath)
{
    public static ServiceProcessContextSnapshot Capture() =>
        new(
            OperatingSystem.IsWindows(),
            Environment.Is64BitOperatingSystem,
            Environment.Is64BitProcess,
            WfpIdentitySnapshot.Capture(),
            Environment.ProcessPath);
}

internal sealed record ServiceContextInspection(
    string StatusCode,
    bool IsWindows,
    bool Is64BitOperatingSystem,
    bool Is64BitProcess,
    bool IsLocalSystem,
    bool IsElevatedAdministrator,
    bool IsSessionZero,
    bool MutationIdentityAccepted,
    bool ProcessPathAvailable,
    bool ProcessPathMatchesCommissionedService)
{
    public bool IsValid => StatusCode == "ok";
}

internal sealed record TpmKeyProofInspection(
    string StatusCode,
    string Provider,
    string Algorithm,
    bool IsMachineKey,
    bool IsHardwareBacked,
    bool IsExportable,
    bool DescriptorAccepted,
    int CertificateSigningRequestBytes,
    bool TemporaryKeyDeleteAttempted,
    bool TemporaryKeyDeleteSucceeded)
{
    public bool IsValid => StatusCode == "ok";
}

internal sealed record LocalEnrollmentNetworkInspection(
    string Kind,
    string StatusCode,
    string Endpoint,
    string ExpectedServerName,
    int? HttpStatusCode,
    string ContentType)
{
    public bool IsValid => StatusCode == "ok";
}

internal sealed class CapturedWindowsSessionInventory(
    IReadOnlyList<WindowsInteractiveSessionSnapshot> sessions) :
    IWindowsInteractiveSessionInventory
{
    public IReadOnlyList<WindowsInteractiveSessionSnapshot> CurrentSessions() =>
        sessions;
}
