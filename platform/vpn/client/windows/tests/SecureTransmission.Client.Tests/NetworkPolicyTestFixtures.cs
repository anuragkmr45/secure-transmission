using SecureTransmission.Client.Tunnel;

namespace SecureTransmission.Client.Tests;

internal static class NetworkPolicyTestFixtures
{
    public static FailClosedNetworkPolicy Create(
        long policyGeneration = 11,
        uint tunnelInterfaceIndex = 0) =>
        new(
            policyGeneration,
            [
                new TunnelGatewayEndpoint(
                    "gateway-primary",
                    "192.0.2.25",
                    500,
                    TunnelTransportProtocol.Ikev2),
            ],
            ControlEndpoints(),
            [
                new BootstrapDnsEndpoint("192.0.2.53"),
                new BootstrapDnsEndpoint("2001:db8:53::53"),
            ],
            ApplicationPaths(),
            ["10.40.0.0/16", "2001:db8:40::/48"],
            tunnelInterfaceIndex,
            ProtectedResolverEstablished: false,
            ProtectedDnsServers: []);

    public static IReadOnlyList<KillSwitchApplicationPath> ApplicationPaths() =>
    [
        new(
            KillSwitchApplicationRole.ClientService,
            @"C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe"),
        new(
            KillSwitchApplicationRole.TunnelTransport,
            @"C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe"),
        new(
            KillSwitchApplicationRole.OidcInteractiveBrowser,
            @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ];

    public static IReadOnlyList<ControlEndpoint> ControlEndpoints() =>
    [
        new(
            ControlEndpointRole.PolicyControlPlane,
            "198.51.100.10",
            443),
        new(
            ControlEndpointRole.OidcBackChannel,
            "198.51.100.20",
            443),
        new(
            ControlEndpointRole.OidcInteractiveBrowser,
            "198.51.100.20",
            443),
        new(
            ControlEndpointRole.TunnelBroker,
            "198.51.100.30",
            443),
        new(
            ControlEndpointRole.TunnelAdmission,
            "198.51.100.30",
            9445),
        new(
            ControlEndpointRole.DeviceEnrollment,
            "198.51.100.40",
            443),
        new(
            ControlEndpointRole.CertificateRenewal,
            "198.51.100.41",
            443),
        new(
            ControlEndpointRole.CertificateTrust,
            "2001:db8:100::50",
            80),
    ];
}
