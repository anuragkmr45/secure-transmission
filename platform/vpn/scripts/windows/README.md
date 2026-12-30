# Windows client scripts

Windows client build, packaging, commissioning, installer, and promotion
commands live here. Files copied into a client release bundle are under
`release/`.

## Multi-gateway acceptance release

`build-windows-client-release.ps1` keeps the original single-address local-demo
defaults, but an on-premises Kubernetes deployment must explicitly commission
its external control port, every allowed IKE endpoint, bootstrap DNS, and DNS
authority mode. Example parameter shape:

```powershell
.\scripts\windows\build-windows-client-release.ps1 `
  -CommissioningPath .\device-commissioning.json `
  -LanAddress 10.60.60.20 `
  -PinnedServerName securetransmission.local `
  -ControlPlanePort 443 `
  -BrokerServerName broker.securetransmission.local `
  -BrokerPort 443 `
  -AdmissionPort 9445 `
  -GatewayEndpoint @(
    'st-gw01=10.60.40.11',
    'st-gw02=10.60.40.12',
    'st-gw03=10.60.40.13',
    'st-gw04=10.60.40.14'
  ) `
  -BootstrapDnsAddress @('10.60.60.63') `
  -AuthoritativeDns `
  -WebTrustAnchorPath .\client\windows\artifacts\commissioning-input\portal-ca.pem `
  -TunnelTrustAnchorPath .\client\windows\artifacts\commissioning-input\portal-ca.pem `
  -DeviceIssuingTrustAnchorPath .\client\windows\artifacts\commissioning-input\device-certificate-ca.pem `
  -LocalDevTrustedSigning
```

`-AuthoritativeDns` is fail closed: it requires at least one explicit bootstrap
resolver, records the mode in the hash-bound release manifest, and prevents the
installer from creating Secure Transmission hosts-file mappings. The installer
instead verifies that the portal and broker names resolve to their exact
commissioned control endpoints over both UDP and TCP through every declared
resolver, with hosts-file lookup disabled for that proof. `TunnelTrustAnchorPath`
pins the server CA used by IKE and the gateway admission HTTPS leaf;
`DeviceIssuingTrustAnchorPath` separately pins the client-certificate issuer.
Do not point both parameters at the device issuer unless the commissioned PKI
really uses one reviewed CA for both roles. Gateway IDs and canonical private IPv4
addresses must be unique; all listed gateway and admission endpoints are added
to the signed client policy, while runtime discovery still selects only a
currently healthy commissioned gateway.

`build-windows-client-release-batch.ps1` accepts and forwards the same
`ControlPlanePort`, `GatewayEndpoint`, `BootstrapDnsAddress`,
`DeviceIssuingTrustAnchorPath`, and `AuthoritativeDns` commissioning values for
multiple device-specific releases.
The local trusted publisher is acceptance-only; the builder intentionally
rejects `-ProductionSigning` because production promotion belongs to the
separate commissioned signing pipeline.
