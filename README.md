# Secure Transmission — Zero-Trust VPN & Private Application Access Platform

An employee needs one thing: access to the ERP application. Why should that grant also make the payroll database, the DNS management API or another employee's laptop reachable?

Secure Transmission brings a VPN access broker, an application gateway and authoritative DNS into one codebase. The design separates **establishing a tunnel** from **authorizing a specific application**. The first integrated scenario is a managed Linux client reaching `erp.example.test:443` inside a private campus.

![Campus network with VPN gateways, HexShield, the ERP firewall, access broker and HexDNS](docs/architecture/secure-transmission-architecture.png)

[Architecture walkthrough](docs/ARCHITECTURE.md) · [Interactive diagram](docs/architecture/secure-transmission-architecture.html) · [Verification](docs/VERIFICATION.md) · [Engineering plan](ROADMAP.md) · [Import record](docs/IMPORT.md)

**Status: development integration.** The diagram shows the target deployment. Component tests and a cross-service retirement snapshot test run locally. A live IKEv2-to-ERP session, backend isolation, rekey continuity, failover and performance have not been demonstrated by this import. There is no claim of production readiness, quantum-safe transport or certification.

## Try the local checks

Use a full Git clone, Node.js 24 with npm, Make, and Python 3.11+. No Docker, database credentials, network privileges or service setup needed for these checks.

```sh
git clone https://github.com/anuragkmr45/secure-transmission.git
cd secure-transmission
make check
make pins
```

`make check` exercises VICI handling, firewall policy compilation, snapshot signatures and the HexDNS publication contract. `make pins` checks the versioned contract against its source ancestor and requires a clean checkout.

For a real producer/consumer code path with synthetic input:

```sh
make deps
make interop
```

[The test](tests/retirement-interop.test.mjs) feeds an observed removal into HexShield's snapshot builder, serializes it, and runs the VPN's TypeScript schema and signature checks. A changed generation or an unapproved scope must fail. The SQL rows and signing identity are test doubles; the test does not contact a live DNS server.

## Where to read the code

| Component | Owns | Start here |
| --- | --- | --- |
| [VPN & control plane](platform/vpn/) | Grants, device identity, policy, IKEv2 gateway integration, firewall reconciliation | [VICI events](platform/vpn/gateway-agent/src/strongswan-vici-adapter.mjs) · [Application readiness](platform/vpn/server/src/domain/external-application-runtime.ts) · [nftables](platform/vpn/firewall-reconciler/src/nft-compiler.mjs) |
| [HexShield](platform/hexshield/) | Applications, certificates, Envoy routing, backend health, probe evidence | [Activation](platform/hexshield/internal/control-plane/activation.js) · [Projection](platform/hexshield/internal/integrations/secure-transmission/snapshot.js) |
| [HexDNS](platform/hexdns/docs/README.md) | DNS intent, publication, independent observation and removal | [Manager](platform/hexdns/services/manager-api/internal/api/hexshield.go) · [Removal](platform/hexdns/services/manager-api/internal/api/hexshield_removal.go) · [Signed state](platform/hexdns/services/manager-api/internal/api/secure_transmission_snapshot.go) |

The VPN integrates with strongSwan; it does not implement IKE or ESP. HexShield uses Envoy rather than a custom TLS stack. HexDNS publishes through its own Manager and agent. Each component retains its own build, dependencies, migrations and runtime credentials.

For a five-minute review, open the interactive HTML locally after cloning, run the two checks above, then compare the [admission rules](docs/ARCHITECTURE.md) to the [remaining integration tests](ROADMAP.md). Read [security boundaries](SECURITY.md) before using a lab.
