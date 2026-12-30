# Secure Transmission — Zero-Trust VPN & Private Application Access Platform

**An employee needs ERP. How much of the network should that unlock?** Secure Transmission limits the managed laptop to the approved HTTPS listener and its DNS relay. A connected VPN by itself is not an application grant.

[**Read the technical case study**](docs/CASE_STUDY.md) · [Architecture](docs/ARCHITECTURE.md) · [Reproduce the benchmarks](docs/VERIFICATION.md#portfolio-benchmark) · [Verification](docs/VERIFICATION.md)

The [interactive portfolio page](docs/portfolio/index.html) lets you switch between a valid request, stale DNS, missing certificate delivery and an overbroad firewall rule. After cloning, open `docs/portfolio/index.html` in a browser. It is a standalone simulation, not a live admin console; GitHub’s file view shows its source.

![Campus network with VPN gateways, HexShield, the ERP firewall, access broker and HexDNS](docs/architecture/secure-transmission-architecture.png)

**How it works.** HexDNS observes the published VIP. HexShield verifies Envoy’s route and certificate, backend identity and health. The VPN broker checks the employee, device and signed application evidence. The gateway checks that the installed policy permits exactly the intended flows.

**Measured result.** On an Apple M4, a batch of 300 synthetic tunnel addresses produced 900 permissions and 1,800 directional permits. Signing, verifying and compiling the batch took **8.111 ms median / 9.116 ms p95**. These are [local software measurements](docs/portfolio/measurements.json), not tunnel throughput, kernel installation or an end-to-end service level.

[Interactive network diagram](docs/architecture/secure-transmission-architecture.html) · [Engineering plan](ROADMAP.md) · [Import record](docs/IMPORT.md) · [Security boundaries](SECURITY.md)

## Try the local checks

Use a full Git clone, Node.js 24 with npm, Make, and Python 3.11+. No Docker, database credentials, network privileges or service setup needed for these checks.

```sh
git clone https://github.com/anuragkmr45/secure-transmission.git
cd secure-transmission
make check
make pins
```

`make check` exercises VICI handling, firewall policy compilation, snapshot signatures and the HexDNS publication contract. `make pins` checks the versioned contract against its source ancestor and requires a clean checkout.

For an integrated run with synthetic inputs, use a disposable checkout and a Go toolchain. See [environment and temporary directory requirements](docs/VERIFICATION.md) first.

```sh
make deps
make interop
```

The [ERP scenario](tests/active-interop.test.mjs) follows routed Go Manager responses and HexShield snapshots through VPN issuance, redemption, policy reconciliation and signed acknowledgement. The [retirement scenario](tests/retirement-interop.test.mjs) checks that removal evidence survives serialization and verification. These tests simulate infrastructure boundaries. A live IKEv2 session, direct-path isolation, on-site failover and production capacity require independent deployment evidence.

## Where to read the code

| Component | Owns | Start here |
| --- | --- | --- |
| [VPN & control plane](platform/vpn/) | Grants, device identity, policy, IKEv2 gateway integration, firewall reconciliation | [VICI events](platform/vpn/gateway-agent/src/strongswan-vici-adapter.mjs) · [Application readiness](platform/vpn/server/src/domain/external-application-runtime.ts) · [nftables](platform/vpn/firewall-reconciler/src/nft-compiler.mjs) |
| [HexShield](platform/hexshield/) | Applications, certificates, Envoy routing, backend health, probe evidence | [Activation](platform/hexshield/internal/control-plane/activation.js) · [Projection](platform/hexshield/internal/integrations/secure-transmission/snapshot.js) |
| [HexDNS](platform/hexdns/docs/README.md) | DNS intent, publication, independent observation and removal | [Manager](platform/hexdns/services/manager-api/internal/api/hexshield.go) · [Removal](platform/hexdns/services/manager-api/internal/api/hexshield_removal.go) · [Signed state](platform/hexdns/services/manager-api/internal/api/secure_transmission_snapshot.go) |

The VPN integrates with strongSwan; it does not implement IKE or ESP. HexShield uses Envoy rather than a custom TLS stack. HexDNS publishes through its own Manager and agent. Each component retains its own build, dependencies, migrations and runtime credentials.

For a focused code review, compare the [ERP fixtures](tests/erp-providers.mjs) with the [enforcement harness](tests/erp-enforcement.mjs) and [negative decisions](docs/CASE_STUDY.md#engineering-decisions-that-changed-the-failure-behavior).
