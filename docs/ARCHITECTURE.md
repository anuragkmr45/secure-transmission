# How an employee reaches ERP

[Engineering case study](CASE_STUDY.md) · [Interactive policy simulator](portfolio/index.html) (open the file locally) · [Measured workloads](VERIFICATION.md#portfolio-benchmark)

[Open the five-step HTML walkthrough locally](architecture/secure-transmission-architecture.html) after cloning. GitHub displays HTML source rather than running the interactive view.

![Reference architecture](architecture/secure-transmission-architecture.png)

This is the target operating model. The code already contains the individual policy, tunnel, DNS, TLS and observation mechanisms. The [verification record](VERIFICATION.md) distinguishes local evidence from the end-to-end work that remains.

## One application, three authorities

**HexDNS** decides what was published and independently observed. A write acknowledgement records a desired RRset, not a live answer. The application name resolves to the approved gateway VIP, not the ERP origin. The dedicated DNS relay is the only resolver offered inside the protected tunnel.

**HexShield** decides which listener, certificate, route, backend identity and probe belong to the application generation. It requests application DNS and temporary DNS-01 records only through Manager APIs. Publication authority and DNS-01 credentials are separate. An xDS route ACK cannot stand in for an SDS secret ACK.

**Secure Transmission** decides whether a human and enrolled device may reach that application now. It consumes signed evidence. It must not write provider state to make a grant pass. Each authority has its own storage, credentials, rollback and restore boundary.

## A concrete deployment decision

The [Finance ERP fixture](../tests/erp-providers.mjs) publishes `erp.prod.corp.internal` at `10.80.0.20:443`. Its HTTPS origin is `10.80.1.20:8443`, authenticated as `erp-backend.prod.corp.internal`. The tunnel address receives exactly three permissions: TCP to the VIP on 443, plus TCP and UDP to its protected resolver on 53. No origin permission is present. The [gateway](../platform/vpn/gateway-agent/src/gateway-agent.mjs) checks equality rather than inclusion: a fourth permission is a failed admission, even with the expected three.

Three independent clocks matter. The application owner approves a deployment generation. Each provider advances its own observation sequence. An installed policy expires at its signed deadline. Polling old evidence cannot renew the observation, and reapplying the firewall transaction cannot reset its absolute expiry. In the [active scenario](../tests/active-interop.test.mjs), a two-second-old DNS observation with a 120-second freshness limit bounds revalidation to another 118 seconds. This is not the lifetime of the one-time tunnel assertion.

## The required path and failure behavior

1. **Publish and observe.** Approve the application ID, generation, site, tenant, FQDN, VIP, certificate identity and exact backend. Manager publishes the complete approved record and collects independent DNS evidence. Block on drift, mismatched values or unobserved intent.
2. **Prepare Envoy.** Issue a certificate for the exact SAN, deploy the route and secret, require independent current ACKs, verify backend mTLS health and run a separate HTTPS probe. An old working configuration is not evidence for a new generation.
3. **Authorize.** After human authentication and device verification, the broker checks the registry, current policy and provider evidence. A grant is short-lived, single-use and bound to the intended gateway. Deny on ambiguous scope, stale evidence or replay.
4. **Establish and restrict.** The managed client establishes IKEv2/IPsec through strongSwan. VICI supplies association lifecycle events. A tunnel alone is insufficient: the gateway must redeem the grant, install exact policy and receive a matching firewall acknowledgement before reporting application access.
5. **Reach ERP.** Allow the protected relay and the assigned VIP on TCP 443. Envoy checks the requested identity and forwards to the approved backend over mTLS. A separate backend firewall must deny direct client access even if someone knows the origin address.
6. **Revalidate or withdraw.** Refresh evidence without treating a stale observation as new. Deny new access and withdraw live access when evidence expires, a grant is revoked or a deployment is suspended. A provider outage must not create indefinite access.
7. **Retire.** Block new grants, drain and withdraw policy, remove publication under exact ownership, observe absence, retain a tombstone, and publish no active row for the same identity. Evidence of a completed deletion must survive polling and restart. Do not infer removal from an empty answer alone.

## Contracts to review together

| Interface | Producer | Consumer | Important distinction |
| --- | --- | --- | --- |
| Application records and DNS-01 | [Manager API](../platform/hexdns/services/manager-api/internal/api/hexshield.go) | [HexShield integration](../platform/hexshield/internal/integrations/hexdns/) | The [packaged v1 contract](../platform/hexdns/contracts/hexdns-hexshield/v1/) is narrower than current removal code. |
| DNS state | [HexDNS snapshot](../platform/hexdns/services/manager-api/internal/api/secure_transmission_snapshot.go) | [Polling worker](../platform/vpn/server/src/domain/integration-polling-worker.ts) | DNS v1 signs canonical data. Do not treat its envelope timestamps as independently signed evidence. |
| Application state | [HexShield builder](../platform/hexshield/internal/integrations/secure-transmission/snapshot.js) | [VPN adapter](../platform/vpn/server/src/domain/integration-adapter.ts) | HexShield v2 binds generation, scope, lifetime, digest and data. Commissioning approval is distinct from signature validity. |
| Enforcement | [Gateway agent](../platform/vpn/gateway-agent/src/gateway-agent.mjs) | [Firewall reconciler](../platform/vpn/firewall-reconciler/src/reconciler.mjs) | Policy delivery is not proof of installation. Require matching bounded readback and acknowledgement. |

Keep source high-water marks distinct from application deployment generations and local registry revisions. A reader needs a known source key and approved projection scope. Reject rollback and same-generation content conflicts. A successful retry with identical signed content must be idempotent; a read must not prolong provider-owned evidence by itself.
