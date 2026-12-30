# Secure Transmission — Zero-Trust VPN & Private Application Access Platform

**Anurag Kumar · Network security, backend systems & platform engineering**

[Interactive case study](portfolio/index.html) (open locally) · [Architecture](ARCHITECTURE.md) · [Reproduce the measurements](VERIFICATION.md#portfolio-benchmark) · [Source](../README.md)

## The brief: give Finance ERP access without opening the office network

A finance employee works from a managed laptop outside the office. They need HTTPS to ERP. Their laptop also knows the database address, the internal DNS management endpoint and several other employees’ addresses. **Which of those destinations should become reachable after the VPN connects?**

I designed Secure Transmission around one enforceable answer: the approved application listener and its designated DNS relay. The ERP origin stays behind a separate firewall. The user can lose application access while the underlying VPN still exists. This distinction lets an operator suspend ERP during an incident without relying on every laptop to disconnect voluntarily.

**My engineering scope.** I built the control-plane integration between the access broker, strongSwan, the Linux firewall, HexDNS and HexShield. That work includes application approval, signed evidence, policy compilation, acknowledgement matching and the tests that deliberately break those dependencies. I used strongSwan for IKEv2/IPsec, Envoy for the TLS proxy and established cryptographic libraries for signatures.

| What matters to a buyer | What an engineer can inspect |
| --- | --- |
| Limit what a compromised laptop can reach | An exact source-bound allowlist; an additional destination invalidates admission. |
| Know why access was denied | Distinct evidence for DNS drift, certificate delivery, backend identity, health, policy version and firewall acknowledgement. |
| Withdraw access without resurrecting old policy | Short-lived grants, generation checks, expiring observations and durable removal evidence. |
| Size the policy workload | A reproducible **9.116 ms p95** to sign, verify and compile **900 permissions** for 300 synthetic tunnel addresses on an Apple M4. This is local CPU work, not connection time. |

![Campus deployment: access broker, VPN gateways, protected DNS, Envoy, backend firewall and ERP](architecture/secure-transmission-architecture.png)

## The architecture: three decisions, two traffic boundaries

The diagram uses illustrative names. The [executable ERP scenario](../tests/erp-providers.mjs) uses tenant `finance`, site `dc1`, application `erp.prod.corp.internal` and the addresses below. These are synthetic fixtures, not customer infrastructure.

| Authority | Decision it owns | What it cannot decide |
| --- | --- | --- |
| **HexDNS** · Go, PostgreSQL | Was the intended record independently observed at the approved virtual IP (VIP)? | Whether a person may use the app, or whether the certificate reached Envoy. |
| **HexShield** · Node.js, Envoy | Does this deployment have the right listener, certificate, backend identity, health and independent probe? | Whether the employee’s device is authorized. |
| **Secure Transmission** · TypeScript, PostgreSQL, Linux | Can this user, device and tunnel use this exact deployment under current policy? | It cannot edit DNS or manufacture a passing gateway observation. |

```text
Managed Linux laptop
  │  IKEv2/IPsec
  ▼
VPN gateway (gateway-rack-a-01) · source-specific nftables policy
  ├── UDP and TCP 53 ── designated DNS relay
  └── TCP 443 ───────── 10.80.0.20 · HexShield / Envoy (gateway-a)
                             │  mTLS · erp-backend.prod.corp.internal
                             ▼
                         10.80.1.20:8443 · ERP origin
```

The VPN gateway and the application gateway are different machines in this design. The first restricts packets by address, protocol and port. The second checks the requested name and authenticates the upstream service. An IP allowlist alone cannot distinguish two virtual hosts sharing a listener. The backend network must separately admit only the proxy path: a successful HTTPS request through Envoy cannot prove that a direct route is blocked.

## Engineering decisions that changed the failure behavior

### Bind a human decision to a specific tunnel

**Problem.** A browser login does not identify an IPsec connection. A user might have two enrolled devices, reconnect through another gateway, or rotate a certificate while an earlier grant is still outstanding.

**Decision.** Keep human authentication, device possession and tunnel admission separate. The broker evaluates authentication freshness, MFA, server-timed device posture and the approved deployment. It issues a short-lived, single-use assertion binding the user’s authentication epoch, device, certificate fingerprint, application, intended gateway, tunnel instance, nonce and protected DNS. The gateway redeems it against the actual connection. Transaction-scoped locks serialize conflicting capacity, address and tunnel reservations.

**Trade-off.** More coordination at sign-in, but a copied grant cannot authorize a different connection simply because the username matches. Certificate renewal changes the binding. The device’s IKE identity encodes the UUID and certificate serial in a single 62-character label, avoiding collisions between certificate generations.

[Assertion verifier](../platform/vpn/server/src/domain/tunnel-assertion.ts) · [IKE identity](../platform/vpn/server/src/domain/device-ike-identity.ts) · [Posture clock](../platform/vpn/server/src/domain/device-posture-freshness.ts) · [PostgreSQL store](../platform/vpn/server/src/store/postgres.ts)

### Separate a new observation from a new deployment

**Problem.** A healthy poller can repeatedly download a signed statement about yesterday’s DNS. A publishing API can accept a change while a secondary still returns the old VIP.

**Decision.** Track an approved deployment generation independently of each provider’s source generation. Pin signing keys and scope during commissioning. Verify the HexDNS v1 and HexShield v2 projections using their respective contracts. Reject a cursor rollback or a different digest at the same generation. A new observation of the same RRset can legitimately advance the DNS source cursor without approving a different ERP deployment.

**Worked example.** With a 120-second freshness limit, an observation already two seconds old leaves **118 seconds** until revalidation. Polling the same observation again cannot reset that budget. The [integration test](../tests/active-interop.test.mjs) asserts that exact deadline. The durable worker maintains the ordering fence across retries; a signed envelope proves the source, not the continued truth of its contents.

[DNS producer](../platform/hexdns/services/manager-api/internal/api/secure_transmission_snapshot.go) · [Gateway producer](../platform/hexshield/internal/integrations/secure-transmission/snapshot.js) · [Consumer](../platform/vpn/server/src/domain/external-application-runtime.ts) · [Durable ingestion](../platform/vpn/server/src/domain/integration-durable-worker.ts)

### Treat route acceptance and certificate delivery as different events

**Problem.** DNS points to the right VIP and Envoy accepts the route, but the certificate secret is missing. A single green “gateway ready” flag would admit a user to a broken or unexpected endpoint.

**Decision.** Match configuration responses to issued resources, versions, node and nonce. Require separate acknowledgement of the route configuration (xDS) and TLS secret (SDS), plus the expected certificate, deployment activation, backend health and an independent HTTPS probe. A current rejection supersedes an older acknowledgement. Application-record automation and temporary ACME DNS-01 challenges use different credentials; a challenge writer does not need rights to retarget ERP.

**Operational result.** Losing the SDS acknowledgement while keeping xDS healthy produces `HEXSHIELD_APPLICATION_NOT_ACTIVE`. The broker returns HTTP 503 with `APPLICATION_EXTERNAL_RUNTIME_NOT_READY` instead of issuing a tunnel assertion. This tells the operator to inspect delivery of the certificate, not to change the employee’s role.

[Issued-response ledger](../platform/hexshield/internal/control-plane/issued-response-ledger.js) · [Activation](../platform/hexshield/internal/control-plane/activation.js) · [Backend identity](../platform/hexshield/internal/control-plane/backend-identity.js) · [Probe](../platform/hexshield/services/probe/server.js)

### Verify the installed permissions, not just a successful API call

**Problem.** A firewall might acknowledge the right policy version while an operator has supplied an overbroad grant. Conversely, a signed policy might be correct but never reach the intended gateway.

**Decision.** The gateway checks the signed apply acknowledgement, policy digest, generation, gateway and minimum policy epoch. For the redeemed source address, it requires set equality with exactly these three permissions:

| Destination | Transport | Reason |
| --- | --- | --- |
| ERP VIP | TCP 443 | Named application listener |
| Protected resolver | UDP 53 | Normal DNS queries |
| Same resolver | TCP 53 | Large or truncated responses and TCP queries |

A subset check would accept the correct three permissions plus an unintended fourth. The [gateway check](../platform/vpn/gateway-agent/src/gateway-agent.mjs) consumes each expected tuple exactly once. The [nftables compiler](../platform/vpn/firewall-reconciler/src/nft-compiler.mjs) emits constrained forward and return rules over a default-drop policy. Both directions include an absolute expiry check, so a delayed install cannot grant a fresh lifetime. A blanket established-flow rule would undermine withdrawal.

The [reconciler](../platform/vpn/firewall-reconciler/src/reconciler.mjs) records a durable reservation before replacing policy. It treats interrupted application and failed connection-tracking cleanup as recovery work, not evidence of a successful install. This choice favors denial over an unverified success state.

### Survive rekey without permanently trusting a stale session

**Problem.** During IKEv2 rekey, the replacement IPsec child security association (CHILD_SA) can come up before the old one goes down. Closing the entire session on the old down event interrupts a valid user. Treating every up event as a fresh login risks extending an obsolete decision.

**Decision.** I integrated strongSwan through its VICI Unix socket, using bounded, length-prefixed binary frames and explicit association correlation. The adapter tracks replacement children and authenticated IKE identity separately from the broker’s admission lifetime. A late event for the previous child does not authorize a different one. On restart, the gateway reinspects owned security associations before trusting them. After a control-plane disruption, the recovery question is which associations still have verifiable authorization, not merely which ones still exist in the kernel.

**Operational check.** Compare VICI lifecycle observations, Linux XFRM state, current policy and an application probe. For a translated client, include UDP encapsulation on port 4500 and test rekey through a changing network path. Reconnect time and packet loss are site measurements, not properties of the event parser.

[VICI adapter](../platform/vpn/gateway-agent/src/strongswan-vici-adapter.mjs) · [Lifecycle tests](../platform/vpn/gateway-agent/test/strongswan-adapter.test.mjs) · [Linux client](../platform/vpn/client/linux/src/platform.mjs)

### Make withdrawal durable

**Problem.** Restoring an old snapshot or retrying a delayed DNS write after retirement can silently re-publish the application.

**Decision.** Suspension blocks new grants and initiates withdrawal. Retirement additionally requires removal of the exact owned record, corroborated absence after the relevant cache lifetime, and a retained tombstone identifying the retired generation. A single empty DNS answer is insufficient. The DNS writer fences changes by zone; the consumer rejects a snapshot that describes the same identity as both active and retired. Restoring service requires an explicitly approved higher deployment generation, not replaying old evidence.

[Writer fence](../platform/hexdns/services/agent/internal/writer/fence_store.go) · [Removal projection](../platform/hexdns/services/manager-api/internal/store/secure_transmission_projection.go) · [Retirement test](../tests/retirement-interop.test.mjs)

## Benchmarks: what does a complete grant cost?

I compared a listener-only baseline with the actual permission shape required by the gateway. The baseline is **not** an admissible ERP policy. Each timing is for **one whole policy batch**: build and sign the Ed25519 envelope, verify it, then compile the nftables transaction to text. The harness checks the output on every iteration.

| Workload | Source IPs | Permissions | Directional permits | Signed JSON (B) | nft script (B) | p50 (ms) | p95 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| listener only | 1 | 1 | 2 | 544 | 804 | 0.194 | 0.224 |
| listener only | 100 | 100 | 200 | 13,207 | 44,134 | 1.069 | 1.191 |
| listener only | 300 | 300 | 600 | 39,000 | 132,424 | 2.627 | 2.893 |
| ERP + protected DNS | 1 | 3 | 6 | 795 | 1,668 | 0.199 | 0.210 |
| ERP + protected DNS | 100 | 300 | 600 | 38,519 | 131,702 | 2.787 | 3.063 |
| ERP + protected DNS | 300 | 900 | 1800 | 115,365 | 395,772 | 8.111 | 9.116 |

**Interpretation.** With 300 addresses, protected DNS triples the permission count. The p95 moves from 2.893 to 9.116 ms and the generated transaction grows from 132,424 to 395,772 bytes. Budget for the number of permitted flows, not just headcount. The next capacity constraint to measure on a gateway is the kernel’s transaction and cleanup cost. Dividing these timings into a theoretical sessions-per-second figure would skip most of the admission path.

**Method.** Apple M4, macOS arm64, Node.js 24.12.0, OpenSSL 3.5.4, [source revision 544ad07](https://github.com/anuragkmr45/secure-transmission/commit/544ad07a89b44d76e2c16c7e4ad5c79eaa30e1bd). One local process, deterministic synthetic addresses, fixed logical time, ephemeral signing keys, 15 warm-ups and 100 timed iterations per row. Nearest-rank percentiles. Excludes database and network I/O, kernel application, conntrack cleanup, IKE negotiation, TLS and application traffic. Results vary by host and load.

[Measurement code](portfolio/benchmark.mjs) · [Captured results](portfolio/measurements.json) · [Reproduction instructions](VERIFICATION.md#portfolio-benchmark)

### Signature migration: cost in bytes

I also exercised the strict dual-signature assertion verifier using real ephemeral Ed25519 and ML-DSA-65 keys through the Node cryptographic provider. The legacy assertion was **1,156 bytes** and the dual-signed envelope **7,700 bytes** (6.66×). Raw signatures were 64 and 3,309 bytes respectively; framing, encoding and metadata contribute to the total. A practical consequence is to test the entire serialized request against proxy and message-size limits before enabling a profile.

The verifier rejected **11 negative inputs**: seven changed bindings (device, gateway, certificate, nonce, application, tunnel and DNS), either missing signature, expiry and a legacy assertion under the strict profile. This measures **assertion authenticity and serialization**, not post-quantum IKE key exchange, QKD or certification.

[Envelope format](../platform/vpn/server/src/domain/signed-envelope-v2.ts) · [Transport evidence checks](../platform/vpn/server/src/domain/pqc-capability-evidence.ts)

## A client demonstration in four questions

1. **Why did Finance get access?** Trace the approved ERP generation, observed VIP, matching route and certificate, device binding and three exact policy permissions. The [enforcement harness](../tests/erp-enforcement.mjs) follows the broker routes through signed acknowledgement verification.
2. **What if a dependency lies or goes stale?** Compare a changed SOA serial, stale observation, current SDS rejection and expired probe in the [denial scenarios](../tests/active-interop.test.mjs). Each must block assertion issuance. Show the operator’s reason without showing credentials.
3. **What if a user knows the origin IP?** At the deployment boundary, verify that the correct hostname works over trusted TLS, a wrong Host or SNI and raw VIP cannot reach ERP, and the originating client cannot connect directly to the backend. Record both firewall and application evidence.
4. **What happens during maintenance?** Exercise suspension, policy withdrawal, rekey, gateway restart and retirement. Inspect the last successful application request, first denied request, policy generation, current DNS observations and recovery decision. Preserve aggregate diagnostics, not private keys or packet contents.

### Evidence a customer can request

| Acceptance question | Evidence and measurement boundary |
| --- | --- |
| Is the application accessible end to end? | From a managed Linux client: IKE/CHILD association, XFRM selectors, relay answer, exact firewall ACK, trusted TLS identity and authorized application response for one correlated attempt. |
| How quickly can access be revoked? | Measure from the committed suspension to the last successful existing-flow request **and** the first denied new grant. Include connection-tracking cleanup. |
| Does service recover safely? | Induce rekey, NAT rebinding, a gateway restart and loss of a provider independently. Record interrupted requests, denied stale grants, authorization revalidation and time to first correct response. |
| What capacity should we buy? | On representative hardware, report concurrent authorized tunnels, packet size, CPU, memory, p50/p95/p99 connect-to-ERP time, goodput and loss under policy churn. Separate WAN, proxy, origin and gateway costs. |

The integrated tests use routed Manager responses, synthetic provider rows and a simulated kernel boundary. These are useful for reproducing decisions; customer-specific network isolation, production capacity, uptime and recovery times require measurements on that installation. No customer data or live credentials are included.

**Engineering keywords:** IKEv2/IPsec, strongSwan VICI, CHILD_SA rekey, NAT-T, Linux XFRM, nftables, conntrack, per-application access, OIDC, MFA, PKI, ACME DNS-01, Envoy xDS/SDS, mTLS, authoritative DNS, PostgreSQL locking, idempotent reconciliation, signed snapshots, Ed25519, ML-DSA-65, Go, TypeScript, Node.js.

[Explore the architecture](ARCHITECTURE.md) · [Run the checks](VERIFICATION.md) · [Security boundaries](../SECURITY.md)
