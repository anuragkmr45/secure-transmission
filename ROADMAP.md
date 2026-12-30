# Engineering plan: prove one employee can reach one private application

Use this repository for new integrated work. Keep the component directories independently buildable. No C++ rewrite, shared database, second DNS writer or approval bypass. The target is measurable behavior, not a feature count. [Baseline](docs/IMPORT.md) · [Tests](docs/VERIFICATION.md) · [Design](docs/ARCHITECTURE.md)

## 0 — Repository consolidation (landed)

The three products, architecture assets and root checks are in one Git tree. The contract pin anchors to this tree. The first cross-component test covers a retirement-only snapshot. This is not yet an integrated network demonstration.

## 1 — Make the evidence path reliable (next)

Start with a failing active-ERP test. Keep provider fixtures at the SQL-row or repository boundary rather than returning already normalized consumer JSON. The existing [retirement test](tests/retirement-interop.test.mjs) demonstrates the wiring.

| Item | Location under `platform/` | Required result |
| --- | --- | --- |
| P0-01 | Root `tests/`, VPN `server/src/domain/integration-adapter.ts` and `external-application-runtime.ts` | Feed a real Go Manager response and HexShield builder output into the real reader. Assert one active ERP grant and deterministic denial codes for expired observations, scope/key mismatch, conflicting generation, missing proof, NACK and duplicate identities. Use ephemeral keys and synthetic input. |
| P0-02 | HexDNS `services/manager-api/internal/api/secure_transmission_snapshot.go`, `internal/store/secure_transmission_projection.go` | The handler already sets no-store. Verify the final routed HTTP response including middleware. Reproduce that Manager can emit RRSET_CONVERGED while the VPN currently accepts converged/matched. Normalize only a fully proven match; a serial mismatch or drift must remain denied. Exercise consistent reads, source-generation changes, evidence expiry and restoration. |
| P0-03 | HexShield `internal/integrations/secure-transmission/snapshot.js`, `internal/control-plane/activation.js` and `certificate-lifecycle.js` | Replace ambiguous domain extraction with explicit resource identity; do not fall back from SDS to the general gateway event. Check canonical SHA-256 leaf identity against the VPN format. Use an explicit generation-matched activation event, not an arbitrary latest health event. Shuffle rows and require identical output, with independent xDS and SDS NACK tests. |
| P0-04 | VPN `server/migrations/`, `server/src/domain/external-application-runtime.ts`, `gateway-policy-revalidation.ts` | Separate local registry version from approved external deployment generation. The current comparison uses application.version. Add explicit authorized binding and audit history; unbound records deny. Test edits, deploy, rollback, stale sessions and concurrent replacement. |

**Exit:** one real serialized active scenario plus denial and recovery traces. A future polling timestamp cannot rescue stale evidence. Any missing approval remains blocked. Run migration tests on disposable PostgreSQL starting from each original 095 and a fresh database.

## 2 — Bind access to enforcement

- **P0-05:** Follow `vpn/server/src/routes/tunnel.ts`, `vpn/gateway-agent/src/gateway-agent.mjs` and `vpn/firewall-reconciler/src/apply-acknowledgement.mjs`. Emit final admission only after successful single-use redemption, exact policy installation and matching ACK. Drop, delay, replay and reorder each acknowledgement; the client must never see premature access.
- **P0-08 before live diagnostics:** replace unrestricted state collection in `vpn/scripts/assurance/collect-linux-target-packet-path-evidence.mjs` and `vpn/deploy/local-strongswan/integration-client.sh`. Update the assurance guard and its tests together. Allow only approved key-suppressed metadata. If unavailable, fail closed. Assert no keys, tokens, raw packets or identities in test reports.
- **P0-06:** `vpn/gateway-agent/src/strongswan-vici-adapter.mjs` currently subscribes to child-updown and ike-updown. Add version-verified CHILD and IKE rekey handling with bounded old/new overlap, stale-event handling and reinspection on VICI reconnect. Lost correlation requires fresh authorization. Test delayed old-down, duplicate events and restart on the actual Linux release.
- **P0-07:** exercise `vpn/client/linux/src/platform.mjs`, `vpn/firewall-reconciler/src/nft-compiler.mjs` and `kernel-adapters.mjs`. Revoke during an active stream, expire policy during loss of control-plane connectivity, and restart the agent. Confirm both new and established traffic stop, including conntrack, IPv6 and alternate resolver paths. Preserve management recovery access.

**Exit:** a tunnel can exist while the application is denied; stale admissions cannot survive recovery.

## 3 — Close the lifecycle and run the isolated ERP lab

**P0-09/10.** Removal and tombstone code already exists in HexDNS `internal/api/hexshield_removal.go` and HexShield `internal/integrations/hexdns/application-record-removal.js`. The pinned capability fixture does not yet advertise the full removal lifecycle. Coordinate the contract revision and pin. Require exact owner, generation, RRset and TTL. Preserve unrelated values. A changed record must stop retirement, not trigger broad deletion. Test repeat requests, timeout after commit, ambiguous evidence, authoritative absence and restore. In the HexShield projection, prevent active and tombstone rows for the same application ID; test both rows arriving together, not just the clean tombstone case.

**P0-11.** Use two independently addressed Linux gateways, a managed Linux client, a protected DNS relay, isolated HexDNS authority, Envoy TLS 1.3, an ERP mTLS origin and a separate origin firewall. Use synthetic data, approved human MFA and device enrollment, scoped machine readers and separate DNS writers. Establish out-of-band console access, snapshots and rollback ownership first.

1. Capture protected and denied baseline paths. Establish DNS evidence and separate route, certificate, backend and probe evidence. Confirm the approved binding before admission.
2. Request ERP, connect, redeem, install and ACK. Query through the relay. Verify the gateway certificate and ERP response. Test wrong SNI, wrong Host, raw IP, alternate DNS, direct origin, unrelated application and unauthorized device. Require denial independent of client routing.
3. Suspend, revoke during traffic, restore via new authorization and retire. Record timestamps, correlation IDs, generations and redacted decisions. Observe DNS withdrawal and tombstone persistence after restart.

**Stop and rollback:** stop on unknown custody, non-lab routes, stale ownership, lost management access, leaked data or a bypass. Deny new grants, withdraw the test session, pause the lab reconciler, restore only the approved prior RRset via Manager after rechecking ownership, verify authoritative UDP/TCP and relay answers, and restore the isolated gateway and firewall baseline. Never write the provider database or zone files directly. Resume only after fresh matching evidence.

## 4 — Measure, then automate

- **P1-01/02:** verify real IKEv2, NAT-T, both rekeys, VICI disconnect, gateway restart and recovery on the second gateway with a fresh gateway-bound grant. Prove an assertion for A is unusable on B. Report reconnection time, not seamless HA without evidence.
- **P1-03:** compare direct isolated baseline, tunnel, and tunnel plus Envoy on identical hardware, MTU, payload and concurrency. Record versions, test duration, repeated runs, CPU, throughput, loss, latency percentiles, firewall ACK delay, rekey gap and time to last accepted packet after revocation. Set thresholds with the lab owner before testing.
- **P2-01/02:** optional read-only Go observer with bounded concurrency, deadlines, cancellation, redacted metrics and race tests. Exercise only approved library-supported crypto profiles with two interoperable endpoints. Record negotiated suites, unsupported combinations and downgrade refusal; do not infer hybrid support from configuration.
- **P2-03:** publish a reproducible demo, failure trace and benchmark report. Clearly distinguish code, lab evidence and externally approved deployment claims.
- **CI/CD last:** after local targets are repeatable, translate them into path-scoped checks. Keep privileged lab execution separate and opt-in; never put private evidence, signing keys or deployment credentials into pull-request jobs.
