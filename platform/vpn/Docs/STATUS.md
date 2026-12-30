# Secure Transmission: Done and Remaining Work

Linux and macOS functional acceptance clients and the customer-simulation
tester package have now been added. The
[current implementation handoff](../deploy/testing/IMPLEMENTATION-HANDOFF.md)
records source verification and the remaining implementation/native acceptance
gates; it does not promote the production tracker.

**Current engineering assessment, 24 October 2026:** see the
[readiness review](../READINESS-REVIEW.md) for newly completed fixes and fresh
test results, and the [air-gapped installation guide](../deploy/AIR-GAPPED-INSTALLATION.md)
for build, transfer and commissioning. Production remains blocked. The earlier
consolidation review and historical reference chapters below retain their own
dates and verification boundaries.

Review date: **21 September 2026**. Method: repository-wide file inventory, documentation consolidation, static searches and targeted source/test/configuration reading. No application, dependency installation, build, test suite, container, installer, network service or deployment was executed. This is a static engineering review, not independent security certification or line-by-line proof of every implementation.

## Release assessment

**The project is implemented in substantial parts but is incomplete as a production product.** The control plane, signed policy path, gateway/firewall orchestration, Windows client foundations and deployment/acceptance tooling exist. Real TPM attestation, production identity/trust/provider integration, target enforcement assurance and accepted operational evidence are not all complete.

Historical `DONE`, `DEV_VERIFIED` and “passed” statements in the reference chapters describe earlier recorded work. They have not been rerun or certified by this review. A successful static contract guard does not prove the hardware packet path, kernel enforcement, HA, performance or customer acceptance.

## What is implemented

| Area | Present in source | Verification still needed |
| --- | --- | --- |
| API and persistence | Fastify/TypeScript REST routes, closed request schemas, PostgreSQL store and 32 ordered/checksummed migrations | Full build and real PostgreSQL transaction/concurrency/capacity execution |
| Identity and administration | Named sessions, hashed service tokens, RBAC, CSRF/origin checks, MFA flows, security epochs, optional commissioned admin-device binding | Accepted production IdP/MFA contract and negative tests on deployed edge |
| Registry and policy | Application/device/user lifecycle, explicit user/device selectors, deny precedence, time/source/posture checks, controlled publication and approvals | Customer policy matrix, independent change-control and live revocation evidence |
| Audit | Transactional mutation/decision auditing, canonical chain, verification/export and correlation | Immutable off-box anchoring, retention, recovery and SIEM/WORM integration |
| Tunnel broker | One-use application-bound assertions, certificate-derived device identity, session redemption, heartbeat/revocation and gateway capacity/leases | Commissioned end-to-end IKE and database race/failure evidence |
| Gateway | TLS admission, canonical certificate-generation IKE identity, VICI lifecycle, exact broker/firewall generation and ACK checks | Real strongSwan/XFRM, rekey, revocation, overload, failure and 300-session evidence |
| Firewall | Signed full snapshots, durable high-water/reservation, atomic nftables apply, exact tuples, expiry deny-all, conntrack cleanup and signed ACK | Target kernel/interoperability/drift/no-bypass/MTU/failure/soak evidence |
| Windows service | CNG/TPM key and CSR orchestration, pinned TLS, native IKEv2 adapter, WFP compiler/controller, protected DNS, scoped IPC, posture and recovery flows | Actual attestation provider, signed release, early-boot/BFE containment and independent target bypass evidence |
| Desktop UI | JavaFX login/application/status/help UI and authenticated Windows named-pipe integration | Packaged Windows installation, accessibility, publisher/runtime parity and target lifecycle acceptance |
| External integrations | HexDNS/HexShield pinned signed polling, durable inbox/outbox, v2 closed schema, scope/epoch/tombstone and runtime-readiness checks | Released provider services, shared canonical IDs, signer/bootstrap/rollover and joint site evidence |
| Crypto artifacts | Ed25519 and SignedEnvelopeV2, external ML-DSA-65 command interface, strict parsing and artifact generation checks | Approved provider/toolchain, key ceremonies and full rotation/restore/interoperability evidence |
| Portal and demo | Static UI, computer CSV/manual onboarding, activation/TOTP, package catalog, embedded/split backend and Stage 1/integrated-IKE tooling | Physical multi-PC rehearsal and actual selected transport evidence |
| Operations | Offline bundle, signature/image binding, preflight, migration, backup/restore/recovery gates, rollback and support bundles | Signed site values, external HA dependency readiness, actual recovery and custody |
| Support service | Signed local knowledge, deterministic help, optional inference interface, prompt redaction and bounded telemetry | Production caller authentication, trusted per-user identity, model/runtime decision and isolation/load/HA acceptance |
| Assurance | Contract guards, evidence collectors/verifiers, release dossier and production blockers | Execution with live evidence and approved signers; tools cannot self-approve a release |

## Changes completed in this review

1. Consolidated the documentation into `ARCHITECTURE.md`, `OPERATIONS.md`, `DEMO.md` and this status document, with internal navigation and retained specialist procedures. Imported the textual procurement specifications before removing their duplicate document exports. The old root `Docs` tree is replaced by these four files.
2. Updated repository references, documentation-reading guards/tests, tracker evidence paths and export defaults so the old documentation layout is no longer required. Generated exports belong outside `Docs`; the four guides remain the documentation entry points.
3. Corrected API error handling in `server/src/app.ts`: framework client failures retain their HTTP status, including payload limit 413, unsupported content type 415 and rate limit 429. Public responses use fixed safe messages and retain plugin retry headers.
4. Corrected support HTTP error handling in `support-assistant/src/http-service.mjs` and snapshot classification in `support-assistant/src/support-assistant.mjs`: malformed JSON and invalid snapshots return safe 400 responses, oversized input returns 413, and unexpected internal failures return a fixed 500 without echoing parser/adapter details. Oversize handling leaves the request readable so the error response can be delivered.
5. Added regression cases covering the HTTP error boundaries. They are **written but unexecuted**. This review does not mark any production acceptance row as passed.

## Concrete remaining engineering work

| Priority | Gap and source evidence | Required completion |
| --- | --- | --- |
| P0 | `UnavailableTpmAttestationProvider.cs` returns null and `Client.Service/Program.cs` registers it | Implement/review an NCrypt/AIK attestation provider, bind fresh challenge to the CSR/key/device, integrate the approved RA verifier, and prove enrollment/renewal/revocation on target TPMs; do not weaken the required-attestation profile |
| P0 | WFP implementation uses persistent filters; component documentation explicitly lacks gap-free early-boot/BFE-down enforcement | Engineer/commission boot-time and unrecoverable-WFP-loss containment appropriate to the threat model; prove no traffic escapes during boot, BFE failure, native RPC timeout, adapter changes and service/process failure |
| P0 | Demo/local issuer and production IdP/CA/HSM/provider dependencies are different deployment lanes | Supply and integrate accepted production enrollment/identity/revocation contracts and remove demo-only exceptions from the production release |
| P1 | Strict PQ IKE support is gated and native Windows classical evidence is insufficient | Integrate a client/provider that actually negotiates the required RFC 9370/ML-KEM profile or obtain an explicit classical-only product disposition; no invented PQ support |
| P1 | Support HTTP input currently includes caller-supplied `principalHash` and state; the listener does not authenticate a production caller | Bind caller identity to a commissioned authentication boundary and derive per-user rate-limit identity there, or keep the optional service disabled for production; finish deadline/cancellation and model safety/capacity validation if inference is enabled |
| P1 | Windows local release builder rejects production signing; Java desktop retains the privileged .NET service | Complete the separate publisher-controlled release/promotion pipeline, signed executable inventory and tested install/repair/update/rollback/uninstall lifecycle |
| P1 | Key lifecycle event intake and future trust/entropy API seams are disabled | Finalize source-bound signed contracts and implement them only if required by the accepted release; keep unsupported ingestion closed |
| P2 | Large runtime/store/orchestration files and duplicated validation implementations span components | Refactor behind existing contracts after behavior is verified; retain cross-language/cross-service canonicalization, IPC and schema parity tests |

These are not all “just evidence.” The attestation and early-boot protections need implementation/commissioning work; production providers, identities and external services need integration. Writing replacements without their contracts and hardware proof would not complete the product safely.

## Validation work not performed

An equipped build/acceptance environment must execute locked dependency installation, server type checking/build/tests, component suites, script-contract suites, Helm rendering/validation, .NET tests and Java/Gradle tests. Then it must run database and live target acceptance. Regression additions in this change are specifically `server/test/app.test.ts` and `support-assistant/test/support-assistant.test.mjs`.

For PostgreSQL, provide `TEST_DATABASE_URL` locally. Six PostgreSQL integration suites and the capacity suite must execute with zero unintended skips. Use `run-server-postgres-integration-gate.mjs`, then `--include-capacity --target-sessions=300 --minimum-sessions=300` and retain the evidence outside the source tree. A local toolchain or Docker installation was not requested or attempted here.

An independent review should cover the complete threat model, public/admin/client attack surfaces, native WFP/IPC boundaries, provider command execution, session races, signed state rollback and external-service failures. No vulnerability database or supplier release status was checked during this repository-only review.

## Production tracker snapshot

The machine-readable production tracker retains 13 rows: **4 DEV_VERIFIED, 7 NOT_STARTED, 2 BLOCKED_EXTERNAL, 0 ACCEPTED**. “NOT_STARTED” describes production acceptance for those rows, even where development code exists. This review does not promote or reset those statuses.

| Row | Recorded status | What remains |
| --- | --- | --- |
| `ST-PROD-001` | BLOCKED_EXTERNAL | Purchaser requirement/RFI and operational thresholds |
| `ST-PROD-002` | DEV_VERIFIED | Signed completed T-30 site workbook |
| `ST-PROD-003` | DEV_VERIFIED | Released HexShield and accepted joint integration evidence |
| `ST-PROD-004` | DEV_VERIFIED | Released HexDNS and accepted reconciliation evidence |
| `ST-PROD-005` | NOT_STARTED | Governed gateway profile and commissioned IKE/XFRM/load/failover/soak |
| `ST-PROD-006` | NOT_STARTED | nftables/conntrack/WFP drift, removal, failure and no-bypass |
| `ST-PROD-007` | NOT_STARTED | Approved PQ providers, custody, interoperability and key lifecycle |
| `ST-PROD-008` | NOT_STARTED | Production integration runtime and external service HA |
| `ST-PROD-009` | NOT_STARTED | Windows attestation, signing, packet path and hardware/bypass acceptance |
| `ST-PROD-010` | NOT_STARTED | Support deployment/mode, identity, safety, load and HA decision |
| `ST-PROD-011` | NOT_STARTED | Production platform BOM, as-built HA, restore and rollback |
| `ST-PROD-012` | DEV_VERIFIED | Immutable evidence-store import and custody; secret-history remediation is separately blocking |
| `ST-PROD-013` | BLOCKED_EXTERNAL | Signed governed component/profile/supply-chain approval |

## External blocker register

<!-- external-blockers:start -->
| Tracker row | External owner | Required signed input |
| --- | --- | --- |
| ST-PROD-001 | Purchaser contracting/security authority | Requirement precedence, PQ disposition, gateway/proxy counts, trusted time, logging HA, RPO/RTO, retention, warranty and SLA; hash, approver, effective date and supersession rule |
| ST-PROD-013 | Purchaser contracting/licensing/security authority | Governed component list, strongSwan profile, PQ decision, complete SBOM/provenance/license/support/hardening evidence and scoped exceptions |
<!-- external-blockers:end -->

## Secret-history incident and evidence custody

`trackers/runtime-secret-exposure-remediation.json` records **BLOCKS_PRODUCTION** for previously committed runtime material under `demo-recommission-20260809-145231/runtime`. Earlier removal from the working tree does not establish removal from Git objects, remotes, forks, mirrors, caches or released archives. The tracker requires rotation/reissue and purge/custody evidence. This review did not inspect secret values, rotate credentials, rewrite history, change protected refs or force-push.

History rewriting and coordinated remote cleanup require a separate maintainer-approved operation and a complete ref/mirror inventory. Never “close” the incident by editing the tracker status without evidence. Do not paste secret values into chat; use protected local files/environment, and share only paths, hashes and custody metadata.

Old evidence paths on another developer's machine are historical custody references, not files available on this PC. Signed compatibility/evidence manifests bind old bytes; consolidation does not transfer their signatures to the new guides. Rebuild and sign a new consumer/release evidence kit before shipment.

## Closure order and acceptance rule

1. Review these unexecuted source changes and run the focused regression and documentation-consumer checks in an equipped environment.
2. Resolve secret rotation/history/custody and run repository preflight.
3. Obtain purchaser decisions and completed site values; commission IdP/PKI/DNS/database/registry/logging dependencies.
4. Complete the actual client attestation/containment/signing and provider integration gaps.
5. Run PostgreSQL integration and 300-session capacity, Linux packet-path/firewall/HA, Windows installer/WFP/DNS/bypass and joint HexDNS/HexShield acceptance.
6. Execute recovery, offline supply-chain, security review/penetration retest and operations handover.
7. Assemble the exact release dossier, verify artifact custody and approved signer policy, record every exception with owner/expiry, and obtain customer/security acceptance.

`scripts/assurance/run-production-readiness-blocker-gate.mjs` must remain blocking until its real requirements are met. A release may be called production accepted only after the required work and evidence are complete; this static review cannot make that declaration.

## Historical implementation and acceptance detail

The reference chapters below preserve earlier implementation inventories, test records and blocker handoff detail. Their dates and original evidence scopes matter. Treat old first-person promises and command lists as historical procedures, not actions performed in this review. The status and engineering gaps above are the current consolidated assessment.

## Reference chapter navigation

- [VPN, Firewall, And Windows Client Implementation Status](#ref-demo-29-vpn-firewall-implementation-status)
- [Implemented Platform And Production Boundary](#ref-operations-23-implemented-platform-and-production-boundary)
- [Production Software Plan Implementation](#ref-operations-31-production-software-plan-implementation)
- [Production External Blocker Register](#ref-operations-37-production-external-blocker-register)
- [Production Blocker Handoff and Closure Plan](#ref-operations-51-production-blocker-handoff-and-closure-plan)
- [secureTransmission Production Tracker](#ref-trackers-secure-transmission-production-tracker)
- [Production Readiness Audit Passes](#ref-trackers-production-readiness-audit-passes)
- [Runtime Secret Exposure Remediation](#ref-trackers-runtime-secret-exposure-remediation)
- [Changelog](#ref-changelog)

<!-- reference-chapter:ref-demo-29-vpn-firewall-implementation-status -->
<a id="ref-demo-29-vpn-firewall-implementation-status"></a>

## VPN, Firewall, And Windows Client Implementation Status

> Historical source record; not reverified on 21 September 2026.


<a id="ref-demo-29-vpn-firewall-implementation-status-release-decision"></a>
### Release Decision

Status date: 2026-07-29.

This repository is an acceptance-oriented engineering build. It is **not a
production VPN release**, no Windows MSI is approved for deployment, and the
Kubernetes chart must remain at `deploymentStage: acceptance`. The implemented
vertical slices are useful for integration and commissioning; the target
hardware, network, identity, PKI, installer, and packet-path gates below still
control production promotion.

Current tunnel target: strongSwan/IKEv2/IPsec. Target packet-path acceptance
requires Linux
XFRM state/policy/interface evidence and Windows IKEv2/IPsec transport evidence;
strongSwan/IPsec XFRM remains external evidence until proven on commissioned
gateway/firewall/client hardware with packet captures, failure injection,
revocation, rekey, NAT-T, and independent no-bypass testing.

The target contract is
[`ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter`](ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter).
The installation and acceptance sequence is
[`OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide`](OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide).

<a id="ref-demo-29-vpn-firewall-implementation-status-implemented-boundary"></a>
### Implemented Boundary

| Area | Implemented now | Production boundary |
| --- | --- | --- |
| Control plane | PostgreSQL-backed identities, devices, applications, policies, approvals, security epochs, sessions, revocation events, audit chain, signed artifacts, administrative termination, an authoritative PostgreSQL policy-change epoch with a bounded per-process gateway ETag cache, durable gateway runtime/desired state for exact endpoint discovery, capacity admission, activation, drain, and disable, strict device certificate lifecycle routes for enrollment, renewal, and revocation that accept only public CSR/attestation/thumbprint material, load and validate commissioned local CA material, reject PFX/private-key/password fields, issue client-auth DER chains only when the explicit non-production unattested-demo flag is enabled or a commissioned RA-signed attestation verdict binds the device id, CSR SHA-256, and CSR public-key SPKI SHA-256, require production renewal to present both mTLS proof for the current credential and an RA-attested rotated CSR key before CA issuance, require revocation mTLS proof to match the target credential thumbprint, persist public credential thumbprints/SPKI digests through audited mutations, publish a CA-signed DER CRL from revoked device certificate serials with bounded nextUpdate, and otherwise fail closed until TPM/RA attestation verification is commissioned, plus an optional OIDC ID/access-token-to-`st_session` exchange that validates issuer, local JWKS, separate audiences, subject consistency, token expiry, canonical duplicate-free MFA method evidence, exact MFA method/auth-time pair binding, MFA freshness, exact administrator-device pair binding, and ID/access-token security-epoch binding to the current local identity epoch before minting a capped broker session for the matching active user identity. Published applications now require a site-routable unicast IPv4 VIP, one valid TCP listener, at least one site-routable unicast IPv4 backend, unique backend names and host/port/protocol tuples, and backend targets separate from the protected VIP before any audited publish write; the policy-decision endpoint also denies unsafe legacy published manifests with `application_manifest_invalid`, fails closed on malformed stored device certificate validity windows, and returns no backend pool; and signed application artifact generation plus verification refuse unsafe manifest or allow-policy material before deployment. Newly observed gateways default disabled; activation invalidates older readiness and requires a later authenticated heartbeat. Drain/disable and redemption share a per-gateway transaction lock; token-bound heartbeats atomically retain at least the authoritative active-session count and cap the lease at token expiry; token revocation invalidates that lease; session heartbeat renewal is also bound to the current gateway runtime lease, the same gateway service token, ready runtime state, coherent positive runtime generation, nonzero runtime active-session count, and firewall generation matching the session policy; gateway policy materialization/signing also filters sessions through that same current runtime lease, rejects future-dated or internally inconsistent heartbeat windows plus nonsensical runtime capacity/generation state, and folds runtime lease expiry into the cache revalidation deadline so stale gateway readiness cannot keep firewall tuples signed until per-session expiry; the broker revocation-stream route has a strict response schema for safe-integer sequence/cursor bounds, gateway ID shape, IPv4 tunnel IPs, bounded reason codes, and date-time occurrence fields; failed optimistic-control versions are audited; the policy-decision endpoint returns the observed `gateway_policy_epoch`; and the portal displays that epoch in both the normal access-check result and the demo grant/revoke/user-scope controls, while the portal plus PowerShell helper include audited demo-only exact-device grant/revoke/list and user-scope controls that are disabled unless `DEMO_BOOTSTRAP_ENABLED=true`, require an MFA administrator session for the portal route, are forbidden in production config, can switch between `ANY_AUTHENTICATED_ON_DEVICE` and exact `SELECTED_IDENTITIES`, return the same epoch so demos can prove the gateway freshness signal advanced after a grant/revoke/user-scope change, and are documented in OpenAPI as demo-only with explicit session/MFA/demo-mode constraints | The built-in password/TOTP store is an integration fixture; the authoritative on-prem IdP, accepted production claim contract, raw TPM AIK/claim verifier behind the RA verdict, OCSP or site CRL rollout/monitoring integration, lifecycle mTLS boundary commissioning evidence, help-desk workflows, SIEM/WORM export, and HA database remain external |
| Application firewall contract | Explicit persisted TCP listener, IPv4 VIP, backend publication gate, manifest v4, and exact `(tunnel IP, VIP, protocol, port)` signed tuples | IPv6 tunnel pools and non-TCP listeners are not implemented; legacy incomplete applications are skipped fail-closed until corrected and republished |
| mTLS broker edge | Dedicated broker SNI separate from the admin portal, default TLS rejection for no SNI or unknown SNI, client-CA/CRL validation in NGINX, broker TLS session cache and tickets disabled so every connection receives current certificate/CRL validation, a digest-triggered rollout configured with `maxUnavailable: 0`, forwarded-leaf recomputation at the API, exact proxy CIDR trust, and API ingress limited to web pods | Must pass two-replica revoked-serial, expiry, rollover, CRL-fetch/rollout freshness, L4/SNI pass-through, and hostile-header tests on the commissioned load balancer/CNI; CRL metrics/alerts must be integrated with site monitoring |
| Gateway credentials | Bearer credential whose clear value is emitted once at creation, reusable until expiry/revocation, and bound to one gateway ID plus the SHA-256 thumbprint of one commissioned gateway certificate | Rotation/overlap and emergency revocation need site runbooks and failover evidence |
| Gateway agent | Bounded strongSwan/IKEv2 adapter with VICI IKE/Child SA lifecycle parsing, one-use assertion admission before IKE, certificate thumbprint and short correlation tuple matching, broker redemption with IKE metadata, session heartbeat, durable revocation polling, signed policy delivery, authenticated firewall apply-ACK gating, runtime readiness/capacity reporting, drain/disable handling, SA termination on revocation or failure, independent staleness gates, and systemd failure coupling to strongSwan and the firewall | The ACK and runtime lease are implemented, but target-host systemd/DAC commissioning, acknowledgement-key rotation execution evidence, external XFRM/kernel-state monitoring, real strongSwan/IPsec packet-path integration, maximum-policy removal latency, and node-failure tests remain acceptance gates |
| Firewall reconciler | Default-drop baseline, opened-handle revalidation for JSON runtime config/keyring/signed-snapshot inputs with empty/oversized/symlink rejection before parsing, strict normalized absolute runtime path and nftables table/interface validation before runtime construction, opened-handle acknowledgement private-key metadata revalidation before ACK signing, final acknowledgement-file opened-handle metadata and byte verification, opened-handle private firewall-state metadata plus canonical representation validation before high-water trust, stale malformed private reconciliation-lock recovery with live-PID blocking, Ed25519 snapshot verification including trusted-keyring shape validation, reconciler-side signing-key trust-material snapshotting, fail-closed verifier/startup policy-option validation, signed `policyEpoch`, signing-key validity at verification time plus the signed-snapshot `issuedAt`/`expiresAt` policy lifetime contained inside the signing-key validity window, strict generation high-water state plus configured `minimumPolicyEpoch` stale-epoch rejection, exact nftables rules, compiler-local tuple validation at the final nftables interpolation boundary, IPv6 tuple application disabled by default until commissioned, expiry/replay rejection, conntrack cleanup, stale cleanup retry removal when a newer signed policy re-authorizes the same tuple, normalized absolute `nft`/`conntrack` executable paths, deterministic low-influence process-runner environment instead of inherited service loader/proxy overrides, ACK-enabled startup/enforce fail-closed behavior for legacy applied state that lacks exact policy epoch/payload binding, exact bounded signed-policy envelope validation before computing the ACK payload digest, ACK-publisher exact schema-v3 state-key lock before signing gateway-visible kernel status, ACK-publisher refusal to sign unsafe kernel apply times or already-expired applied policies, exact same-generation ACK recovery for an already-installed policy whose signed generation, epoch, payload digest, expiry, and tuple set match the durable applied state, immediate deny-all installation if the kernel accepted a candidate policy but the durable applied-state write fails, fail-closed watch mode, best-effort pre-deny-all signed non-applied ACK publication during fail-closed transitions so a healthy ACK channel replaces an earlier applied ACK before the kernel is changed while deny-all still proceeds if that early ACK path is unavailable, and an atomic signed kernel-apply acknowledgement binding the exact generation, signed policy epoch, verified policy-payload digest, expiry, apply freshness, and `applied`/`degraded`/`failClosed` status | Real target-kernel nftables/conntrack enforcement, interface/routing behavior, IPv6 packet-path/no-bypass evidence before enabling IPv6 tuples, systemd/DAC fault injection, acknowledgement-key rotation, and independent kernel-state monitoring remain acceptance gates |
| Hybrid key-establishment interoperability profile | The production tunnel target is classical strongSwan/IKEv2 first, with strict PQC gated on RFC 9370 additional key exchange plus ML-KEM-768 negotiation, transcript/evidence binding, downgrade rejection, rekey, and failure testing | No PQC tunnel claim is approved until a PQ-capable IKE client and gateway pass interoperability and no-fallback acceptance on commissioned hardware |
| Windows client | A runnable fail-closed LocalSystem service composition root, handle-bound commissioned configuration validation with recursive forbidden PFX/PKCS#12/private-key/password/bundle/seed field and string-value rejection before deserialization, bounded commissioned multi-session IPC configuration with a replaceable authorized-session source snapshotted on each serve loop, including a Windows WTS-backed mode that discovers active local sessions and filters them to admin-commissioned user SIDs plus non-mutating service-context, WTS session, and TPM key-lifecycle self-checks that emit target-host evidence without opening IPC, enrolling a certificate, exporting private key material, or starting the tunnel, one protected named pipe per authorized SID/session pair, and per-logon OIDC state keyed by SID/session/logon-LUID, digest-bound executable inventory matching every WFP application role/path tuple, canonical fully qualified local-drive `.exe` executable-inventory path enforcement rejecting UNC/device roots, traversal, wildcards, and alternate data streams, one network role per commissioned WFP executable path, on-disk SHA-256 recheck before service startup, Authenticode trust plus approved publisher-certificate SHA-256 allow-list enforcement for each commissioned executable, a non-mutating executable-inventory self-check command for target-host evidence, a strict installer evidence manifest validator that rejects forbidden PFX/PKCS#12/private-key/password/bundle/seed fields and marker string values before deserialization and binds the package lifecycle to the commissioned executable inventory, LocalSystem SCM service, protected config ACLs, protected WFP lifecycle, signed/admin-approved update, rollback-fail-closed, and signed elevated uninstall requirements, and a signed-configuration-composed pinned-HTTPS device certificate lifecycle adapter plus returned-chain validator for enrollment, renewal, and revocation that sends only public CSR/attestation material, uses bootstrap bearer only for first enrollment, binds exact lifecycle API/TLS pins/issuing roots/revocation mode from the commissioned service file, bounds responses, rejects unexpected JSON, non-string issuer entries, and duplicate or leaf-repeated certificate material, builds the returned leaf plus issuers to commissioned custom roots with configured revocation policy, requires client-auth EKU, digital-signature key usage, CA=false leaf constraints, exact device DNS SAN, exact device URI SAN, and accepts revocation only as empty HTTP 204, mutually authenticated protected IPC, command-handler tunnel mutation authorization that rejects unbound local administrators for disconnect as well as connect/sign-in, SID/session/logon-LUID OIDC binding, bounded IPC peer-rejection backoff and rejection-budget exhaustion that disconnects the protected tunnel and closes IPC acceptance until service restart, exact WFP inventory verification including native layer/action/weight/condition-count shape, deterministic non-application condition-value fingerprints, exact native application-ID blob fingerprints resolved from the commissioned executable paths for every managed filter, restrictive protected-DACL WFP object creation granting SYSTEM full control and Administrators read-only access, pre-transaction ACL repair for existing managed provider/sublayer objects, readback comparison of the managed WFP provider/sublayer/filter security descriptors during health inspection, bounded WFP controller lock acquisition that reports `wfp_controller_lock_unavailable` instead of waiting indefinitely behind a retained native operation, 5-second WFP reconciliation, 15-second stale-health denial, bounded startup WFP/BFE recovery that keeps IPC closed until initial policy is applied and verified, emergency tunnel containment when runtime WFP recovery fails, OIDC/MFA lifecycle, TPM/CNG enrollment seams, strict OIDC/JWKS validation with exact discovery/token/JWKS media-type separation, distinct ID/access audience configuration, cross-audience token-boundary rejection, exact JOSE token-type binding, access-token nonce rejection, authorized-party binding on every token, unsafe JOSE header-hint rejection, canonical OIDC subject UUID enforcement, and positive safe-integer auth-epoch bounds, OIDC broker-session exchange adapter, commissioned `LocalMachine\My` machine-certificate selector requiring exact SHA-256 thumbprint, canonical device-bound CNG key name, and prior attestation approval, a Windows protected-DNS transition adapter bound to the signed policy's literal resolver IPs and one commissioned interface alias with rollback on partial failure, a strict IKEv2/IPsec driver adapter whose command line carries no tunnel assertion and whose evidence must match the exact gateway/profile, composed mTLS broker path, typed exact endpoint/gateway binding, post-broker assertion WFP re-verification before tunnel assertion consumption, IPv4/IPv6 blocks, bounded bootstrap/control permits, and exact-executable `ALE_AUTH_CONNECT` permits followed by an all-process block for the same endpoint | Production IdP acceptance, real TPM AIK/claim attestation evidence accepted by the CA/RA, CRL rollout/monitoring or OCSP integration for the lifecycle routes, retained target evidence for lifecycle trust-anchor delivery, retained target-machine executable-inventory, service-context, TPM key-lifecycle, and installer-manifest validation evidence for the commissioned binaries, independent early-boot/BFE-down evidence, independent WFP ACL repair/readback evidence on commissioned target hosts, retained target Windows WTS/session-change lifecycle and independent multi-session IPC load evidence, signed MSI/update/uninstall execution evidence, target IKEv2/IPsec packet-path proof, real DNS/WFP/adapter hardware bypass tests, and target fault-injection proof for retained native WFP operations remain release blockers |
| Kubernetes HA package | Three control planes, three control workers, four gateway/firewall workers, PDBs, topology spread, default-deny NetworkPolicies, offline chart verification, immutable image references, NGINX admin portal source allow-list rendering from `public.adminPortalAllowedCidrs`, production preflight rejection of internet-wide admin portal sources, and production rejection of the experimental DaemonSet data plane | External HA PostgreSQL, IdP, CA/revocation, DNS/NTP, load balancers, registry, monitoring, backup, CNI behavior, administrator device/jump-host posture, source-IP preservation, and physical failure domains must be commissioned |
| Windows LAN demo | Runnable administration, local MFA, access grant/removal, selected-user browser login for the same enrolled PC, and disposable application mTLS demonstration; its per-device bundle reads the password stored beside its PFX, tries a modern PFX first, falls back to a compatibility PFX, and reports stale/incomplete bundle causes instead of asking the user to guess a password, while the live listeners bind only `192.168.0.8:8443` and `192.168.0.8:9443`. The current stable-ID host rules are enabled inbound Private-profile allows limited to those exact local ports/address and remote `192.168.0.0/24`; the helper also verifies the effective inbound-block profile, active Private interface, and broader applicable-rule conflicts | The IP-literal no-SNI exception is allowed only for this broker-disabled disposable demo and remains false for production/Kubernetes. A prompt-free certificate install requires either GPO/MDM-predeployed demo CA trust or an elevated installer; a non-administrator with no pretrusted CA fails immediately. Co-locating the demo password and PFX is lab-only. Browser `/login` is a disposable local username/password/TOTP fixture with a short-lived secure gateway cookie, not the production OIDC-to-VPN-client identity binding, and production distributes no PFX. |

<a id="ref-demo-29-vpn-firewall-implementation-status-verified-evidence-in-this-workspace"></a>
### Verified Evidence In This Workspace

The latest clean run must be repeated from the immutable release candidate.
Current development evidence is:

> Evidence ledger note (2026-07-29): production evidence is valid only when it
> exercises the strongSwan/IKEv2/IPsec target stated above.

The latest archived pre-migration local proof-pack summary is
`local-proof-pack-20260727T071220Z/summary.json`. It is held outside the source
tree under the custody rules in
[Repository Evidence Governance](OPERATIONS.md#ref-operations-36-repository-evidence-governance).
It ran the server gateway-policy materialization gate, gateway
refreshed demo-acceptance gate, revocation-latency gate, firewall tuple-removal gate, signed revoke-to-firewall
policy handoff gate, firewall production-config guard, gateway
production-config guard, gateway acknowledgement-key rotation gate,
cross-component firewall-to-gateway acknowledgement-key rotation gate,
systemd/DAC packaging guard, Linux gateway/firewall target-host commissioning
guard, target packet-path acceptance guard,
targetPacketPathAcceptanceGuard,
VPN HA traffic acceptance guard,
static kubeadm HA bootstrap guard, on-prem dependency commissioning guard,
external HA services acceptance guard,
operations resilience acceptance guard,
operationsResilienceAcceptanceGuard,
externalHaServicesAcceptanceGuard,
entropy/key-rotation acceptance guard,
security assurance acceptance guard,
production identity/PKI acceptance guard,
broker edge mTLS/CRL acceptance guard,
brokerEdgeMtlsCrlAcceptanceGuard,
admin control-plane acceptance guard,
offline supply-chain acceptance guard,
external access/load-balancer/no-bypass contract guard, Kubernetes data-plane
acceptance guard,
gatewayFleetLifecycleAcceptanceGuard,
Windows client target-host commissioning guard,
Windows client release-acceptance guard,
Windows installer/enrollment acceptance guard,
windowsClientInstallerEnrollmentAcceptanceGuard,
Windows application-guard/protected-DNS acceptance guard,
windowsClientAppGuardDnsAcceptanceGuard,
Windows client hardware/bypass acceptance guard,
Windows client production promotion guard,
production acceptance dossier guard,
production promotion preflight guard,
production dossier verification-suite proof,
evidence-manifest generation, manifest verification, and post-manifest
production-promotion site preflight in one command. This workstation used the
approved already-loaded Docker Helm image through `-UseDockerHelm`, so this
proof pack includes Kubernetes HA render and Kubernetes production guard
artifacts as render-only evidence.
The matching archived handoff manifest is
`local-proof-pack-20260727T071220Z/demo-evidence-manifest/manifest.json` in that
same governed evidence store.
It now carries retained-artifact uniqueness and secret-material rejection
counters for the Linux data-plane, target packet-path, VPN HA traffic, gateway
fleet lifecycle, external no-bypass, site-prerequisite, external-service,
operations, crypto/rotation, assurance, identity/PKI, broker mTLS/CRL, admin,
offline supply-chain, Windows release, Windows installer/enrollment, Windows
application-guard/protected-DNS, Windows hardware/bypass, and Windows
production-promotion evidence classes. The Linux data-plane class is now pinned
to named target-host contract, node-resident gateway/firewall, fail-closed
systemd, nftables/conntrack, strongSwan/IPsec XFRM, HA no-bypass, ACK-key, 300-tunnel
N-1 soak, and direct-denial acceptance checks instead of accepting aggregate
target-host counters alone. The kubeadm HA bootstrap class is now
pinned to named external-API-load-balancer, stacked-etcd, control/worker join
separation, exact 3/3/4 node-layout, three-zone, no-overlap, default-deny, role
taint, and gateway/firewall surviving-capacity checks instead of accepting
aggregate pass counters alone. The on-prem dependency class is now pinned to
named HA PostgreSQL, CA/revocation, IdP/MFA, DNS/NTP, offline registry,
monitoring/audit, network no-bypass, retained-artifact safety, chart/schema, and
runbook/source checks instead of accepting aggregate prerequisite counters
alone. The external HA services class is now pinned to named PostgreSQL HA,
identity/PKI, DNS/NTP, Kubernetes/network, offline registry/monitoring/backup,
target-matrix, retained-artifact safety, downstream guard-link, production
dossier, documentation/status, proof-pack, and manifest-retention checks instead
of accepting aggregate HA service counters alone. The operations resilience
class is now pinned to named observability/audit, backup/restore,
rollback/break-glass, support/incident, retained-artifact safety, downstream
guard-link, operations guide, handover, production dossier, proof-pack, and
manifest-retention checks instead of accepting aggregate recovery counters
alone. The security assurance class is now pinned to named exact-contract,
assurance-review, penetration-test, key-ceremony, rollback-drill,
risk-register, retained-artifact, production-dossier, documentation/status,
proof-pack, and manifest-retention checks instead of accepting aggregate
final-assurance counters alone. The offline supply-chain class is now pinned to
named exact-contract, workload-image, offline-bundle,
signature/SBOM/provenance, Node-runtime, install-runtime, retained-artifact,
offline-lock, verifier/importer/installer, digest-pin, no-latest, chart/schema,
documentation/status, and version-pin checks instead of accepting aggregate
supply-chain counters alone. The Windows release class is now pinned
to the exact named release-boundary checks for signed package lifecycle,
no-PFX/TPM-backed identity, WFP no-bypass behavior, IKEv2/IPsec tunnel binding,
documentation/status blockers, and installer-manifest behavior instead of
accepting aggregate pass counters alone.
The manifest writer and verifier now also require the entropy/key-rotation
guard's named production-boundary checks for entropy-source retention,
rotation/rekey retention, no raw QRNG key/seed or dummy-seed evidence, approved
non-"quantum encrypted" claim wording, and ACK-rotation retired-key rejection.
The production live-evidence readiness writer now also requires the retained
Windows client production-promotion guard artifact to carry the named no-PFX,
TPM/RA enrollment, classical IKEv2/IPsec tunnel plus gated RFC 9370/ML-KEM PQC profile, WFP/DNS no-bypass, signed
package lifecycle, and owner-signoff boundary checks instead of accepting only
aggregate counters.
It now also requires the retained Windows application-guard/protected-DNS guard
artifact to carry the named final executable inventory, exact WFP ALE
application-ID permit, all-process endpoint block, selected-user/session
isolation, protected-DNS transition, DNS spoofing/exfiltration/DoH/DoT/DoQ/QUIC
negative, and WFP-before-readiness runtime checks instead of accepting only
aggregate counters.
It now also requires the retained Windows hardware/bypass guard artifact to
carry the named target-matrix, WFP/network bypass, no-PFX TPM/MFA/IKEv2-IPsec,
installer/WFP parity, retained-evidence safety, target-hardware blocker,
production-dossier, proof-pack, and manifest-retention checks instead of
accepting only aggregate counters.
It now also requires the retained production identity/PKI guard artifact to
carry named production IdP/MFA, no-PFX CSR lifecycle, RA attestation,
mTLS renewal/revocation, CRL/OCSP, fresh-MFA registry access-control mutation,
admin/user-access, and MFA/device-bound tunnel assertion plus MFA-gated admin
tunnel-session termination checks.
It now also requires the retained admin control-plane guard artifact to carry
named administrator jump-host/source-CIDR/device inventory, MFA/reauth/audit,
Kubernetes/external-access binding, NGINX broker separation, NetworkPolicy
scoping, admin-device-bound OIDC, and no-single-admin-PC checks.
It now also requires the retained broker edge mTLS/CRL guard artifact to carry
named broker SNI/L4 pass-through, NGINX client CA/CRL, revoked/no/expired
certificate rejection, hostile-header rejection, trusted proxy CIDR, verified
mTLS peer thumbprint, CRL digest rollout, and maxUnavailable-zero checks.
It hashes the latest demo acceptance summary, packet-path/rekey verifier log,
PostgreSQL capacity result, route-level server gateway-policy materialization
result proving signed 300-session exact tuple output plus demo administrator
access-control evidence for disabled production mode, service-principal
rejection, missing-MFA rejection, missing `policies:write` rejection, tunnel-only
source-zone/MFA/compliant-posture policy-shape rejection, MFA
admin grant/check/revoke, selected-user scope, and gateway policy epoch
advancement, 300-session gateway
revocation-latency result, and 300-session firewall tuple-removal/conntrack
cleanup result, plus the 300-session signed revoke-to-firewall policy result
that proves generation advancement, exact post-revoke payload binding,
stale-policy replay rejection, and conntrack cleanup, the firewall
production-config guard that rejects
missing apply acknowledgements, overlapping policy/ACK key IDs, reused ACK
private-key paths, uncommissioned IPv6 tuple application, and slow watchdog
intervals, plus unknown top-level or acknowledgement production shortcut keys,
the gateway production-config
guard that rejects legacy no-ACK/no-runtime-heartbeat mode, slow policy or
revocation polling, loose ACK freshness, slow runtime heartbeats, broker
secret path reuse for the ACK keyring, and unknown production shortcut keys
across the top-level, broker, pool, firewall-ACK, and runtime-heartbeat
configuration contracts, and source-locks that gateway service-token emergency
revocation terminates active sessions immediately with
`gateway_credential_revoked`, withdraws runtime readiness by clearing the
accepting lease and service-token binding immediately, and rejects later
heartbeats with the revoked token while stale-snapshot redemption is rejected,
gateway acknowledgement-key rotation
proof that accepts the new `firewall-ack-b` key during the planned overlap and
rejects retired `firewall-ack-a` material as `not currently trusted`, plus
rejects a fresh signed fail-closed ACK whose high-water generation does not
cover the delivered policy generation and proves that a valid fail-closed
firewall ACK is reported as `unavailable` with firewall generation `0` while
new client admission is denied as `gateway_not_ready`,
cross-component firewall-to-gateway ACK rotation proof that uses the firewall
publisher and gateway reader to accept both old/new keys during overlap and
retains the applied signed policy epoch `42` while rejecting retired old-key material with
`INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT`, systemd/DAC packaging proof with 22
checks for exact systemd source-file and section-key contracts, fail-closed
ordering, unprivileged gateway-agent execution, least-capability firewall
execution, protected runtime/state directories, and read-only policy inbox
sharing, Linux gateway/firewall target-host commissioning proof with 42 checks
for eight non-mutating target-host
self-checks, node-resident systemd ordering, default-drop before VPN accept,
nftables/conntrack tuple behavior, strongSwan/IPsec XFRM packet-path evidence,
per-gateway readiness withdrawal, N+1 HA/no-bypass evidence, unique
acknowledgement-key material, rollback/high-water preservation, and monitoring
requirements, plus eight exact retained target-host evidence artifact names,
retained-artifact uniqueness, and retained evidence-name rejection for secret
material, acknowledgement keys, IKEv2 profiles, or client bundles, target
packet-path proof with 31 checks for production strongSwan/IKEv2/IPsec,
charon/swanctl and OpenSSL versions, Linux XFRM state/policy/interface and Windows IKEv2/IPsec adapter evidence,
production non-IPsec fallback rejection, nftables/conntrack and WFP/protected-DNS
state, protected-application reachability only through the tunnel, direct VIP
and backend denial, entitlement denial, DNS/IPv6/encrypted-DNS/QUIC bypass
denial, timer rekey, gateway/firewall restart, IPsec/XFRM failure withdrawal,
node-loss failover, policy removal, certificate revocation, client crash and
sleep/resume no-bypass behavior, 300 concurrent users, monitoring/audit
correlation, 23 exact retained packet-path evidence artifact names,
exact gateway/firewall, Windows target, traffic, resilience, performance,
and retained-evidence contract keys, uniqueness enforcement, and rejection of secret-material, client-bundle,
legacy transport-profile, or tunnel-key evidence names, plus a read-only Linux
gateway/firewall collector for target inventory, strongSwan/IPsec XFRM version, and
nftables/conntrack retained reports plus a read-only Windows target-PC
collector for host inventory, client self-check, network/WFP/DNS,
certificate inventory, and executable hash/signature retained reports, plus a
target packet-path evidence bundle verifier that rejects missing/extra retained
artifacts and secret-material-looking names, validates known collector report
kinds/results, hash-binds every retained file, verifies the direct
VIP/backend denial matrix has denied client-LAN and admin-network rows with no
authorized direct exceptions, verifies entitlement-denial, policy-removal, and
certificate-revocation behavior reports carry the required deny/terminate
booleans, verifies rekey/restart/IPsec-XFRM-failure/failover/client no-bypass
resilience reports carry the required fail-closed/reconnect/no-bypass
booleans, verifies Windows IKEv2/IPsec adapter, WFP/protected-DNS transition, and
monitoring/audit correlation reports, requires the packet-capture artifact to
look like a zstd archive and the signed acceptance artifact to look like a PDF,
and verifies the retained performance report
covers at least 300 concurrent users, two protected apps, sixty minutes, and
threshold-bounded latency/loss/throughput/reconnect/rekey/firewall/revocation
metrics bound to the approved completed-site packet-path SLOs when sentinel
rejection is enabled, and production dossier live-evidence readiness now
requires the IdP/MFA semantic report to carry
`productionIdentityPkiAcceptanceGuardPassed` plus a retained
`productionIdentityPkiAcceptanceGuardResult` artifact whose guard kind/result,
passing check set, production IdP/MFA, admin user/device/application access,
device-certificate, PKI revocation monitoring, and 18-artifact
retained-evidence summary are parsed, requires the administrator
jump-host/device posture semantic report to carry
`adminControlPlaneAcceptanceGuardPassed` plus a retained
`adminControlPlaneAcceptanceGuardResult` artifact whose guard kind/result,
passing check set, commissioned admin source CIDR, jump-host,
administrator-device, Kubernetes ingress, admin posture, and 16-artifact
retained-evidence summary are parsed, requires the broker edge mTLS/CRL
rollover semantic report to carry `brokerEdgeMtlsCrlAcceptanceGuardPassed`
plus a retained `brokerEdgeMtlsCrlAcceptanceGuardResult` artifact whose guard
kind/result, passing check set, SNI load-balancer, NGINX mTLS, CRL/revocation
rollover, and 16-artifact retained-evidence summary are parsed, requires the
gateway fleet lifecycle semantic report to carry
`gatewayFleetLifecycleAcceptanceGuardPassed` plus a retained
`gatewayFleetLifecycleAcceptanceGuardResult` artifact whose guard kind/result,
passing check set, four gateway/firewall workers across at least three failure
domains, heartbeat/lease bounds, administrator activate/drain/disable lifecycle
evidence, failover/no-bypass policy, and 14-artifact retained-evidence summary
are parsed, now source-locks the named gateway fleet lifecycle guard checks for
disabled-by-default gateways, administrator activate/drain/disable, bounded
readiness leases, ACK freshness, current-MFA route-level lifecycle mutation,
active/ready/below-capacity admission, endpoint
withdrawal, fresh gateway-bound failover assertions, token revocation,
300-session survival, no-bypass during failover, and retained owner evidence,
requires the Linux gateway/firewall target-host semantic report to
carry `linuxDataplaneCommissioningGuardPassed` plus a retained
`linuxDataplaneCommissioningGuardResult` artifact whose guard kind/result,
passing check set, systemd/firewall-kernel/tunnel-gateway/HA-no-bypass/package
thresholds, and eight-artifact retained-evidence summary are parsed, now
source-locks the 42 named Linux target-host checks for exact contract keys,
dedicated node-resident gateway/firewall workers, fail-closed systemd ordering,
nftables/conntrack behavior, strongSwan/IPsec XFRM and revocation evidence, local-health
withdrawal, HA no-bypass proof, ACK-key safety, 300-tunnel N-1 soak evidence,
and direct VIP/backend denial acceptance, requires the
strongSwan/IPsec packet-path
semantic report to carry
`packetPathEvidenceBundleVerified` plus a retained
`targetPacketPathBundleVerification` verifier artifact whose kind/result,
passing check set, and 23-artifact hash binding are parsed, and requires the
300-user HA semantic report to carry `vpnHaTrafficAcceptanceGuardPassed` plus a
retained `vpnHaTrafficAcceptanceGuardResult` artifact whose guard kind/result,
passing check set, and 300-session N+1 capacity summary are parsed, now
source-locks the named VPN HA traffic guard checks for four gateway/firewall
workers, one-gateway-loss 300-session survival, per-gateway capacity math,
multi-application rekey/reconnect/policy-removal/revocation load, retained
evidence names, and 24-72 hour soak requirements, and
requires the physical no-bypass semantic report to carry
`physicalNoBypassExternalAccessGuardPassed` plus a retained
`externalAccessContractGuardResult` artifact whose guard kind/result, passing
check set, 14-row direct-denial matrix, per-gateway endpoint mode, and retained
no-bypass artifact summary are parsed, now source-locks the named
external-access no-bypass guard checks for L4 TLS pass-through, no shared UDP
VIP, protected VIP/backend denial, and tunnel/firewall-only application access,
and requires the Windows
app-guard/protected-DNS semantic report to carry
`windowsClientAppGuardDnsAcceptanceGuardPassed` plus a retained
`windowsClientAppGuardDnsAcceptanceGuardResult` artifact whose guard
kind/result, passing check set, final executable inventory, WFP ALE
application guard, user-scope/session, protected-DNS transition,
DNS-abuse-negative matrix, and 16-artifact retained-evidence summary are
parsed, requires the Windows hardware-bypass semantic report to carry
`windowsClientBypassAcceptanceGuardPassed` plus a retained
`windowsClientBypassAcceptanceGuardResult` artifact whose guard kind/result,
passing check set, target hardware matrix, WFP/network bypass, identity/
certificate/tunnel, installer/operations, and retained-evidence summary are
parsed, and requires the Windows
signed-installer semantic report to carry
`windowsClientReleaseAcceptanceGuardPassed` plus a retained
`windowsClientReleaseAcceptanceGuardResult` artifact whose guard kind/result,
passing check set, signed package, identity/certificate, network-bypass,
tunnel, and retained-evidence summary are parsed, and requires the Windows
installer/enrollment semantic report to carry
`windowsInstallerEnrollmentAcceptanceGuardPassed` plus a retained
`windowsInstallerEnrollmentAcceptanceGuardResult` artifact whose guard
kind/result, passing check set, no-PFX/no-password TPM enrollment summary, and
14-artifact retained-evidence summary are parsed, and requires the Windows
client production-promotion semantic report to carry
`windowsClientProductionPromotionGuardPassed` plus a retained
`windowsClientProductionPromotionGuardResult` artifact whose guard kind/result,
passing check set, identity/enrollment, tunnel/IPsec, WFP/DNS/no-bypass, package
lifecycle, operator acceptance, and retained-evidence summary are parsed,
strongSwan VICI integration proof is included only when it validates the current production adapter,
kubeadm HA bootstrap proof with 40 checks for exact source-file/node-layout
role keys, exact control-plane/control-workload/gateway-firewall label rows,
the external API load-balancer endpoint,
stacked local etcd, hardened API/kubelet settings, separated control-plane and
worker join templates, a 3-control-plane/3-control-worker/4-gateway-firewall
node layout across three zones, unique exact role placeholders, exact role
taints, gateway/firewall capacity after the largest single-zone loss, and the
live-cluster validator,
on-prem dependency commissioning proof with 32 checks for the eight
`sitePrerequisites` acknowledgements, exact prerequisite/evidence object keys,
and retained HA evidence requirements for PostgreSQL, CA/revocation, IdP/MFA,
DNS/NTP, offline registry, monitoring/audit, CNI/API/load-balancer readiness,
and physical no-bypass routing,
external HA services proof with 27 checks for PostgreSQL failover/restore/PITR,
IdP/MFA/JWKS fail-closed behavior, CA/CRL/OCSP/HSM and TPM/RA acceptance,
DNS/NTP failover and clock-skew behavior, Kubernetes API/etcd/CNI failover,
portal/broker and per-gateway load-balancer behavior, offline-registry
installation, monitoring/SIEM/WORM export, encrypted redacted support bundles,
backup/restore/rollback/break-glass drills, physical no-bypass ACLs, reconnect
storm under dependency failover, dependency fail-closed negative matrix, exact
PostgreSQL, identity/PKI, DNS/NTP, Kubernetes/network,
offline-registry/monitoring/backup, target-matrix, and retained-evidence
contract keys, and 14 retained external-services evidence artifact names,
operations resilience proof with 27 checks for gateway/firewall/API/broker and
dependency observability, direct-bypass alerts, audit-chain verification and
SIEM/WORM anchoring, dropped-event/backpressure alerts, time/certificate/CRL/
OCSP expiry alerts, PostgreSQL isolated restore, etcd snapshot restore,
release media recovery, CA/HSM and DNS restore, accepted RPO/RTO, restored
audit-chain continuity, offline bundle and Helm values rollback, firewall
high-water rollback protection, retired signing/ACK-key reuse rejection,
dual-control time-bounded break-glass, encrypted redacted support bundles,
incident evidence transfer, customer operations handover, exact
observability/audit, backup/restore, rollback/break-glass, support/incident,
and retained-evidence contract keys, and 11 retained operations evidence
artifact names,
entropy/key-rotation acceptance proof with 18 checks for the approved
cryptographic claim boundary, classical IKEv2/IPsec plus gated RFC 9370 ML-KEM-768 profile,
ML-KEM downgrade rejection, target strongSwan/IPsec XFRM packet-path evidence, QRNG as only a health-tested optional entropy source mixed
into an approved DRBG, no dummy or directly reused QRNG seed in production,
bounded IKE/Child SA rekey plus documented IPsec lifetime policy, simultaneous rekey load, gateway/firewall ACK-key
rotation, CRL rotation, certificate renewal, gateway-token rotation and
emergency revocation, rollback high-water preservation, and 18 retained
entropy/key-rotation evidence artifact names,
security assurance acceptance proof with 18 checks for system, VPN
gateway/firewall, and Windows client threat model approval, independent code
review, dependency/supply-chain review, cryptographic and privacy/audit-log
review, penetration testing plus retest evidence, HSM/CA/gateway/firewall and
break-glass key ceremonies, backup escrow/restore/destruction evidence,
emergency revocation and rotation drill proof, gateway/firewall/control-plane
failure drills, database restore, CRL/OCSP failure, offline-bundle rollback,
policy high-water rollback, break-glass access, risk exception governance,
operations handover, monitoring/audit retention acceptance, customer
acceptance, and 20 retained security-assurance evidence artifact names,
production identity/PKI acceptance proof with 35 checks for authoritative
IdP/MFA, HTTPS-pinned OIDC/JWKS with separate audiences, subject consistency,
MFA freshness, admin reauthentication and session invalidation, one-time MFA
enrollment, no-PFX CSR-only device certificate lifecycle, RA-signed TPM
attestation binding device id plus CSR/public-key digests, client-auth
certificate profile, mTLS renewal/revocation proof, malformed stored
device/credential validity-window rejection before certificate lifecycle
continuation, CA-signed CRL publication, broker revoked-certificate rejection,
CRL/OCSP/HSM monitoring, exact identity/MFA, device-certificate,
admin/user-access, and PKI-monitoring contract keys, and 18 retained
identity/PKI evidence artifact names,
Broker edge mTLS/CRL acceptance proof with 31 checks for exact contract/site,
SNI/load-balancer, NGINX mTLS, revocation-rollout, and retained-evidence keys,
dedicated broker SNI,
portal/broker separation, L4 TLS pass-through with no load-balancer TLS
termination, source-IP preservation, no-SNI/wrong-SNI rejection, NGINX client
CA/CRL validation, broker-only mTLS, disabled broker session cache/tickets,
API recomputation of forwarded certificate identity, exact trusted proxy
CIDRs, startup rejection of non-canonical mTLS proxy CIDRs with host bits,
hostile forwarded-header rejection, CRL digest rollout with
`maxUnavailable: 0`, current/no/expired/revoked certificate outcomes, CRL
freshness monitoring, fail-closed CRL behavior, and 16 retained broker edge
evidence artifact names,
admin control-plane acceptance proof with 37 checks for the admin portal source
allow-list, exact commissioned usable-unicast admin source CIDRs that reject
loopback/link-local/multicast/reserved/unspecified ranges, exact admin jump-host and
administrator-device IDs, OIDC admin sessions that can be configured to require
an allow-listed administrator-device claim, the product-charter requirement for multiple approved admin devices without a single admin-PC dependency, administrator device/jump-host or management VLAN
access, normal-client and VPN-client negative access evidence, metrics CIDR
restriction, registry rejection of malformed device certificate validity
timestamps before device writes, admin MFA/reauthentication, CSRF/origin
enforcement, broker/admin SNI separation, hash-chained admin audit evidence,
exact administrator-access, commissioned-source, Kubernetes-ingress,
administrator-device, and retained-evidence contract keys, and retained admin
evidence artifact-name rejection for
PFX/PKCS#12/private-key/client-bundle/secret material,
offline supply-chain acceptance proof with 35 checks for exact source-file,
release-candidate, workload-image, offline-bundle, signature/SBOM/provenance,
Node-runtime, install-runtime, and retained-artifact contract keys; the reviewed offline
lock template, workload image digest references, local bundle verifier,
containerd image importer, local Helm installer, Dockerfile base-image digest
pins, Node.js 22 runtime declarations, chart `imagePullPolicy: Never`, schema
rejection of mutable workload image references, production evidence-ID
requirements, signed checksum/image/chart evidence, SBOM/provenance records,
vulnerability-policy disposition, approved host Node runtime package digest,
and 16 retained release artifact names,
VPN HA traffic acceptance proof with 28 checks for four gateway/firewall
workers across three failure domains, 300 sessions before and after one
gateway loss, per-gateway session-limit capacity math before and after the
declared gateway loss, reconnect storm, timer rekey, policy removal, revocation,
throughput/latency/packet-loss/queue-depth thresholds, resource headroom,
direct no-bypass evidence during load, monitoring/audit export, exact topology,
workload, threshold, evidence, and retained-evidence contract keys, and a 24-hour
minimum soak contract, with 15 exact retained evidence artifact names,
uniqueness enforcement, and rejection of secret-material, client-bundle, or
raw-tunnel-key evidence names,
gateway fleet lifecycle proof with 29 checks for four gateway/firewall workers
across three failure domains, 100-session worker capacity, per-gateway
endpoint advertisement, no shared UDP VIP, unique gateway ID/address binding,
disabled-by-default gateway discovery, named-MFA administrator
activate/drain/disable with route-level current-MFA enforcement before mutation,
audit-chained lifecycle events, bounded heartbeat
lease freshness, exact firewall ACK freshness, commissioned capacity matching,
stale endpoint withdrawal, token-revocation lease invalidation, fresh
gateway-bound failover assertions, 300 surviving sessions, no-bypass during
failover, exact topology/admin-lifecycle/readiness-failover/retained-evidence
contract keys, monitoring export, 14 exact retained lifecycle evidence artifact
names, uniqueness enforcement, rejection of secret-material, gateway-token,
ACK-key, or client-bundle evidence names, and signed owner evidence,
external-access contract proof with 57 checks for the API load balancer's
three control-plane backends, portal/broker L4 TLS pass-through with SNI
preservation and no TLS termination, canonical non-all-sources completed-site portal/broker
source CIDRs bound to Kubernetes site values, four unique per-gateway UDP endpoints across three zones,
local gateway/firewall/IPsec/XFRM/lease health withdrawal,
forbidden shared UDP VIPs, protected application VIP/backend no-bypass
requirements, a seven-source-class/fourteen-row source/destination denial
matrix, ten exact retained no-bypass artifact names, rejection of secret-material
or client-bundle evidence names, source-IP preservation,
backend route-table and host-firewall default-drop proof requirements,
packet-capture and firewall-log correlation evidence before production,
Kubernetes data-plane acceptance proof with 29 checks for exact source-file,
Helm values dataPlane/toleration/firewall/gateway keys, schema
dataPlane/firewall/gateway keys, the acceptance-only paired firewall/gateway
host-network DaemonSet path, firewall-before-gateway default-drop readiness
marker, stale-readiness rejection, gateway readiness withdrawal before
termination, zero service account token automount, maxUnavailable=1, exact
capability intent, hostPort UDP tunnel binding, and production rejection of
Kubernetes-managed data-plane pods,
Windows client target-host commissioning proof with 41 checks for seven
non-mutating self-checks, WFP no-bypass evidence requirements, executable
inventory/service-context/WTS/TPM/installer-manifest evidence, no PFX or
certificate-password prompt behavior, IKEv2/IPsec exact identity proof
requirements, protected DNS sequencing, rejection of broad group/service SIDs
for authorized interactive sessions, SYSTEM/Administrators-only tunnel
assertion/correlation material protection, pooled/zeroed assertion encoding,
exact IKEv2/IPsec transport executable binding to the commissioned WFP
tunnel-transport role path, rejection of non-IPsec fallback and local transport
overrides that can bypass gateway, DNS, route, credential, device, or IKE policy, signed
installer/update/uninstall, rollback-fail-closed requirements, and a read-only
Windows target-PC collector for host inventory, client self-check,
network/WFP/DNS, certificate inventory, and executable hash/signature retained
reports,
Windows installer/enrollment proof with 31 checks for prompt-free public trust-anchor
delivery, no PFX/PKCS#12/private-key or bundle-password distribution, target
installer-manifest validation, TPM/RA attestation acceptance, non-exportable
LocalMachine key creation, CSR-only enrollment, returned-chain validation,
renewal/revocation and broker revoked-certificate denial, signed
install/update/repair/rollback/uninstall execution, post-uninstall access
denial, target Windows/TPM matrix evidence, SIEM/WORM lifecycle correlation,
signed Windows release approval, 14 retained installer/enrollment evidence
artifact names, retained-artifact uniqueness, and retained secret-bundle-name
rejection,
Windows client release-acceptance proof with 20 checks for signed
MSI/executable/driver/update-manifest lifecycle evidence, signed elevated
uninstall, rollback/repair fail-closed behavior, no PFX or certificate-password
prompt enrollment, TPM non-exportable key and AIK attestation through the
CA/RA, production OIDC/MFA-to-broker claim evidence, WFP early-boot/BFE-down
and ACL readback/repair evidence, IPv4/IPv6/DNS/DoH/DoT/DoQ/QUIC leak and
adapter/process bypass testing, IKEv2/IPsec packet-path and exact gateway
binding evidence, failover assertion, rekey, reconnect-storm, revocation, 12
retained release artifact names, retained-artifact uniqueness, and retained
secret-bundle-name rejection,
Windows application-guard/protected-DNS proof with 21 checks for signed
installer-maintained final executable inventory, service/tunnel/browser/DNS
resolver role coverage, SHA-256 and Authenticode publisher approval, runtime
digest recheck, installer-manifest parity, exact ALE_AUTH_CONNECT WFP
application-ID permits and all-process blocks, WFP filter shape and
protected-DACL readback/repair, any-authenticated and selected-user device
modes, unauthorized-user denial on authorized devices, WTS isolation,
SID/session/logon-LUID binding, admin grant/revoke/user-scope epoch proof,
bootstrap DNS to protected-DNS transition, DNS spoofing/denial/exfiltration
negative tests, DoH/DoT/DoQ/QUIC denial, route/adapter/local-admin tamper
evidence, SIEM/WORM correlation, 16 retained app-guard/DNS evidence artifact
names, retained-artifact uniqueness, and retained secret-bundle-name rejection,
Windows client hardware/bypass acceptance proof with 22 checks for supported
Windows build and target hardware inventory, TPM/Secure Boot posture,
standard-user, local-administrator, WTS/multi-session, wireless/wired/dock
adapter coverage, early-boot/BFE-down fail-closed behavior, IPv4 and IPv6 leak
denial, bootstrap DNS to protected-DNS transition, DoH/DoT/DoQ/QUIC denial,
route/adapter tamper denial, sleep/resume and service process-kill
fail-closed proof, local-admin and hostile-driver bypass evidence, no-PFX
TPM-backed enrollment, IKEv2/IPsec exact gateway binding, signed
executable/WFP parity, certificate lifecycle/revocation, SIEM/WORM
correlation, exact target/WFP/identity-tunnel/installer-operations/retained-evidence
contract keys, 18 retained hardware/bypass evidence artifact names,
retained-artifact uniqueness, and retained secret-bundle-name rejection,
Windows client production promotion proof with 31 checks for the final static
handoff gate tying IdP/MFA, signed OIDC claims, no-PFX TPM-backed enrollment,
strongSwan/IPsec XFRM packet path and failover, protected DNS, WFP no-bypass, signed
package lifecycle, post-uninstall denial, support-bundle redaction, SIEM/WORM
correlation, six operator/customer approvals, 12 retained handoff artifact
names, retained-artifact uniqueness, and retained secret-bundle-name rejection
while still requiring live signed target-PC evidence,
HA render proof that records
`sessions_per_gateway_node: 100`,
`max_concurrent_authorizations_per_gateway: 100`,
`n_plus_one_surviving_gateway_nodes: 3`, and
`n_plus_one_surviving_capacity: 300`, plus the Kubernetes production-promotion
guard proof, plus production acceptance dossier proof with eight owner
approvals, twenty-six static guard evidence requirements, twenty-four live
acceptance evidence records carrying report id, artifact, SHA-256, signature,
signer, accepted UTC timestamp, and pass result, thirteen production
invariants including Helm `acceptanceEvidenceManifestSha256` binding to the
verified manifest, fifty-two retained dossier artifact names, retained dossier
artifact-name uniqueness, retained secret-bundle-name rejection, and a 31-check
production dossier guard source lock for artifact custody, static guard
evidence verification with duplicate-path and secret-bundle artifact-name
rejection, signer-policy with unique live ids/artifacts/signatures, JSON live
report artifact naming, and live artifact/signature secret-bundle-name rejection, production-promotion preflight
manifest kind/artifact-count drift rejection, batch signature-report generation
with pre-write unique artifact/signature/report path and secret-bundle-name
rejection,
single-report generation with secret-bundle artifact/report/verifier
path-and-argument rejection,
signature-report verification with retained forbidden-secret-bundle counts,
production dossier
artifact custody, and production dossier verification-suite gates that now emit
top-level acceptance/preflight counters for the 60-check dossier guard,
including eight product-requirement traceability rows, and
optional 31-check/ten-negative production-promotion preflight, plus
retained production dossier verification-suite proof with twenty-three source
checks covering hardened exact-contract verifier source locks, production-shaped
semantic live-evidence fixture payloads, the completed external-access
contract, offline artifact lock, site workbook handoff, stop-condition and
product-requirement readiness counters, firewall reserved-state and HA CONNECT
admission-cap summary-verifier custody, and a passing
fixture-backed suite execution, plus
production promotion preflight proof with 31 checks, exact source-file,
checked-file, and contract-summary evidence-surface keys, twenty-one source
requirements, twenty-nine synthetic binding checks, and ten synthetic negative
cases for cross-platform site-values, completed external-access contract,
offline artifact lock image binding, commissioned on-prem site workbook binding,
production dossier, verified-manifest
SHA-256 binding, manifest kind plus artifact-count drift rejection, proof-pack
summary verification that source-locks HA CONNECT admission-cap overcommit
rejection, incomplete
on-prem prerequisite rejection, proof-pack summary verification with hardened
exact-contract verifier custody,
300-session N+1 capacity and gateway-admission-overcommit rejection, synthetic completed-site external-access
contract binding to Kubernetes site-values admin CIDRs, external-access/site-values
admin CIDR drift rejection, special-use admin CIDR rejection even when the
site workbook, Helm values, and external-access contract agree, post-manifest
production-promotion site preflight over a no-sentinel promotion manifest
fixture with site-mode enabled, site-values
/ dossier / external-access / offline-lock / manifest hash binding,
site-values/offline-lock image drift rejection, local proof-pack summary
verification that hash-binds the Windows client commissioning guard's 52-check
path-safety evidence, the Windows client dotnet acceptance evidence and retained
TRX, the strongSwan VICI integration guard, the Kubernetes HA render log and
300-session N+1 capacity evidence, the Kubernetes production guard log and
zero host-network/DaemonSet production render evidence, the post-manifest
site-preflight evidence, fixture manifest, and the 23-check production dossier
verification-suite proof including the retained PowerShell proof-pack summary
verifier custody for the firewall reserved-state and HA CONNECT admission-cap
source locks. The externalized proof pack records the machine-readable verifier
result; use the [recovery and custody procedure](OPERATIONS.md#ref-operations-36-repository-evidence-governance-recovery-and-custody-rule)
before relying on it. Synthetic mismatch rejection is also retained.
`verify-demo-evidence-manifest.ps1` verifies the manifest's self-recorded
`artifact_count: 45` against the independently counted hash checks and all
forty-five hashed artifact files successfully in this workspace; manifest
SHA-256
`d8d8b96c78ca6768517773e55ab942d74e5f80b01a2c0e07a2970cfb88eace9d`.
When no manifest path is supplied, the verifier now resolves the newest
successful local proof-pack manifest and skips failed or incomplete
`local-proof-pack-*` directories whose `summary.json` is missing or does not
report `result: success`, so retained failed attempts do not shadow the latest
usable handoff evidence.
`verify-local-proof-pack-summary.ps1` follows the same rule for bare summary
verification: it selects the newest `secure-transmission.local-proof-pack.v1`
summary with `result: success`, while explicit failed summary paths remain
verifiable for forensics and fail closed. It now mirrors the cross-platform
Node verifier's copied-proof-pack behavior for embedded proof-pack files:
manifest, Helm HA render log, production guard log, and promotion-manifest
fixture verification prefer the files beside the supplied `summary.json`, so a
copied proof pack is hash-bound locally even when recorded paths still point to
the original workstation. The cross-platform Node verifier used by Linux/offline
promotion now also prefers those local proof-pack logs while enforcing parity
for Windows .NET acceptance, on-prem site-workbook N+1 capacity, source/site
promotion preflight evidence, and production dossier verification-suite proof.
The proof-pack summary SHA-256 is
`f813738be1c83708d96d8626749bf5af2a7db017bb73ec037d6891d78c5febb5`, and
the retained summary verification result SHA-256 is
`4ce7d465ba36b9e487f2ce65a3c25c4faae81ea530c01747806e9246fd75e45b`.
Latest local Windows client rerun after IKEv2/IPsec transport configuration,
tunnel assertion material protection, zeroed-buffer encoding hardening,
broad authorized-session SID hardening, IKEv2/IPsec-to-WFP tunnel-transport
executable binding, plus expanded opened-handle legacy transport executable/profile
path validation retained as compatibility cleanup for local `SecureTransmission.Ikev2Transport.exe` and
`.ikev2.json` files with no UNC/device/alternate-stream form, no reparse ancestors or
reparse target file, protected ancestor directories, exact final-path matching,
protected ACLs, pinned legacy working directory plus proxy/OpenSSL/SSL
environment override scrubbing, and the retired profile directive policy for
dashed launcher overrides, nested profile includes, route/DNS/interface/lifecycle/rekey overrides, file-based private-key/certificate/PKCS#12/static-secret selectors, inline private-key/certificate/PKCS#12/static-secret blocks, proxy,
credential, device, and TLS-key directives, the encrypted-DNS/QUIC WFP block
change, bounded WFP retained-operation inspection that reports
`wfp_controller_lock_unavailable` instead of waiting indefinitely, and
post-broker assertion WFP re-verification before the tunnel driver can consume
a fresh tunnel assertion, canonical UTC broker timestamp rejection for
endpoint discovery leases and assertion expiry, coordinator-level oversized tunnel-assertion
rejection before WFP/tunnel/DNS mutation, malformed IPC caller-identity
rejection before command dispatch, OIDC broker-session response binding to the
validated subject/MFA methods/session expiry using the injected client clock,
expired-session rejection before token POST, plus secure session-cookie
attributes, and command-handler disconnect
authorization hardening, recursive forbidden PFX/PKCS#12/private-key/password/bundle/seed configuration and installer-manifest field plus string-value rejection before deserialization, plus protected handling for Win32/ACL failures during
tunnel teardown, and pinned Windows HTTP-client downgrade rejection requiring
TLS 1.3 plus per-request exact HTTP/2 without protocol fallback: 306 passing tests on the workspace-local .NET SDK
`10.0.302`.
Latest local server rerun after gateway runtime heartbeat high-water,
ready-state truthfulness, enforceable active-session capacity hardening,
gateway heartbeat timestamp fail-closed checks, and malformed stored gateway
readiness numeric-field denial, runtime gateway-row binding checks, and
duplicate runtime-row endpoint-publication denial plus malformed tunnel-session response denial before broker emission plus OIDC authentication-method shape, MFA/auth-time, admin-device, security-epoch, signed tunnel-assertion claim-shape binding, canonical gateway-policy envelope/payload verification, and stored signed gateway-policy snapshot noncanonical tuple-order reuse rejection: 260 passing tests and 16
database-gated tests skipped locally; typecheck and build both pass.
Route-level tests now prove an authenticated stale/regressing
gateway heartbeat cannot roll back the stored runtime generation counters or
remain effectively accepting new sessions, and a gateway cannot report
`ready` unless it also reports a positive policy generation, positive signed
policy epoch, and firewall generation exactly matching the policy generation.
Endpoint discovery and assertion issuance also fail closed if stored gateway
runtime state has a missing, malformed, future, or internally inconsistent
heartbeat/lease timestamp, even when it is not currently accepting new
sessions; assertion issue and redemption are
also bound to the exact runtime-applied firewall policy generation instead of
any unrelated configuration-artifact high-water value; and the PostgreSQL-gated
runtime tests record the same fail-closed SQL behavior for database-enabled
runs, including a regression where a stale-but-unswept `active` tunnel row no
longer consumes gateway capacity unless it is still enforceable, and a
revocation-stream regression where gateway-specific pages retain stable
empty-page cursors instead of advancing past unseen events.
Latest local gateway-agent rerun after exact ACK-binding heartbeat readiness,
runtime heartbeat high-water hardening, expired runtime-control lease drain,
runtime heartbeat publication-failure drain hardening, and revocation binding
mismatch drain hardening, strict revocation-page monotonicity hardening,
revocation persistence-failure rollback hardening, and post-redemption
policy-delivery failure denial coverage, policy-inbox final installed-file
opened-handle revalidation, canonical existing-inbox startup rejection,
empty/oversized existing inbox rejection, canonical UTC
broker timestamp parsing, exact broker session/revocation response shape validation, stale/future active broker session lease rejection at receipt, full active and terminal session-envelope MFA/auth/source-zone/policy metadata validation, exact canonical signed-policy payload binding plus malformed/duplicate tuple validation before local generation/epoch/digest acceptance, protected credential opened-handle metadata validation, legacy transport management-password single-line validation retained as historical parser coverage, private state-file opened-handle metadata plus canonical representation validation and persisted local-session timestamp/order rejection, fail-closed ACK reader configuration/trusted-keyring/current-time/expected-policy input validation plus trust-material snapshotting, valid-signature/noncanonical-JSON acknowledgement payload rejection, expired-before-kernel-apply rejection, ACK-file root-owned gateway-readable mode plus text/NUL-byte rejection before parsing, strongSwan VICI IKE/Child SA lifecycle correlation, PQC-evidence downgrade rejection, swanctl SA termination, runtime-heartbeat local readiness/capacity/generation validation before broker publication, and in-flight CONNECT authorization capacity reservation before broker redemption completes: 146 passing tests.
Runtime heartbeat
and CONNECT admission now reject a fresh-looking firewall acknowledgement
unless its generation, signed policy epoch, and payload digest exactly match
the current expected broker policy; runtime heartbeat control responses are
also rejected if they are for another gateway, replay the heartbeat sequence,
claim effective accepting after the gateway reported it was not accepting, or
regress the control version; an expired runtime/control lease now blocks
REAUTH and causes the heartbeat loop to kill established local sessions rather
than preserving traffic under stale administrator control state; runtime
heartbeat publication failures also immediately drain established sessions
instead of waiting for a later session-heartbeat tick; broker revocation pages
that replay, duplicate, reorder, regress event cursors, or advance an empty
page cursor are rejected before the agent treats revocation knowledge as
fresh; failed durable state writes during revocation rollback in-memory cursor
and local-session phase changes before the next poll can skip events; and revocation events that
conflict with a known local broker-session/IP binding kill the conflicting
local session without advancing the durable revocation cursor, including the
case where the broker session ID is unknown but the revoked tunnel IP is
currently assigned locally. Post-redemption policy inbox write failures and
firewall acknowledgement failures deny the client before tunnel transport authorization
and terminate the provisional broker session.
Latest local gateway-agent rerun after ACK-file root-owned gateway-readable
metadata revalidation, opened-handle size/text/NUL-byte rejection,
empty/oversized acknowledgement-file rejection, and
runtime-control accepting-override rejection plus noncanonical control-lease
timestamp rejection plus stale/future active broker session lease rejection at receipt plus full active and terminal broker session-envelope MFA/auth/source-zone/policy metadata validation plus exact canonical signed-policy payload binding and malformed/duplicate tuple validation before local generation/epoch/digest acceptance plus protected credential opened-handle metadata validation plus legacy transport management-password single-line validation retained as historical parser coverage plus private state-file opened-handle metadata, canonical representation validation, and persisted local-session timestamp/order rejection plus fail-closed ACK reader/keyring input validation, trust-material snapshotting, valid-signature/noncanonical-JSON acknowledgement payload rejection, expired-before-kernel-apply rejection, ACK-file root-owned gateway-readable mode plus text/NUL-byte rejection before parsing, policy-inbox opened-handle/canonical handoff validation, strongSwan VICI IKE/Child SA lifecycle correlation, PQC-evidence downgrade rejection, swanctl SA termination, runtime-heartbeat local readiness/capacity/generation validation before broker publication, and in-flight CONNECT authorization capacity reservation before broker redemption completes: 146 passing tests.
Latest local firewall-reconciler rerun after fail-closed ACK ordering,
unacknowledgeable legacy-state startup hardening, and exact same-generation
ACK recovery for already-applied policies, and applied-state persistence
failure deny-all recovery, plus interrupted reserved-state recovery after
fail-closed persistence loss plus opened-handle JSON input validation with
empty/oversized/symlink rejection before parsing plus runtime configuration rejection of relative/traversing/non-normalized local paths and unsafe nftables table/interface/kernel-binary fields before runtime construction, opened-handle acknowledgement private-key metadata validation, final acknowledgement-file opened-handle metadata and byte verification, opened-handle private firewall-state metadata and canonical representation validation, stale malformed reconciliation-lock recovery with live-PID blocking, schema-v3 applied-state policy epoch/payload digest binding rejection plus schema-v3 reserved-state retained-policy binding consistency rejection plus ACK-publisher exact schema-v3 state-key lock, reserved-state retained-policy material validation, tuple-state, duplicate tuple, contradictory fail-closed state rejection, unsafe/expired applied-ACK signing rejection, exact bounded signed-policy envelope digest-binding validation, signed-snapshot trusted-keyring validation, valid-signature/noncanonical-JSON signed-snapshot rejection, reconciler trust-material snapshotting, fail-closed verifier/startup policy-option validation, ambiguous retained applied material scrubbed into conntrack cleanup before reserved acknowledgement, normalized absolute kernel-command path validation, and deterministic process-runner environment scrubbing: 78 passing tests.
Fail-closed transitions attempt a signed non-applied high-water
acknowledgement before applying deny-all; when that pre-ACK succeeds, a later
final ACK publication failure cannot leave the prior applied ACK as the last
successfully published firewall status, while deny-all still proceeds if the
early ACK path itself is unavailable. ACK-enabled enforce/startup also installs
deny-all rather than retaining legacy applied tuples that lack exact signed
policy epoch and payload-digest binding, while exact same-generation legacy
migration remains available when the matching signed snapshot is presented.
If a previous apply reached the kernel but failed while publishing the signed
ACK, a retry of that exact signed policy republishes the ACK without accepting
changed, older, or no-ACK replay material.
If deny-all reaches the kernel but final fail-closed state persistence is lost,
the next enforce pass recovers the reserved high-water state to durable
fail-closed instead of restoring the previous tuple.

| Check | Result |
| --- | --- |
| Server typecheck, unit tests, and build | Passing; the default run has 260 passing tests and 16 database-gated tests skipped across four suites. The application publication and policy-decision tests reject unsafe VIP/backend manifests before any audited publish write, deny unsafe legacy published manifests without backend-pool disclosure, reject malformed stored device certificate validity windows before allowing access, reject malformed stored policy condition objects and weekday constraints before allowing access, and reject malformed policy time conditions before admin writes or signed-artifact generation can ship them; gateway policy snapshot tests reject noncanonical base64url payload/signature encodings, valid signatures over noncanonical JSON payload bytes, unsafe signing-key identifiers, and unexpected envelope members before accepting a signed firewall policy; gateway policy revalidation tests now collapse the bounded cache shortcut immediately on malformed stored policy condition objects, non-string timestamps, invalid weekdays, empty weekdays, or duplicate weekdays; registry validation tests reject malformed device certificate validity timestamps before device create/update writes; signed artifact tests reject unsafe deployable application manifests, unsafe allow policies, forged signed bundles with malformed policy time conditions, forged signed bundles with unsafe backend members, forged enabled-policy revision/content drift, missing/stale gateway-policy epochs after grant/revoke, forged DNS/certificate/virtual-service frontend drift, forged firewall-rule/backend-pool drift, and API artifact generation that would otherwise create unsafe signed deployment rows; endpoint-discovery tests now fail closed for malformed stored credential and device certificate validity windows plus missing or noncanonical runtime service-token bindings before exposing gateway endpoints; certificate-lifecycle tests now fail closed for malformed stored credential and device certificate validity windows before renewal/revocation can continue; service-token guard tests now defensively reject inactive, expired, malformed-expiry, or revoked service-token records returned by any store adapter before usage is touched; OIDC session-bridge tests reject malformed or duplicate authentication-method claims, missing, mismatched, or stale token security-epoch claims, inconsistent MFA method/auth-time token pairs, and one-sided or inconsistent administrator-device token-pair claims before session minting; tunnel assertion tests reject duplicate MFA methods during issuance and validly signed assertions with duplicate MFA method claims, unsafe source zones, or future MFA authentication times before gateway redemption can trust them; admin-device guard tests reject missing and decommissioned administrator-device session bindings for full and delegated administrator roles, and defensively reject stale, malformed-expiry, revoked, inactive-identity, or identity-mismatched session records returned by any store adapter while preserving non-admin access; demo administrator access-control tests now prove the route stays disabled outside the dedicated demo bootstrap flag, rejects service-token principals, rejects administrator sessions without MFA, rejects named browser sessions without `policies:write`, refuses to mutate demo policies unless they are bound only to the demo tunnel source zone with MFA and compliant posture required, lets an MFA-authenticated admin grant/check/revoke an exact device, switches between any-authenticated-on-device and one selected identity, and returns advanced gateway policy epochs for those changes; and the tunnel route suite rejects misleading gateway `ready` heartbeats that lack a positive policy generation, positive signed policy epoch, and exact firewall-generation match even when the gateway is not accepting new sessions, denies endpoint discovery and assertion issuance when stored gateway heartbeat timestamps are missing, malformed, future-dated, or inconsistent with the lease, denies endpoint discovery and assertion issuance when stored gateway readiness capacity/generation fields are negative, fractional, or outside safe-integer bounds, denies endpoint discovery and assertion issuance when runtime readiness lacks a current service-token binding, denies assertion issuance when a store adapter returns an accepting runtime row bound to another gateway, denies endpoint publication when runtime-state listing returns duplicate rows for a gateway, fails closed before broker emission when stored tunnel-session response fields have malformed UUIDs, MFA/auth metadata, source zones, tunnel IPs, timestamps, policy generations, or versions, proves the gateway revocation route returns a stable empty cursor for the authenticated gateway and fails closed when store output is not bound to that gateway principal or carries unsupported page/event members, noncanonical identity/IP fields, or noncanonical occurrence timestamps, and includes a 300-active-session check that materializes and signs exactly 300 `(tunnel IP, VIP, protocol, port)` gateway firewall tuples with the current signed firewall policy epoch, invalidates per-gateway policy cache entries on tunnel redemption and gateway/admin termination, models the durable PostgreSQL session-insert epoch trigger in route fixtures, proves a redeemed assertion changes a conditional gateway-policy fetch from cached empty policy to HTTP 200 with a higher signed generation and the exact new tunnel tuple, proves redemption with no allowed application tuple still advances the signed policy epoch/generation and returns a fresh empty deny-all snapshot instead of a stale 304, forces a fresh signed generation when only the admin policy epoch changes, and regenerates instead of reusing a stored gateway snapshot whose signing key ID, Ed25519 signature, signed-payload binding to the row gateway ID/generation/validity window/tuple digest, or deterministic tuple order no longer verifies. The PostgreSQL-gated gateway runtime test now also proves assertion admission refuses a ready runtime row with a cleared service-token binding, assertion redemption refuses a second active gateway token that is not bound to the current runtime readiness lease, tunnel-session heartbeat renewal fails closed and terminates the session when the gateway runtime lease is stale, and stale-but-unswept `active` tunnel rows are ignored for capacity unless their lease, authorization, identity, device, credential, and gateway-token state remain enforceable, and the PostgreSQL-gated tunnel-session test proves revocation pages are gateway-isolated, keep stable empty-page cursors, and reject unsupported members, noncanonical identity/IP fields, and noncanonical timestamps. All four PostgreSQL suites pass when their database/capacity gates are enabled |
| PostgreSQL migration/integration | Migrations `001` through `013` and all four gated suites pass on fresh PostgreSQL. Migration `009` remains the authoritative commit-visible gateway-policy change epoch; migration `010` adds durable gateway runtime/desired state, readiness leases, capacity, policy/firewall generations, heartbeat sequence, and optimistic admin-control version; additive migration `011` changes only the default for newly observed gateways to `disabled` and preserves every existing row; additive migration `012` stores optional administrator-device session bindings for production OIDC admin sessions; additive migration `013` stores the signed policy epoch reported by each gateway runtime heartbeat so endpoint discovery can prove the local firewall ACK path applied epoch-bound policy |
| Policy polling and gateway admission | The bounded per-gateway cache returns an empty `304` only when the exact strong ETag, migration `009` policy-change epoch, and time-based revalidation deadline remain current. The agent admits a new connection only after a fresh signed apply ACK exactly matches the delivered generation, signed policy epoch, and payload digest and an authenticated runtime heartbeat reporting that positive signed policy epoch is accepted. Discovery denies quarantined devices and returns only exact commissioned endpoints in active, ready, lease-current, capacity-available, generation-matched, epoch-bound state; a heartbeat's maximum must equal the commissioned limit, `maxConcurrentAuthorizations` must not exceed that runtime session ceiling, and in-flight CONNECT authorizations reserve capacity before broker redemption completes so admission bursts cannot overcommit a gateway. A first heartbeat leaves a newly observed gateway disabled, and every non-active to active transition clears earlier readiness until a later authenticated heartbeat |
| Software control-plane capacity | Acceptance reaches exactly 300 active sessions and rejects the 301st. The externalized PostgreSQL rerun, recoverable under the [Docs/36 custody procedure](OPERATIONS.md#ref-operations-36-repository-evidence-governance-recovery-and-custody-rule), provisioned them in 1,925 ms, redeemed 300 in 7,524 ms (39.87/s), heartbeated 300 in 148 ms (2,020.47/s), and signed policy in 4 ms. [`run-control-plane-capacity-gate.ps1`](../scripts/assurance/run-control-plane-capacity-gate.ps1) now exposes the same gated suite as a disposable-PostgreSQL or existing-database runner, defaults to the stronger 300-session target, and can be set to `-TargetSessions 200 -MinimumSessions 200` for a demo-only 200-user control-plane gate. These are control-plane-only measurements, not VPN packet throughput, latency, loss, IPsec/XFRM, integrated firewall apply, reconnect-storm, or HA claims |
| Target packet-path acceptance | [`target-packet-path-acceptance.example.json`](../deploy/kubernetes/commissioning/target-packet-path-acceptance.example.json), [`run-target-packet-path-acceptance-guard.mjs`](../scripts/assurance/run-target-packet-path-acceptance-guard.mjs), [`collect-linux-target-packet-path-evidence.mjs`](../scripts/assurance/collect-linux-target-packet-path-evidence.mjs), [`collect-windows-client-target-evidence.mjs`](../scripts/windows/collect-windows-client-target-evidence.mjs), and [`verify-target-packet-path-evidence-bundle.mjs`](../scripts/assurance/verify-target-packet-path-evidence-bundle.mjs) now define the retained production packet-path contract around strongSwan/IKEv2/IPsec, Linux XFRM state/policy/interface evidence, `stxfrm0`, UDP 500/4500/NAT-T, Windows IKEv2/IPsec driver evidence, WFP/protected-DNS no-bypass proof, tunnel-only captures, direct VIP/backend denial, entitlement denial, rekey/reconnect/restart/failover/revocation behavior, IPsec/XFRM failure withdrawal, and 300-user performance evidence. The local proof-pack summary key is `targetPacketPathAcceptanceGuard`, and this is the retained target packet-path proof boundary. | Static guard, collector source/test evidence, and local bundle custody/shape verification only. Live target strongSwan/IPsec gateway and Windows adapter execution, packet captures, nftables/conntrack/WFP/protected-DNS enforcement, independent no-bypass testing, detached signatures, and owner acceptance remain production blockers. |
| VPN HA traffic acceptance | [`vpn-ha-traffic-acceptance.example.json`](../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json) plus [`run-vpn-ha-traffic-acceptance-guard.mjs`](../scripts/assurance/run-vpn-ha-traffic-acceptance-guard.mjs) define the retained site evidence required before claiming production traffic capacity and now reject completed site contracts whose configured per-gateway session limits cannot carry the required pre-failure and post-failure load | The guard is static. Four-node N+1 acceptance with 300 live production-equivalent tunnels, failover, rekey, reconnect storm, throughput, packet loss, and a 24-72 hour soak remains a target-site production blocker until signed live evidence exists |
| Gateway fleet lifecycle acceptance | [`gateway-fleet-lifecycle-acceptance.example.json`](../deploy/kubernetes/commissioning/gateway-fleet-lifecycle-acceptance.example.json) plus [`run-gateway-fleet-lifecycle-acceptance-guard.mjs`](../scripts/assurance/run-gateway-fleet-lifecycle-acceptance-guard.mjs) define a static acceptance guard for per-gateway endpoints, disabled-by-default gateway discovery, administrator activate/drain/disable, bounded heartbeat leases, ACK freshness, commissioned capacity matching, endpoint withdrawal, fresh gateway-bound failover assertions, token-revocation lease invalidation, 300 surviving sessions, no-bypass during failover, monitoring export, and signed owner acceptance. | Static guard only. Live target load-balancer, strongSwan/IPsec gateway, firewall, kernel/XFRM, packet, and failover evidence remain production blockers. |
| External HA services acceptance | [`external-ha-services-acceptance.example.json`](../deploy/kubernetes/commissioning/external-ha-services-acceptance.example.json) plus [`run-external-ha-services-acceptance-guard.mjs`](../scripts/assurance/run-external-ha-services-acceptance-guard.mjs) provide a static guard for signed behavioral evidence covering HA PostgreSQL, IdP/MFA/JWKS, CA/CRL/OCSP/HSM, TPM/RA, DNS/NTP, Kubernetes API/etcd/CNI, portal/broker and per-gateway load balancers, offline registry, monitoring/SIEM/WORM, support bundles, backup/restore/rollback/break-glass, physical no-bypass ACLs, dependency fail-closed negative tests, reconnect storm under dependency failover, and owner acceptance. The signed `externalHaServicesAcceptanceReport` live report must retain a parsed `externalHaServicesAcceptanceGuardResult` with `externalHaServicesAcceptanceGuardPassed: true`; the readiness writer validates the guard kind/result, all checks passing, the 27 exact named PostgreSQL, identity/PKI, DNS/NTP, Kubernetes/network, registry/monitoring/backup, target-matrix, retained-evidence, source, and manifest-retention guard checks, HA dependency threshold summary, 14 retained artifacts, and zero secret-bundle artifact names | Static guard only. Commissioned service failover, restore, packet, routing, HSM/CA, IdP, DNS/NTP, load-balancer, SIEM/WORM, backup, and signed owner evidence remain production blockers. |
| Foundational on-prem HA live-report bindings | The readiness writer now requires `threeControlPlaneApiFailoverReport` to retain parsed `kubeadmHaBootstrapGuardResult` evidence and `externalPostgresHaRestoreReport` to retain parsed `onpremDependenciesCommissioningGuardResult` evidence. It validates kubeadm HA kind/result, all checks, 3/3/4 topology and three-zone gateway spread, plus on-prem dependency kind/result, all checks, prerequisite/dependency summary thresholds, 10 retained artifacts, and zero retained secret-material artifact names | Static guard binding only. Live API failover, etcd/CNI/load-balancer behavior, PostgreSQL failover/restore/PITR, TLS validation, and signed owner acceptance remain production blockers. |
| External access dependent live-report bindings | The readiness writer requires `loadBalancerSourceIpAndSniReport` to retain parsed `externalAccessContractGuardResult`, `siemWormAuditExportReport` to retain parsed `operationsResilienceAcceptanceGuardResult`, and `threatModelPenetrationTestReport` to retain parsed `securityAssuranceAcceptanceGuardResult`. These bindings prevent load-balancer/SNI, SIEM/WORM, and threat-model/pentest live reports from passing dossier readiness with only handwritten summaries | Static guard binding only. Live source-IP preservation, SNI routing, SIEM/WORM export/anchoring, threat-model approval, penetration testing/retest, and owner signatures remain production blockers. |
| Operations resilience acceptance | [`operations-resilience-acceptance.example.json`](../deploy/kubernetes/commissioning/operations-resilience-acceptance.example.json) plus [`run-operations-resilience-acceptance-guard.mjs`](../scripts/assurance/run-operations-resilience-acceptance-guard.mjs) define the static guard for monitoring/audit, SIEM/WORM export, backup/restore, rollback/break-glass, support-bundle redaction, incident transfer, and owner handover evidence. The signed `backupRestoreDrillReport` live report must retain a parsed `operationsResilienceAcceptanceGuardResult` with `operationsResilienceAcceptanceGuardPassed: true`; the readiness writer validates the guard kind/result, passing check set, observability/backup/rollback/support summary thresholds, 11 retained artifacts, and zero secret-bundle artifact names | Static guard only. Live commissioned dashboard/alert export, SIEM/WORM anchoring, restore/RPO/RTO, rollback, break-glass, support-bundle, incident-transfer, and signed owner evidence remain production blockers. |
| Security assurance acceptance | [`security-assurance-acceptance.example.json`](../deploy/kubernetes/commissioning/security-assurance-acceptance.example.json) plus [`run-security-assurance-acceptance-guard.mjs`](../scripts/assurance/run-security-assurance-acceptance-guard.mjs) define the static final-assurance guard for threat models, independent reviews, penetration test/retest, key ceremonies, backup escrow/destruction, emergency revocation/rotation, failure rollback, risk/customer acceptance, and operations handover. The signed `securityAssuranceKeyCeremonyFailureDrillReport` live report must retain a parsed `securityAssuranceAcceptanceGuardResult` with `securityAssuranceAcceptanceGuardPassed: true`; the readiness writer validates the guard kind/result, passing check set, assurance/pentest/key-ceremony/failure/risk summary thresholds, 20 retained artifacts, and zero retained secret-material artifact names | Static guard only. Live commissioned threat-model approvals, reviews, penetration testing, key ceremonies, emergency/failure drills, risk exception governance, customer acceptance, and approved signatures remain production blockers. |
| Offline supply-chain acceptance | [`offline-supply-chain-acceptance.example.json`](../deploy/kubernetes/commissioning/offline-supply-chain-acceptance.example.json) plus [`run-offline-supply-chain-acceptance-guard.mjs`](../scripts/assurance/run-offline-supply-chain-acceptance-guard.mjs) define the static release-media guard for digest-pinned workload images, offline bundle custody, signatures, SBOMs, provenance, vulnerability disposition, Node/runtime baseline, local-only import/install, and retained per-node evidence. The signed `offlineSupplyChainSignatureSbomReport` live report must retain a parsed `offlineSupplyChainAcceptanceGuardResult` with `offlineSupplyChainAcceptanceGuardPassed: true`; the readiness writer validates the guard kind/result, passing check set, workload-image count, offline/signature/runtime/install summary thresholds, 16 retained artifacts, and zero retained secret-material artifact names | Static guard only. Live commissioned media custody, detached signature verification, SBOM/provenance review, vulnerability exception approval, package verification, and per-node import/install logs remain production blockers. |
| Production promotion preflight | [`run-production-promotion-preflight-guard.mjs`](../scripts/assurance/run-production-promotion-preflight-guard.mjs) provides a cross-platform final preflight for production change windows, binding Helm site values, the completed external-access contract, the offline artifact lock project image runtime references/canonical digests, production dossier `acceptanceEvidenceId`, `acceptanceEvidenceManifestSha256`, and the verified manifest file SHA-256 before install, including exact source-file, checked-file, and contract-summary evidence-surface keys, plus rejection of external-access/site-values admin CIDR drift and site-values/offline-lock image drift. The Bash site-values validator and offline installer also require the completed external-access contract in production mode, call the same external-access guard before install, and call [`verify-local-proof-pack-summary.mjs`](../scripts/assurance/verify-local-proof-pack-summary.mjs) for proof-pack directory inputs so Linux/offline promotion hash-binds the embedded manifest, Helm HA render, zero production host-network/DaemonSet guard, Windows commissioning policy, and non-IPsec bypass evidence instead of trusting a shallow `summary.result`. The offline verifier rejects duplicate lock rows, missing required tool/chart/image rows, unsafe paths, and symlink payloads, and the offline installer requires project image references in `site-values.yaml` to exactly match the locked runtime references/canonical digests, rerenders the locked chart, and rejects `externalIPs` or mutable tag-only images before `helm upgrade` | Static/preflight guard only. It prevents mismatched paperwork/configuration on Windows or Linux operator workstations but does not replace signed live on-prem acceptance reports, load-balancer/source-IP proof, or owner signatures. |
| Production dossier artifact custody | [`assemble-production-dossier-artifact-set.mjs`](../scripts/assurance/assemble-production-dossier-artifact-set.mjs) first requires `staticGuardEvidenceRequired`, `liveAcceptanceEvidenceRequired`, and `retainedProductionDossierArtifacts` to exactly match the shared production dossier contract, rejects source directories that are local proof-pack, demo, commissioning example, spike, or `test-evidence` paths unless the explicit non-production override is used, then copies the completed production dossier itself plus every referenced static guard, live evidence JSON report, path-like signature, semantic `evidenceArtifacts` reference found inside each live report, and retained dossier artifact from operator-supplied commissioned artifact-staging directories into one artifact root, rejects non-JSON live reports, missing/empty `evidenceArtifacts`, duplicate source matches, self-referential semantic evidence references, and secret-material-looking names, then immediately runs [`verify-production-dossier-artifact-custody.ps1`](../scripts/assurance/verify-production-dossier-artifact-custody.ps1). The custody verifier verifies a completed site production dossier has no placeholders; repeats the exact shared production dossier contract check; requires every live evidence artifact to be a JSON report with a non-empty `evidenceArtifacts` map; keeps every referenced static/live/retained artifact plus every semantic `evidenceArtifacts` reference inside the approved local artifact root; requires every referenced file, signature path, and semantic evidence-artifact path to exist; rejects duplicate static guard paths plus duplicate live report IDs/artifact paths/signature references and duplicate semantic evidence paths; rejects semantic evidence artifacts that point back to the live report artifact itself; rejects live evidence artifact names, semantic evidence artifact names, signature references, and retained dossier artifact names that imply PFX/PKCS#12/private-key/client-bundle/password-bundle/secret-bundle/raw-key/seed/secret/exported-key material; rejects live evidence artifact names, live evidence signature references, and semantic evidence artifact names that look like static guard, demo, proof-pack, commissioning, example, or `test-evidence` material; emits zero forbidden-secret-bundle and forbidden-static/demo live-evidence, signature-reference, and semantic-evidence counts; and recomputes each live report artifact SHA-256 against the dossier record | Local assembly/custody/integrity verifier only. It proves referenced files were gathered from acceptable commissioned artifact-staging directories into one local root before custody verification, plus exact dossier contract shape, JSON live-report presence, semantic evidence-artifact retention, file presence, path containment, uniqueness, static/live evidence separation including signature references, non-self-referential semantic live-report evidence-artifact retention, forbidden live/semantic/signature/retained artifact-name rejection, and hash matching; it does not prove the live tests were honestly executed or replace owner signatures and independent site acceptance. |
| Production dossier static guard evidence | [`verify-production-dossier-static-guard-evidence.ps1`](../scripts/assurance/verify-production-dossier-static-guard-evidence.ps1) verifies a completed site production dossier has `staticGuardEvidenceRequired` keys that exactly match the shared production dossier contract, keeps every static evidence path inside the approved artifact root, requires each artifact to parse as JSON, rejects placeholders, rejects duplicate static evidence artifact paths, rejects static evidence artifact names that imply PFX/PKCS#12/private-key/client-bundle/password-bundle/secret-bundle/raw-key/seed/secret/exported-key material, records SHA-256, emits uniqueness and forbidden-secret-bundle counts, and requires each guard-style output to report `pass` or `success` | Local static-output verifier only. It proves the retained static guard evidence contract shape plus files are present, unique, free of secret-bundle-looking artifact names, and passing; it does not prove live target behavior or replace owner signatures and customer acceptance. |
| Production dossier signer policy | [`production-dossier-signer-policy.example.json`](../deploy/kubernetes/commissioning/production-dossier-signer-policy.example.json) plus [`verify-production-dossier-signer-policy.ps1`](../scripts/assurance/verify-production-dossier-signer-policy.ps1) verify a completed site production dossier requires both `liveAcceptanceEvidenceRequired` and signer-policy `liveEvidenceSignerRoles` keys to exactly match the shared production dossier contract, maps every live report to approved owner roles, requires every live report to carry a non-empty unique report ID, JSON report artifact name, and signature reference, accepts only approved principals in `signedBy`, rejects duplicate principals within a role or reused across owner roles, checks required owner approval roles are present, rejects future or stale `acceptedAtUtc` evidence according to `maximumEvidenceAgeDays`, rejects non-JSON live evidence artifact names before the deeper custody/signature stages parse `evidenceArtifacts`, rejects live evidence artifact and signature-reference names that imply PFX/PKCS#12/private-key/client-bundle/password-bundle/secret-bundle/raw-key/seed/secret/exported-key material, rejects live evidence artifact names and signature references that look like static guard, demo, proof-pack, commissioning, example, or `test-evidence` material, and emits uniqueness plus zero forbidden-secret-bundle/static-demo counts for those names | Local signer-authority verifier only. It proves exact shared live-evidence contract shape, role/principal policy consistency, separation-of-duties uniqueness, evidence freshness, live report ID/artifact/signature-reference uniqueness, JSON live report artifact naming, live/static evidence separation including signature references, and live artifact/signature-name secret-bundle rejection; it does not parse live report `evidenceArtifacts`, cryptographically verify detached signatures, or replace independent live acceptance. |
| Production dossier signature reports | [`write-production-dossier-live-evidence-readiness.mjs`](../scripts/assurance/write-production-dossier-live-evidence-readiness.mjs), [`production-dossier-signature-report-generation.example.json`](../deploy/kubernetes/commissioning/production-dossier-signature-report-generation.example.json), [`write-production-dossier-signature-report-set.ps1`](../scripts/assurance/write-production-dossier-signature-report-set.ps1), [`write-production-dossier-signature-report.ps1`](../scripts/assurance/write-production-dossier-signature-report.ps1), [`production-dossier-signature-report-policy.example.json`](../deploy/kubernetes/commissioning/production-dossier-signature-report-policy.example.json), and [`verify-production-dossier-signature-reports.ps1`](../scripts/assurance/verify-production-dossier-signature-reports.ps1) preflight, generate, and verify retained `secure-transmission.signature-verification-report.v1` records. The readiness writer gives operators one read-only checklist for completed dossier live-evidence key drift, signer-policy live-evidence mapping key drift, missing live artifacts, signature reports, signature-report artifact-path binding back to the dossier live artifact, detached signatures, signer mappings, key mappings, generation entries, generation-manifest detached-signature/key-ID drift from the retained signature-verification report, invalid/future/stale `acceptedAtUtc` live evidence according to `maximumEvidenceAgeDays`, invalid/future/stale retained `verifiedAtUtc` signature-verification records according to `maximumSignatureReportAgeDays`, duplicate live evidence IDs/artifact paths/signature-report paths, static/demo-looking live artifact names, static/demo-looking signature report paths, reported artifact paths, and detached-signature paths, SHA-256 mismatches, semantic JSON checks for all 24 live reports, distinct retained semantic `evidenceArtifacts`, and rejection when a required semantic evidence artifact points back to the live report artifact itself, plus a ten-item production stop-condition live-evidence readiness map before they run the signing/report set. The batch runner requires both the completed dossier and generation manifest to carry exactly the shared production dossier live-evidence contract, preflights every live artifact as a JSON report with non-empty `evidenceArtifacts`, preflights detached-signature artifact, report-output path, effective verifier path, and verifier-arguments JSON for uniqueness plus PFX/PKCS#12/private-key/client-bundle/password-bundle/secret-bundle/raw-key/seed/secret/exported-key naming, and rejects live artifact, detached-signature artifact, report-output, verifier-path, and verifier-argument values that look like static guard, demo, proof-pack, commissioning, example, or `test-evidence` material before it writes any report, then invokes the single-report writer for every live dossier report and rejects any child-writer output whose kind, result, site ID, evidence name/ID, artifact path/hash, detached-signature path/hash, signer, key ID, or verification tool drifts from the dossier and generation manifest. The writer executes the configured detached-signature verifier with bounded timeout, artifact-root containment, placeholder rejection, SHA-256 binding, required verifier-argument binding for `{artifact}`, `{signature}`, and `{keyId}`, rejection of unsupported verifier argument tokens, rejection of artifact, detached-signature artifact, output report, verifier executable, or verifier argument tokens that imply the same secret-material names, and standalone rejection of `ArtifactPath`, `SignatureArtifactPath`, `OutputPath`, `VerifierPath`, and `VerifierArgumentsJson` values that look like static/demo/proof-pack/test material. The dossier verifier then requires the live evidence record keys to exactly match the shared production dossier contract, requires every live report `signature` field to point to one of those reports, requires each signed live artifact to be a JSON report with non-empty `evidenceArtifacts`, accepts only approved verification tools and unique signer key IDs, rejects duplicate key IDs within a principal or reused across principals, rejects duplicate live evidence IDs, live artifact paths, signature-report paths, and detached-signature artifact paths, rejects future or stale `verifiedAtUtc` records according to `maximumSignatureReportAgeDays`, hash-binds each live report artifact plus detached signature artifact, rejects live evidence, signature-report reference, reported artifact, detached-signature artifact, retained verifier executable, and retained verifier arguments that imply secret-material names or look like static/demo/proof-pack/test material, and emits zero forbidden-secret-bundle/static-demo counts for artifact-name and verifier-input classes | Local readiness/signature-verification-report execution/custody gate only. It proves the retained verifier command exited successfully for every required live dossier report and the reports, exact live-evidence contract shape, JSON live report structure, semantic report fields for every live report, distinct non-self-referential retained semantic evidence artifacts, approved tool/key metadata, generation-manifest/report binding, uniqueness, freshness, hashes, live/static evidence separation, per-stop-condition live evidence readiness, and secret-bundle-name rejection are consistent; trust still depends on the site-approved verifier binary, approved public verification material, verification arguments, and signing ceremony, and it does not replace independent live acceptance. |
| Production dossier verification suite | [`run-production-dossier-verification-suite.ps1`](../scripts/assurance/run-production-dossier-verification-suite.ps1) orchestrates a completed site dossier through the static dossier guard, optional artifact-set assembly from `-ArtifactSourceDirectory`, static guard evidence verification, optional batch signature-report generation, artifact custody, signer-policy verification, signature-report verification, and optional production-promotion preflight into one retained evidence directory. Supplying any of Helm site values, completed external-access contract, offline artifact lock, or evidence manifest requires supplying all four. A direct `manifest.json` path is accepted for `-EvidenceManifestPath`; a proof-pack directory input must include `summary.json` with `kind: secure-transmission.local-proof-pack.v1` and `result: success` before its embedded `demo-evidence-manifest/manifest.json` can be used | Local orchestration gate only. It reduces operator sequencing mistakes and proves the local verification commands all passed for the supplied files; it still does not replace live on-prem tests, owner signatures, approved verifier binaries/keys, or customer acceptance. |
| Web tests | 37 passing, including the portal application access-check, device-picker, one-time MFA enrollment display, local test password reset, and demo device grant/revoke regression |
| Gateway-agent tests | The gateway-agent suite covers the strongSwan/IKEv2 production adapter path: VICI IKE/Child SA lifecycle parsing, admission correlation, certificate thumbprint matching, broker redemption with IKE metadata, signed policy delivery, firewall ACK gating, readiness/capacity, drain/disable, revocation polling, and SA termination on revocation or fail-closed conditions. The legacy transport management parser remains historical code only and is not the production tunnel path. | Local Node tests only. Target strongSwan/charon, Linux XFRM, nftables/conntrack, systemd/DAC, NAT-T, rekey, and HA execution still require commissioned evidence. |
| Firewall-reconciler tests | 78 passing, including opened-handle JSON runtime config/keyring/signed-snapshot input validation with empty/oversized/symlink rejection before parsing, runtime configuration rejection of relative/traversing/non-normalized local paths and unsafe nftables table/interface/kernel-binary fields before runtime construction, opened-handle acknowledgement private-key metadata validation before ACK signing, final acknowledgement-file opened-handle metadata and byte verification, opened-handle private firewall-state metadata and canonical representation validation before high-water trust, stale malformed private reconciliation-lock recovery with live-PID blocking, signed-snapshot trusted-keyring validation, valid-signature/noncanonical-JSON signed-snapshot rejection, reconciler trust-material snapshotting, fail-closed verifier/startup policy-option validation, exact bounded signed-policy envelope digest-binding validation, schema-v3 applied-state policy epoch/payload digest binding rejection, schema-v3 reserved-state retained-policy binding consistency rejection, ACK-publisher exact schema-v3 state-key lock and reserved-state retained-policy material validation before signing, tuple-state, duplicate tuple, contradictory fail-closed state rejection, and unsafe/expired applied-ACK signing rejection, exact signed policy-epoch/payload-digest ACK publication, acknowledgement-failure coupling, exact same-generation ACK recovery for already-installed policies after transient ACK publication failure, applied-state persistence failure deny-all recovery after kernel apply, interrupted reserved-state recovery after fail-closed persistence loss without restoring old access, signed `policyEpoch` validation, configured `minimumPolicyEpoch` stale-epoch rejection, fail-closed ACK ordering, unacknowledgeable legacy-state startup hardening with ambiguous applied material scrubbed into cleanup before reserved acknowledgement, normalized absolute `nft`/`conntrack` executable-path validation, deterministic low-influence process-runner environment scrubbing, and a real Linux `nft --check` compilation |
| Windows client tests | The Windows production configuration uses an `Ikev2Ipsec` transport section and composes the production tunnel through the IKEv2/IPsec driver seam while keeping OIDC, TPM-backed machine certificate selection, WFP fail-closed policy, protected DNS, IPC, and evidence checks. The Windows guard scripts source-lock IKEv2/IPsec transport evidence, UDP 500/4500 allowances, exact gateway binding, protected DNS, no-PFX enrollment, signed package lifecycle, and no non-IPsec fallback. | Static/source evidence only. Signed MSI execution, real TPM/RA acceptance, target Windows WFP/DNS/hardware no-bypass, and a local .NET test run with the pinned SDK remain separate gates. |
| Windows installer/enrollment acceptance | [`windows-client-installer-enrollment-acceptance.example.json`](../client/windows/commissioning/windows-client-installer-enrollment-acceptance.example.json) plus [`run-windows-client-installer-enrollment-acceptance-guard.mjs`](../scripts/windows/run-windows-client-installer-enrollment-acceptance-guard.mjs) provide a 32-check static installer/enrollment proof gate for prompt-free public trust-anchor delivery, no PFX/PKCS#12/private-key/bundle-password distribution, target installer-manifest validation, core public CSR/attestation-only enrollment API cleanup, Windows UI no-certificate-bundle-password messaging, TPM/RA attestation, non-exportable LocalMachine enrollment, certificate lifecycle, signed install/update/repair/rollback/uninstall, post-uninstall access denial, target Windows/TPM matrix, SIEM/WORM correlation, signed release approval, exact trust-anchor/TPM/certificate/package/target matrix contract keys, and exact retained-evidence keys. The production live-evidence writer plus manifest writer/verifier now require named retained installer/enrollment checks for prompt-free no-PFX trust-anchor delivery, TPM non-exportable CSR enrollment, CSR-only/HTTP-204 lifecycle behavior, client no-bundle-password UX, and retained artifact safety instead of accepting aggregate counters alone | Static guard only. Signed MSI/update/uninstall execution evidence, target TPM/RA acceptance, installer-delivered trust-anchor evidence, and production CA/IdP integration remain release blockers. |
| Windows application-guard/protected-DNS acceptance | [`windows-client-app-guard-dns-acceptance.example.json`](../client/windows/commissioning/windows-client-app-guard-dns-acceptance.example.json) plus [`run-windows-client-app-guard-dns-acceptance-guard.mjs`](../scripts/windows/run-windows-client-app-guard-dns-acceptance-guard.mjs) provide a 27-check static proof gate for signed final executable inventory, exact ALE_AUTH_CONNECT application-ID WFP permits, all-process blocks, WFP shape/DACL readback, any-authenticated and selected-user device modes, WTS isolation, protected-DNS transition, DNS spoofing/denial/exfiltration negatives, DoH/DoT/DoQ/QUIC denial, route/adapter/local-admin tamper evidence, SIEM/WORM correlation, signed Windows app-guard/DNS acceptance, exact final-inventory/WFP/user-scope/protected-DNS/DNS-negative-matrix contract keys, and exact retained-evidence keys. The production live-evidence writer plus manifest writer/verifier now require these exact named final-inventory, WFP ALE, all-process block, protected-DNS, DNS-abuse negative, and WFP-before-readiness guard checks instead of accepting aggregate counters alone | Static guard only. Live commissioned Windows packet/DNS/WFP tests, final signed MSI inventory evidence, local-admin/hostile-driver bypass tests, and signed owner acceptance remain release blockers. |
| Windows client hardware/bypass acceptance | [`windows-client-bypass-acceptance.example.json`](../client/windows/commissioning/windows-client-bypass-acceptance.example.json) plus [`run-windows-client-bypass-acceptance-guard.mjs`](../scripts/windows/run-windows-client-bypass-acceptance-guard.mjs) provide the static target-PC matrix for supported Windows builds, hardware models, TPM/Secure Boot posture, standard-user/local-administrator/WTS profiles, early-boot/BFE-down fail-closed proof, IPv4/IPv6 leak denial, protected-DNS transition, DoH/DoT/DoQ/QUIC denial, route/adapter/sleep/process/local-admin/hostile-driver bypass attempts, no-PFX/no-password enrollment, IKEv2/IPsec exact gateway binding, signed executable/WFP parity, SIEM/WORM correlation, signed customer/security acceptance, retained-artifact uniqueness, and retained secret-bundle-name rejection. | Static guard only. Real target-PC execution and independent hardware bypass testing remain mandatory before MSI distribution or production promotion. |
| Windows client production promotion | [`windows-client-production-promotion.example.json`](../client/windows/commissioning/windows-client-production-promotion.example.json) plus [`run-windows-client-production-promotion-guard.mjs`](../scripts/windows/run-windows-client-production-promotion-guard.mjs) provide the Windows client production promotion guard, the Windows client production promotion guard tying IdP/MFA, no-PFX TPM-backed enrollment, IKEv2/IPsec tunnel binding, negotiated IKE profile, protected DNS, WFP no-bypass, retained native-operation fault-injection evidence, signed package lifecycle, SIEM/WORM, operator/customer approvals, exact identity/tunnel/WFP/package/operator contract keys, retained-artifact matching/uniqueness, public-trust-anchor-only certificate lifecycle, exact machine-certificate selector, bodyless HTTP 204 revocation, non-exportable LocalMachine TPM key creation, WFP retained-lock coverage, tunnel-coordinator WFP inventory verification before tunnel startup, and no PFX/password schema fields into one final client-promotion contract. | static handoff gate only. It keeps live signed target-PC evidence, target hardware IPsec/XFRM captures, production IdP/PKI execution, signed MSI execution, and independent no-bypass testing as mandatory production blockers. |
| Windows LAN demo | Six healthy containers; portal returns HTTP 200 over TLS 1.3, no-certificate access to TCP 9443 is rejected during TLS, and all six unique client bundles match current policy (two HTTP 200 allows and four HTTP 403 denies) over `TLS_AES_256_GCM_SHA384`. Both stable-ID host rules and their exact filters read back from `ActiveStore`. The demo gateway forwards `x-secure-gateway-policy-epoch`, `x-secure-tunnel-identity`, and `x-secure-tunnel-identity-source`; the local tunnel/direct/client-install proof scripts cover allowed TLS 1.3 evidence, downgrade rejection, required policy-freshness evidence including exact expected-epoch mismatch, logged-in identity source/ID mismatch rejection, denied policy evidence, expectation mismatches, no-client-certificate direct denial, bundled-password client install behavior, no-import client-bundle diagnosis, stale/incomplete PFX bundle guidance, and helper actions for no-import client-bundle diagnosis, direct-denial, all-bundle, exact-device, selected-user, and browser-login proofs. The no-import admin-facing diagnosis now separately retains prompt-free demo-root trust readiness status while still proving complete bundle evidence and browser-demo readiness by requiring both TCP 8443 and TCP 9443 reachability before the retained proof pack can pass; `-RequirePromptFreeDemoRoot` turns that retained status into an explicit final-rehearsal failure gate when the demo CA has not been predeployed or the installer is not running in the right elevated browser-user context. `setup-secure-app-demo.ps1 setup` migrates the demo database before API bootstrap/start. `setup-secure-app-demo.ps1 prove-access-toggle` automates direct no-certificate denial -> grant -> exact-epoch allow proof -> revoke -> exact-epoch deny proof. The terminal grant/revoke/check/prove path accepts either the device UUID or the copied client bundle external ID via `devices.tsv`; `verify-direct-denied` proves no-certificate direct access fails closed, `verify-all-bundles` checks every generated client bundle against the current policy decision over the encrypted tunnel, `check-access` can also evaluate a selected demo username, `prove-user-scope-toggle` automates any-user allow proof followed by selected-user allow plus other-user deny proof, and `verify-tunnel-login` posts username/password/TOTP to `/login` over the enrolled-device TLS tunnel, follows the returned secure demo cookie, and verifies the protected app reports `demo-login` for the selected identity. `run-secure-app-demo-acceptance.ps1` collects non-access-mutating demo evidence in one command by refreshing demo images, migrating the demo database, waiting for healthy containers, capturing status/access-list, proving direct denial, verifying every generated bundle, confirming every disposable demo PFX bundle passes the admin-facing no-import diagnosis with retained `prompt_free_demo_root_ready` status and `ready_for_browser_demo`, and fails the production-enrollment guard before import, with optional retained `-IncludeTunnelLoginProof`; `run-local-proof-pack.ps1 -RefreshDemoAcceptance -IncludeTunnelLoginProof` propagates that MFA tunnel-login proof into the proof pack when the selected demo identity credentials/TOTP are supplied, and both summary verifiers accept the extra `demo-acceptance` step only when `refreshed_demo_acceptance` is true while cross-checking the embedded manifest's retained `demo-login` and TLS 1.3 proof; the July 2026 proof pack is externalized and recoverable under the [Docs/36 custody procedure](OPERATIONS.md#ref-operations-36-repository-evidence-governance-recovery-and-custody-rule) |
| Kubernetes packaging | Helm/kubeadm/on-prem/static guard coverage remains acceptance-oriented: strict render/lint/schema checks, three-control-plane/two-web/four-gateway topology, production rejection of the Kubernetes-managed data-plane DaemonSets, external-access/no-bypass contracts, on-prem dependency commissioning, supply-chain/offline-bundle evidence, identity/PKI, security assurance, operations, and Linux dataplane commissioning. The Linux dataplane guard now targets node-resident strongSwan/IKEv2/IPsec, Linux XFRM, nftables/conntrack, firewall-before-strongSwan ordering, per-gateway endpoint withdrawal, N+1 HA/no-bypass tests, and retained evidence-name rejection for secret material. | Static/render evidence only. Live cluster, CNI, load balancer, strongSwan/IPsec/XFRM packet path, no-bypass, and signed manifest custody remain separate promotion gates. |
| Broker edge | NGINX configuration passes with mTLS disabled and with a real CA/CRL; portal SNI works without a client certificate, the default TLS server rejects no-SNI and unknown-SNI handshakes, broker SNI rejects a request without a client certificate, broker TLS session caching and tickets are disabled for current CRL enforcement, and the API rejects non-canonical trusted mTLS proxy CIDRs before startup |
| Hybrid-PQ and packet path | The production tunnel acceptance path is strongSwan/IKEv2/IPsec classical first, with strict PQC blocked until RFC 9370 plus ML-KEM-768 negotiation, downgrade rejection, XFRM/IPsec packet-path proof, rekey, revocation, NAT-T, and no-bypass evidence pass on commissioned hardware. | Commissioned target-host evidence remains required. |
| Dependency audits | Server npm production audit and Windows transitive NuGet vulnerability audit report no known vulnerable packages |

These results do not replace signed evidence from the target OS, kernel, NIC,
switch, load balancer, CA, IdP, database, or 300-client packet path.

<a id="ref-demo-29-vpn-firewall-implementation-status-production-stop-conditions"></a>
### Production Stop Conditions

Promotion is blocked until all of the following are complete:

1. Complete target-host proof for the Windows IKEv2/IPsec driver behind the
   existing deny-by-default service composition root, including WFP/DNS
   fail-closed behavior, exact gateway binding, no non-IPsec fallback,
   TPM-attested certificate enrollment lifecycle, and a behaviorally
   accepted production IdP/JWKS/claim contract. Complete independent
   early-boot/BFE-down evidence, independent target-host WFP ACL repair/readback evidence, installer-manifest validation, installer, updater,
   rollback, and uninstall execution behavior, then sign the
   complete MSI/executable/driver set.
2. Commission the implemented ALE exact-executable endpoint guards with a
   signed installer-maintained final inventory for the service, tunnel,
   browser, and DNS resolver binaries with Authenticode/publisher checks; add any required user scoping. Prove
   the bootstrap DNS to protected DNS transition cannot be abused for
   spoofing, denial, or exfiltration.
3. Run IPv4, IPv6, DNS, DoH/DoT/QUIC, route, adapter, sleep/resume, process
   kill, local-admin, and hostile-driver bypass tests on supported Windows
   hardware.
4. Run the real strongSwan/IKEv2/IPsec packet-path harness on every target
   Linux kernel/NIC combination and integrate it with the VICI gateway adapter,
   reconciler, signed apply ACK, runtime heartbeat, nftables, conntrack, XFRM
   state/policy/interface evidence, UDP 500/4500 listener evidence, and NAT-T.
   Prove shipped systemd coupling, root/group DAC, acknowledgement-key rotation,
   kernel-state monitoring, crash boundaries, rekey, revocation, and IPsec/XFRM
   failure withdrawal.
5. Commission four unique exact IP-literal gateway endpoints with an immutable
   endpoint-to-`gateway_id` mapping. Prove strict health/capacity discovery and
   administrator activate, drain, and disable behavior. A generic arbitrarily
   balanced UDP VIP is not supported; failover requires a fresh assertion.
6. Demonstrate 300 concurrent production-equivalent tunnels after one gateway
   loss, including reconnect storm, rekey, policy removal, revocation,
   throughput, latency, packet loss, queue depth, and a 24-72 hour soak.
7. Commission and behaviorally test the external HA IdP/MFA, CA/CRL/OCSP/HSM,
   PostgreSQL, DNS/NTP, Kubernetes API, CNI, portal/broker load balancer,
   registry, monitoring/SIEM/WORM, and backup/restore services.
8. Prove physical no-bypass routing: every client, administrator, Kubernetes,
   and node network is denied direct access to every protected VIP/backend.
9. Regenerate a locked offline bundle from patched, digest-pinned base images;
   verify signatures, SBOMs, provenance, and vulnerability policy. The
   commissioned host Node.js runtime used by the gateway and firewall must be
   on the same approved security baseline.
10. Complete independent threat modeling, code review, penetration testing,
    key ceremonies, failure/rollback drills, and a signed commissioning and
    customer-acceptance record.

Only after these gates pass may an operator set
`deploymentStage: production` and replace `PENDING_ACCEPTANCE` with the
immutable signed acceptance-evidence identifier.






<!-- reference-chapter:ref-operations-23-implemented-platform-and-production-boundary -->
<a id="ref-operations-23-implemented-platform-and-production-boundary"></a>

## Implemented Platform And Production Boundary

> Historical source record; not reverified on 21 September 2026.


<a id="ref-operations-23-implemented-platform-and-production-boundary-status-and-purpose"></a>
### Status And Purpose

This document is the canonical bridge between the original vendor-neutral
design and the software currently in this repository. The original documents
remain the campus architecture and commissioning specification. This document
states what the repository implements now and what must be proved before a site
is called production.

The Windows VPN client, VPN gateway, and firewall are first-class project
deliverables. Their canonical target architecture is
`ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter`. Production-oriented vertical
slices now exist for all three, but their incomplete composition and
target-hardware acceptance gates must not be confused with a production
release. The current evidence and blockers are tracked in
`STATUS.md#ref-demo-29-vpn-firewall-implementation-status`; the installation sequence is
`OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide`.

<a id="ref-operations-23-implemented-platform-and-production-boundary-implemented-software"></a>
### Implemented Software

The repository implements the Secure Transmission control plane:

- An authenticated administrative portal and versioned REST API.
- Application, identity, device, policy, change-request, and certificate metadata registries.
- Default-deny user/device/application policy decisions for a gateway or policy-enforcement point.
- Role-based administration, short-lived server-side sessions, CSRF protection, rate limiting, strict validation, and structured error responses.
- Tamper-evident administrative audit events and policy-decision records. Each decision is evaluated from one repeatable database snapshot and records the identity, device, application, and policy versions used.
- Health, readiness, and metrics endpoints.
- Deterministic, Ed25519-signed version-2 exports for DNS, reverse-proxy/load-balancer, firewall, and policy integration. Signed generations, bounded application windows, pinned key IDs, and disable tombstones support consumer-side replay/downgrade rejection.
- Transactional PostgreSQL migrations and one-time administrator/service-token bootstrap commands.
- A two-application-instance Docker Compose topology behind an HTTPS NGINX management endpoint.
- Preflight, deployment, smoke-test, backup, restore, rollback, support-bundle, SBOM, checksum, and offline-image workflows.
- One-use, device/certificate/gateway-bound tunnel assertions, authoritative
  tunnel sessions, heartbeat leases, durable revocation events, and signed
  exact-tuple firewall snapshots.
- A strongSwan/IKEv2 gateway adapter that delegates initial authorization to
  the broker, correlates VICI IKE/Child SA lifecycle with cached admissions by
  matching the authenticated VICI remote ID to a unique identity set derived
  from the mutual-TLS device certificate (without assuming a VICI certificate
  digest),
  allocates from an exclusive pool, heartbeats sessions, consumes revocations,
  terminates affected SAs, and delivers signed policy snapshots.
- A crash-safe nftables reconciler with independent Ed25519 verification,
  durable replay protection, atomic default-drop updates, policy expiry, and
  conntrack removal.
- A strongSwan/IKEv2/IPsec target-host acceptance harness covering Linux XFRM,
  Windows transport binding, rekey, revocation, failover, and no-bypass behavior.
- An acceptance-gated Kubernetes v1.36.3/Helm v4.2.3 on-premises HA package
  with a production node-resident firewall ordering model.
- A Windows service/UI security foundation with TPM/CNG enrollment
  orchestration, native WFP policy, strict OIDC/JWKS validation, protected IPC,
  and a no-PFX mTLS broker client.

The control plane never stores CA private keys, device private keys, VPN traffic keys, user passwords in plaintext, or raw OTP values.

Identity security epochs bind every session to the credential, MFA, status, and role state that created it. A concurrent security change makes a stale login/session unusable even if it races the ordinary session-revocation update.

<a id="ref-operations-23-implemented-platform-and-production-boundary-change-and-artifact-trust-contract"></a>
### Change And Artifact Trust Contract

The local change-request approval is one independent, named execution authorization. It is not the authoritative record for every campus approval. Every new request is immutably bound to an `external_change_id` and SHA-256 digest of the exported ITSM/offline evidence. That external record must carry the application-owner, network, and security approvals required by the publication contract. The local requester cannot approve their own request.

Application and policy approvals contain the exact later patch, including `expected_version`, and have an implementation window of at most 24 hours. The server consumes an approval only in the same database transaction that mutates the resource. Generic change-request routes cannot mark work `applied` or `rolled_back`; rollback evidence belongs to the controlled resource/recovery workflow.

Every policy mutation advances its application's version. Publication therefore fails if either the application or its policy set changed after approval.

Signed artifacts use a globally increasing generation and contain their artifact ID, pinned signing-key ID, issuance/application deadline, application version/state, and complete policy revision set. Only `deployment_state: active` is enforceable. `review` is never production-enforceable; `disabled` is a higher-generation deny/tombstone for suspended or retired applications. Consumers must persist a per-application generation high-water mark, reject generations at or below it, reject expired/mismatched-key artifacts, and apply a valid disable tombstone before removing prior configuration. Signature verification without this state is integrity checking only, not replay protection.

<a id="ref-operations-23-implemented-platform-and-production-boundary-components-not-yet-composed-or-production-accepted"></a>
### Components Not Yet Composed Or Production-Accepted

The following controls remain release blockers or external integrations:

- Target Windows IKEv2/IPsec packet-path acceptance, signed
  MSI/driver/update lifecycle, and real tunnel packet path.
- TPM/AIK attestation and production certificate
  enrollment/renewal/revocation.
- Behaviorally accepted production IdP/MFA/JWKS integration for the
  implemented OIDC-to-current-broker-session exchange.
- Independent WFP boot-time/BFE-down evidence, restrictive service-owned WFP
  object ACLs, and independent IPv4/IPv6/DNS/adapter/process bypass testing.
- Target Linux nftables/conntrack/strongSwan XFRM/IPsec packet interoperability and
  physical routed no-bypass enforcement.
- Four-gateway 300-session N+1 traffic, rekey, failover, reconnect-storm, and
  soak acceptance.
- Authoritative and recursive DNS service.
- Offline root and online issuing CA, OCSP, CRL, HSM, and key ceremonies.
- Local identity provider, RADIUS, 802.1X, and switch admission.
- Application reverse proxy/load balancer data plane.
- SIEM, immutable/WORM archive, and enterprise backup custody.
- Host operating-system hardening and commissioned physical HA.

The remaining services stay integration boundaries owned by the relevant
infrastructure teams. In every case the implementation must use reviewed
products and protocols appropriate to the customer site. This project does
not invent a cryptographic tunnel protocol. The post-quantum profile may be
enabled only when the selected IKE implementation and real XFRM/IPsec packet
path are independently reviewed, interoperable, fail-closed, and accepted by
the customer.

<a id="ref-operations-23-implemented-platform-and-production-boundary-canonical-traffic-model"></a>
### Canonical Traffic Model

The canonical production path is:

```text
Client VLAN
  -> access/distribution routing
  -> VPN/ZTNA gateway policy-enforcement point
  -> application VIP/reverse proxy
  -> server-facing firewall
  -> explicitly registered backend
```

The application VIP must be reachable from the gateway data-plane address space, not directly from ordinary client address space. Client networks may reach the VPN/ZTNA listener and approved trust-service endpoints only. This removes the ambiguity in earlier diagrams that appeared to allow clients to reach the application VIP directly.

The physical location of the core switch is site-specific. The security invariant is not a cable order; it is that no routed client-to-server path bypasses the gateway, proxy, and server-facing firewall.

<a id="ref-operations-23-implemented-platform-and-production-boundary-high-availability-interpretation"></a>
### High-Availability Interpretation

The two API containers in the supplied Compose topology protect against a single application-process failure and permit rolling application maintenance. They do not protect against loss of one physical host, storage array, switch, database, DNS service, CA, gateway, firewall, or load balancer.

A production site uses the three-failure-domain, ten-node minimum in
`deploy/kubernetes/README.md` and externally provided HA for every critical
data-plane and trust service. A single-host Compose deployment is valid for
development, lab commissioning, and tightly scoped pilot use only. Using it in
production requires a documented exception with owner, compensating controls,
expiry, and security approval.

<a id="ref-operations-23-implemented-platform-and-production-boundary-dns-interpretation"></a>
### DNS Interpretation

The target design uses two authoritative DNS instances and two recursive/caching resolver instances. They may share two hardened hosts only when service isolation, capacity, failure behavior, and maintenance have been tested. The control plane generates approved records; the DNS platform remains authoritative and must restrict update credentials and zone transfers.

<a id="ref-operations-23-implemented-platform-and-production-boundary-publication-contract"></a>
### Publication Contract

An application is not production-published merely because its registry state is `published`. Publication is complete only when all of the following evidence exists:

1. Authoritative external change evidence with security, network, and application-owner approvals, plus a local independently approved execution request bound to that evidence ID and digest.
2. Application FQDN resolving to the approved VIP.
3. Valid certificate chain and local revocation availability.
4. Gateway routing bound to the intended policy decision.
5. Reverse-proxy listener and healthy backend pool.
6. Server-facing firewall rule limited to the cluster source and registered backend port.
7. Client-to-server direct HTTP/HTTPS denial proved from every in-scope client zone.
8. End-to-end user, device, application, and audit evidence captured.
9. Rollback tested or rehearsed.

<a id="ref-operations-23-implemented-platform-and-production-boundary-site-decisions-required-before-production"></a>
### Site Decisions Required Before Production

The forward deployment engineer must not invent these values:

- Internal namespace and management FQDN.
- Management, gateway, VIP, trust-service, server, logging, and quarantine networks.
- Local identity and MFA product.
- VPN/ZTNA gateway and reviewed cryptographic profile.
- Firewall, reverse proxy/load balancer, DNS, CA/HSM, SIEM, and backup products.
- Database HA endpoint and certificate trust.
- Administrator groups and separation-of-duties mapping.
- Log retention, backup RPO/RTO, session lifetime, and maintenance windows.
- Pilot application backend behavior and health endpoint.
- Fail-open/fail-closed decisions for revocation and non-safety-critical dependencies.

Record these in the site survey, configuration workbook, and risk register before the production gate.

<a id="ref-operations-23-implemented-platform-and-production-boundary-release-and-acceptance-rule"></a>
### Release And Acceptance Rule

The software is release-ready when clean build, type checking, unit/integration tests, migration checks, security checks, container health, smoke tests, backup/restore rehearsal, checksum verification, and offline bundle generation pass.

The local HMAC audit chain is tamper-evident, not independently immutable. Production acceptance also requires export to the commissioned SIEM/WORM archive and periodic out-of-band anchoring of the chain head so a database custodian cannot silently replace both data and local verification state.

The campus is production-ready only after the external controls above pass the tests in `OPERATIONS.md#ref-operations-14-testing-commissioning-acceptance` and the customer signs `OPERATIONS.md#ref-operations-21-customer-handover-checklist`.


<!-- reference-chapter:ref-operations-31-production-software-plan-implementation -->
<a id="ref-operations-31-production-software-plan-implementation"></a>

## Production Software Plan Implementation

> Historical source record; not reverified on 21 September 2026.


> Governance update (2026-07-29): the earlier blanket no-open-source
> interpretation is superseded. strongSwan IKEv2/IPsec is the production tunnel,
> and approved open-source components are
> allowed with retained SBOM, provenance, licensing, support, hardening, and
> acceptance evidence. Follow `ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform` and
> `governance/no-open-source-production-disposition.json`.

Status: the implemented slices below are development-verified foundations, not
a production release. Site, purchaser, external-team, supply-chain, and target
packet-path evidence remain promotion gates. Their exact owners and required
evidence are tracked in `Docs/STATUS.md#external-blocker-register` and
the machine-authoritative production tracker.

<a id="ref-operations-31-production-software-plan-implementation-authority"></a>
### Authority

Implementation and acceptance trace to:

- `Scope-Work-revised-Rev1.0.docx`, SHA-256 `254E2F6CD473BBBF477B77F0382C0A34E620CE66C0BECDE43DAD65E045E82DFB`.
- `Appendix-B-Sec-II.docx`, SHA-256 `C5605D5A4FAAD708C397AF1B73E57CF70EFA3C57F72AE4CC39813CE12769D210`.

Interpretation order:

1. Scope Rev1 sections 7-13 override inconsistent earlier Scope sections.
2. Appendix-B remains cumulative.
3. For Scope-vs-Appendix ambiguity, implement the stricter compatible requirement and record an RFI.
4. Repository documents are implementation guidance only.
5. Every feature, test and acceptance row maps to the tracker.

<a id="ref-operations-31-production-software-plan-implementation-implemented-in-this-pass"></a>
### Implemented in this pass

- Added authenticated management integration endpoints for capabilities, inbound events, snapshots, source status, and webhook subscription CRUD.
- Added persistent integration event, snapshot, source high-water and webhook subscription tables.
- Added integration adapter core semantics for transactional inbox/outbox behavior, source fencing, idempotent event replay, generation high-water enforcement, bounded retry, dead-letter recording, signed snapshot reconciliation/gap detection, and polling-connector invocation.
- Added a Postgres-backed durable integration repository and polling worker path that uses existing `integration_fences`, `integration_inbox`, `integration_outbox`, `integration_dead_letters`, `integration_snapshots` and `integration_source_status` tables with explicit transactions, current-fence enforcement, source advisory locking, stale-generation rejection, idempotency conflict detection, outbox claiming, bounded retry and dead-letter transition.
- Added an HTTP snapshot polling worker/client for HexDNS and HexShield fallback operation with exact HTTPS endpoint validation, no credential-bearing URLs, bounded `application/json` responses, no redirects, schema/source/generation validation, signing-key metadata allow-listing, and fenced adapter application.
- Added a separate integration worker runtime entrypoint plus Helm deployment with three replicas, PDB, topology spread, database-only secret mounts, default-deny-compatible egress NetworkPolicy, heartbeat liveness, and no session/policy/tunnel/firewall private-key material in the worker environment.
- Added an integration contract-test kit with deterministic HexDNS/HexShield snapshot fixtures, a negative forbidden-key-material fixture, a local mock snapshot server, and tests that validate fixture digests and mock-server behavior.
- Added durable Postgres schema for integration inbox, outbox, fences and dead letters.
- Added `integrations:read`, `integrations:write`, and `integrations:webhooks:manage` permissions.
- Added recursive rejection of raw seed, entropy, token, password, private-key and certificate-private-material indicators in integration payloads, plus canonical payload-digest validation and stale-generation rejection at the HTTP boundary.
- Added ordinary-user client catalog endpoints: `/api/v1/client/applications` and `/api/v1/application-access-bindings/{id}`.
- Added Windows IPC records `ClientStatusV2`, `ApplicationCatalogItemV1`, and `ApplicationCatalogV1`.
- Added optional strict Windows service `applicationCatalog` configuration.
- Added the shipped JavaFX desktop client with Home, Applications, Help & diagnostics, and About pages using an app-first workflow.
- Added Windows client WiX MSI/Burn installer scaffolding with static guard coverage for per-machine x64 MSI, LocalSystem automatic service install, downgrade blocking, Program Files/ProgramData placement, protected ProgramData ACL authoring, IKEv2/IPsec transport inventory, certificate-store/HSM Authenticode signing hooks, signed-only package lifecycle defaults, and installer evidence manifest shape.
- Added `SignedEnvelopeV2` foundation with dual Ed25519 plus ML-DSA-65 provider-bound signatures, context separation, current/next key overlap, generation high-water checks, V1 migration gating, and a gateway-policy V2 creation/verification helper.
- Added a shared JavaScript `SignedEnvelopeV2` runtime implementation and wired a real firewall ACK migration slice: the firewall reconciler can publish V2 firewall acknowledgements when a commissioned ML-DSA provider is configured, and the gateway agent can verify V2 ACKs, enforce context/high-water binding, and reject legacy ACKs in GA mode.
- Added production runtime/config/guard wiring for firewall ACK `SignedEnvelopeV2`: firewall reconciler and gateway-agent examples now include the local ML-DSA provider command and V2 key IDs, runtime config parsers validate the V2 shape, the firewall CLI publishes V2 ACKs when configured, the gateway CLI verifies ACKs in GA mode, and production guards/manifest verifiers fail if V2 ACK publication or GA verification is absent.
- Added a tunnel-assertion `SignedEnvelopeV2` migration slice: the broker can issue and verify bounded `stv2.` tunnel assertions with dual signatures and exact binding validation, legacy JWT assertions remain readable for the controlled migration window, and the gateway agent can safely pre-parse/redact untrusted V2 assertion shape before broker redemption.
- Added production route/config wiring for `SignedEnvelopeV2` tunnel assertions: when the tunnel broker is enabled in production, configuration now requires V2 issuance, GA acceptance mode, a commissioned ML-DSA-65 provider command and accepted-key list; `/tunnel/assertions` emits `stv2.` assertions when configured and `/tunnel/assertions/redeem` rejects legacy JWT assertions in GA mode.
- Added an application release-artifact `SignedEnvelopeV2` domain slice: release bundles can now be generated and verified under the separate `release` context with dual signatures, content-digest binding, application/gateway-policy metadata consistency checks, validity-window enforcement and generation high-water verification.
- Extended the application artifact verifier CLI with `migration` and `ga` acceptance modes. In GA mode it rejects legacy Ed25519 release artifacts, verifies `SignedEnvelopeV2` release envelopes through the external ML-DSA-65 provider command, enforces wrapper/payload consistency and preserves the existing application/policy/firewall deep validation and replay high-water state.
- Added production route/config/database wiring for V2 release-artifact issuance: production configuration now requires `RELEASE_ARTIFACT_SIGNING_FORMAT=v2` plus an external ML-DSA-65 provider command, the artifact route emits `SignedEnvelopeV2` release artifacts when configured, and migration `018_signed_envelope_v2_artifacts.sql` permits the GA signature algorithm.
- Added a backup-attestation `SignedEnvelopeV2` CLI and backup/restore integration switch: encrypted backup archives can now receive a separate `backup_attestation` V2 envelope with dual signatures, ciphertext digest binding, release/database/schema metadata, custody flags proving no raw authentication/key/seed material is included, and restore-side high-water replay protection when `BACKUP_ATTESTATION_V2_ENABLED=true`.
- Added a separate `support-assistant` service skeleton with signed knowledge-bundle verification, safe `SupportSnapshotV1`, DLP/redaction, no prompt/answer retention, citation-grounded deterministic answers, offline fallback, one-generation-per-user and overload controls, HTTP API, Docker target, and Kubernetes deployment/PDB/NetworkPolicy surface.
- Added a production-tracker generator so Markdown and CSV views are derived from the JSON authority.
- Added repository ignore rules and a cleanliness guard for future proof-flood prevention.
- Externalized generated runtime proofs, demo tunnel material and imported archive blobs from source into the local evidence-store staging path recorded in `Docs/OPERATIONS.md#ref-operations-36-repository-evidence-governance`, with SHA-256 manifests, a tested repository cleanliness guard and a consolidated CI/offline-release repository preflight guard.

<a id="ref-operations-31-production-software-plan-implementation-product-boundary"></a>
### Product boundary

secureTransmission owns the Segment-II secure fabric: broker API, tunnel assertion, VPN gateway admission, gateway firewall, server-edge firewall coordination, Windows client, support-facing safe diagnostics, and integration adapter.

HexShield remains authoritative for application proxy publishing, proxy identity, Host/SNI routing, backend mTLS, certificate lifecycle metadata and proxy ACK/NACK.

HexDNS remains authoritative for DNS desired/published/observed state, ACME DNS-01, resolver behavior and DNS drift proof.

No component may exchange raw key seeds, private keys, entropy samples, passwords, OTPs, PFX/PKCS12 bundles or API tokens through integration webhooks.

<a id="ref-operations-31-production-software-plan-implementation-production-defaults"></a>
### Production defaults

- Candidate deployment path: Kubernetes on a software-managed three-node Segment-II Proxmox cluster, subject to governed supply-chain evidence and site approval.
- Product authority: split between secureTransmission, HexShield and HexDNS.
- Integration mode: polling/signed snapshots until HexDNS and HexShield supply stable signed webhooks.
- Client distribution: signed MSI plus signed Burn `setup.exe`.
- Client UX: application-first.
- Support assistant: on-prem RAG service with signed offline deterministic fallback; no VPN/firewall/admin tools.

<a id="ref-operations-31-production-software-plan-implementation-remaining-production-blockers"></a>
### Remaining production blockers

- See `Docs/STATUS.md#external-blocker-register` for the authoritative owner/input/evidence mapping.
- Purchaser RFIs for document precedence, PQ activation, gateway/proxy node interpretation, trusted-time topology, log-server HA, RPO/RTO, retention, warranty and SLA.
- HexDNS and HexShield production contract releases and evidence.
- Site hardware, Proxmox, K8s, storage, network, NTP/GNSS, IdP, PKI/HSM, SIEM and backup commissioning.
- SignedEnvelopeV2 still needs the commissioned ML-DSA provider/key ceremony and Linux/site restore evidence. The tunnel-assertion route/config/domain, release-artifact route/config/domain, release-artifact CLI GA verifier, backup-attestation CLI/restore consumer, and firewall ACK publisher/reader/runtime/guard slices are dev-tested but still need commissioned provider/site evidence.
- Integration adapter still needs live HexDNS/HexShield polling execution against their released APIs, released-key external snapshot/webhook signature verification, and external team contract-test evidence.
- Support assistant still needs commissioned 3-8B model selection, digest-pinned inference image/hardware approval, HA inference deployment evidence, language approval, and load/quality/security acceptance evidence.
- Real signed Windows MSI/setup.exe build execution, Authenticode inventory, SBOM/provenance, commissioned IKEv2/IPsec transport, and target Windows hardware matrix.
- Repository evidence custody still needs purchaser/on-prem import of the local evidence-store staging manifests into the approved immutable store.
- Live strongSwan/XFRM and Windows IKEv2/IPsec packet-path, no-bypass, HA, load, restore, 24-hour engineering soak, and 72-hour production soak evidence.


<!-- reference-chapter:ref-operations-37-production-external-blocker-register -->
<a id="ref-operations-37-production-external-blocker-register"></a>

## Production External Blocker Register

> Historical source record; not reverified on 21 September 2026.


Status: **BLOCKED_EXTERNAL** for final production acceptance. The blanket
2026-07-27 no-open-source interpretation was superseded by the approved
2026-07-29 decision: strongSwan IKEv2/IPsec is the production target and
governed open-source components are allowed. The remaining
blockers are signed purchaser RFIs and site-specific component approvals and
evidence.

This register does not permit temporary bypasses. Do not relabel an unapproved
component as approved, conceal transitive components, or disable default-deny,
WFP, mTLS, signature checks, generation high-water, revocation, or no-secret
controls. No raw seed, entropy, private key, PFX/PKCS12, password, OTP, API
token, certificate private material, or key-seed webhook is accepted.

<a id="ref-operations-37-production-external-blocker-register-blockers"></a>
### Blockers

| Tracker row | External owner | Required input | Acceptance evidence required |
| --- | --- | --- | --- |
| ST-PROD-001 | Purchaser contracting/security authority | Written RFI closure for document precedence, PQ activation, gateway/proxy count interpretation, trusted-time topology, logging HA, RPO/RTO, retention, warranty, and SLA. | Signed RFI response or change-control record with hash, approver, effective date, and supersession rule. |
| ST-PROD-013 | Purchaser contracting/licensing/security authority | Signed approved governed-component list; approved strongSwan product/profile; PQ disposition; policy scope for build/test tooling, firmware, HexDNS, HexShield, and optional AI; offline license/support terms; scoped exceptions. | Signed policy and architecture decision; complete component/transitive SBOM, provenance, license, vulnerability/support and hardening evidence; strongSwan/PQ acceptance requirements; exception register; effective date, approver, hash, and supersession rule. |

<a id="ref-operations-37-production-external-blocker-register-owned-production-acceptance-waiting-on-component-specific-evidence"></a>
### Owned production acceptance waiting on component-specific evidence

Development foundations exist, but these production-acceptance rows remain
`NOT_STARTED` until the tracker dependencies are supplied:

- ST-PROD-005: approved governed strongSwan/IKEv2 gateway integration plus
  commissioned packet-path, capacity, failover, revocation, no-bypass, and
  soak evidence.
- ST-PROD-006: approved governed firewall stack plus target nftables/conntrack
  and Windows WFP enforcement, drift, removal, and failure evidence.
- ST-PROD-007: approved governed ML-DSA/ML-KEM provider, key ceremony,
  rotation/restore, interoperability, and strict PQC tunnel evidence.
- ST-PROD-008: approved governed integration runtime plus released compliant
  HexDNS/HexShield APIs and site HA execution.
- ST-PROD-009: approved governed Windows runtime/toolchain plus signed
  installer, TPM/RA, IKEv2/IPsec, WFP/DNS, and target-hardware evidence.
- ST-PROD-010: approved governed support deployment and model or
  deterministic-only disposition plus language, capacity, HA, and security
  evidence.
- ST-PROD-011: approved governed platform BOM, signed T-30 values, offline
  supply-chain, HA, restore, rollback, and final as-built evidence.

The complete component disposition is controlled by
`Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform` and
`governance/no-open-source-production-disposition.json`.

<a id="ref-operations-37-production-external-blocker-register-development-verified-rows-with-site-acceptance-dependencies"></a>
### Development-verified rows with site-acceptance dependencies

The following artifacts remain valid as documents, deployment-neutral
contracts, or repository governance rather than site-accepted production
deployments:

- ST-PROD-002: the T-30 workbook structure is complete; signed site values
  remain external.
- ST-PROD-003 and ST-PROD-004: HexShield and HexDNS interface requirements
  remain valid; their production APIs, approved governed packages, complete
  SBOMs, and acceptance evidence remain external.
- ST-PROD-012: repository cleanliness and evidence governance remain valid;
  purchaser/on-prem evidence-store custody remains external.

<a id="ref-operations-37-production-external-blocker-register-closure-rule"></a>
### Closure rule

A `BLOCKED_EXTERNAL` row may advance only when the named external owner supplies
the complete signed input, secureTransmission verifies it, and the retained
evidence URI/hash is added to the tracker and handover package. Partial or
ambiguous input leaves that row blocked. Owned `NOT_STARTED` rows advance only
after their target production acceptance is actually executed and evidenced.

The compatibility-named command below must pass. It enforces the approved
governed-OSS policy and validates production strongSwan/IKEv2 signals; passing it does not
replace SBOM/legal review, strongSwan integration, or target-site acceptance:

```powershell
node scripts\assurance\guard-no-open-source-production.mjs
```

`scripts/assurance/guard-production-tracker-status.mjs` verifies register/tracker
alignment. `scripts/assurance/run-production-repository-preflight-guard.mjs` verifies
source-tree governance only; a passing preflight does not assert production
acceptance.


<!-- reference-chapter:ref-operations-51-production-blocker-handoff-and-closure-plan -->
<a id="ref-operations-51-production-blocker-handoff-and-closure-plan"></a>

## Production Blocker Handoff and Closure Plan

> Historical source record; not reverified on 21 September 2026.


Status date: 2026-08-31.

This document is the operator-facing handoff for arranging the external inputs I need in order to close the remaining production blockers. Do not paste secret values, database URLs, tokens, certificate exports, OTP seeds, or private signing material into chat or issue comments. Put secrets only into the approved local secret store or local environment on the machine where I am running, then ask me to continue.

Authoritative trackers:

- `trackers/secure-transmission-production-tracker.json`
- `trackers/production-readiness-audit-passes.json`
- `trackers/runtime-secret-exposure-remediation.json`

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-fast-path"></a>
### Fast Path

Arrange these in order. Each item unblocks a concrete command or acceptance pass.

| Priority | Blocker | What you arrange | How I close it |
| --- | --- | --- | --- |
| 1 | Committed runtime material in Git history | Written approval for destructive history rewrite, permission to force-update protected refs, list of remotes/mirrors/forks/clones, and confirmation that every exposed runtime value has been rotated or declared never-used | Purge `demo-recommission-20260809-145231/runtime` from all refs, verify no object/path remains, update remediation tracker, and re-run repository preflight |
| 2 | PostgreSQL integration evidence | A disposable or commissioned PostgreSQL database reachable from this workspace through `TEST_DATABASE_URL` | Run `node scripts/assurance/run-server-postgres-integration-gate.mjs`, then the capacity mode |
| 3 | Purchaser authority blockers | Signed RFI/change-control closure and signed governed-component approval for strongSwan, PQ disposition, support model, logging/time/RPO/RTO/retention/SLA decisions | Attach hashes and approver metadata to the evidence set and update `ST-PROD-001` and `ST-PROD-013` |
| 4 | Site readiness and external service evidence | Completed T-30 workbook, signed site values, HexDNS/HexShield release evidence, HA PostgreSQL evidence, IdP/MFA evidence, DNS/NTP evidence, CA/CRL/OCSP/HSM evidence, SIEM/WORM evidence, offline registry evidence, backup/restore evidence | Run the external HA, on-prem dependency, site workbook, production promotion, and dossier guards against the commissioned evidence |
| 5 | Target acceptance evidence | Access to commissioned Linux gateways/firewalls, Windows target clients, packet-capture points, and approved test windows | Run packet-path, VPN HA, firewall drift/removal, Windows app-guard/DNS/bypass/installer, and security assurance acceptance guards |
| 6 | Final acceptance | Approved immutable evidence-store import location and named signers | Assemble the production dossier, verify artifact custody and signer policy, then record final acceptance status |

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-what-not-to-send-me"></a>
### What Not To Send Me

- Plaintext passwords, service tokens, connection strings, MFA enrollment QR data, OTP seeds, certificate private material, PFX/PKCS12 bytes, or signing keys.
- Screenshots that expose secret values.
- Redacted evidence without enough non-secret metadata to verify it.

Send non-secret paths, hashes, approver names, ticket IDs, timestamps, and machine hostnames instead. If a command needs a secret, set it locally as an environment variable and tell me which variable is ready.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-blocker-details"></a>
### Blocker Details

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-git-history-purge-and-rotation"></a>
#### Git History Purge and Rotation

Related trackers:

- `AUDIT-PASS-008`
- `trackers/runtime-secret-exposure-remediation.json`

Arrange:

- Approval to rewrite and force-update `main`, `origin/main`, `origin/check-01`, and any tags containing `demo-recommission-20260809-145231/runtime`.
- Temporary branch-protection change or a maintainer token/CLI session with force-push permission.
- Complete list of remote mirrors, forks, CI caches, release archives, and developer clones that may contain the old objects.
- Rotation proof for every affected class listed in `trackers/runtime-secret-exposure-remediation.json`.

I will run, after approval:

```powershell
git log --all --name-only --pretty=format:
git rev-list --all --objects
node scripts\assurance\guard-repository-cleanliness.mjs
node scripts\assurance\run-production-repository-preflight-guard.mjs
```

Closure criteria:

- The removed runtime path is absent from every retained ref.
- No exposed object remains reachable from local or remote refs.
- Rotation/reissue evidence is recorded with non-secret hashes.
- Every developer clone and mirror is either recloned or confirmed purged.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-postgresql-integration-and-capacity"></a>
#### PostgreSQL Integration and Capacity

Related trackers:

- `AUDIT-PASS-009`

Arrange one of these:

- Preferred for local proof: a disposable PostgreSQL database URL exported as `TEST_DATABASE_URL`.
- Preferred for production proof: a commissioned HA PostgreSQL endpoint with TLS evidence, restore evidence, failover evidence, capacity approval, and RPO/RTO approval.

I will run:

```powershell
node scripts\assurance\run-server-postgres-integration-gate.mjs
node scripts\assurance\run-server-postgres-integration-gate.mjs --include-capacity --target-sessions=300 --minimum-sessions=300 --output=<external-evidence-store>\server-postgres-integration-evidence.json
$env:SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH = '<external-evidence-store>\server-postgres-integration-evidence.json'
```

Alternative disposable Docker path:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\assurance\run-control-plane-capacity-gate.ps1 -RunPostgresIntegration -TargetSessions 300 -MinimumSessions 300 -PostgresImage <approved-image@sha256>
```

Closure criteria:

- Six PostgreSQL integration suites execute with passed tests and zero skips.
- Capacity suite executes with passed tests and zero skips.
- The evidence does not print or persist the database URL.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-purchaser-authority"></a>
#### Purchaser Authority

Related tracker rows:

- `ST-PROD-001`
- `ST-PROD-013`

Arrange:

- Signed RFI or change-control closure for requirement precedence.
- Signed PQ activation/disposition.
- Signed gateway/proxy count decision.
- Trusted time, logging HA, RPO/RTO, retention, warranty, SLA, and support ownership decisions.
- Signed governed-component list, including strongSwan product/profile and scoped exceptions.
- Complete SBOM, provenance, license, and support evidence for governed components.

Closure criteria:

- Evidence includes a stable hash, approver, role, effective date, and supersession rule.
- The production tracker can move external rows from `BLOCKED_EXTERNAL` only when the purchaser-owned evidence is present.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-site-and-external-service-evidence"></a>
#### Site and External Service Evidence

Related tracker rows:

- `ST-PROD-002`
- `ST-PROD-003`
- `ST-PROD-004`
- `ST-PROD-008`
- `ST-PROD-011`
- `ST-PROD-012`

Arrange:

- Completed and signed T-30 workbook.
- Site values file with real endpoints, failure domains, owners, runbook names, and evidence references.
- HexDNS and HexShield release packages with API compatibility evidence, signed snapshot/webhook evidence, SBOM/license evidence, and HA execution evidence.
- HA PostgreSQL, IdP/MFA, DNS/NTP, CA/CRL/OCSP/HSM, offline registry, Kubernetes API/etcd/CNI, load balancer, SIEM/WORM, backup/restore, rollback, and break-glass evidence.
- Immutable evidence-store import location and custodian acknowledgement.

I will run:

```powershell
node scripts\assurance\run-onprem-site-workbook-guard.mjs
node scripts\assurance\run-external-ha-services-acceptance-guard.mjs
node scripts\assurance\run-onprem-dependencies-commissioning-guard.mjs
node scripts\assurance\run-production-promotion-preflight-guard.mjs
node scripts\assurance\run-production-acceptance-dossier-guard.mjs
```

Closure criteria:

- Every external service dependency is linked to signed evidence.
- Sentinel/demo values are gone from production values.
- Repository evidence manifests are imported into the approved immutable store.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-target-packet-path-vpn-firewall-and-windows-client-evidence"></a>
#### Target Packet Path, VPN, Firewall, and Windows Client Evidence

Related tracker rows:

- `ST-PROD-005`
- `ST-PROD-006`
- `ST-PROD-009`

Arrange:

- Commissioned Linux gateways and firewall enforcement points with access for evidence collection.
- Windows target clients with approved installer, TPM/RA evidence, WFP/DNS evidence, and signed package evidence.
- Packet capture points on client, gateway, firewall, DNS relay, and protected backend sides.
- Test windows for gateway drain/disable, firewall tuple removal, revocation, DNS failure, app switching, no-bypass, and failover scenarios.

I will run:

```powershell
node scripts\assurance\run-linux-dataplane-commissioning-guard.mjs
node scripts\assurance\run-target-packet-path-acceptance-guard.mjs
node scripts\assurance\run-vpn-ha-traffic-acceptance-guard.mjs
node scripts\assurance\run-firewall-production-config-guard.mjs
node scripts\assurance\run-gateway-production-config-guard.mjs
node scripts\windows\run-windows-client-release-acceptance-guard.mjs
node scripts\windows\run-windows-client-production-promotion-guard.mjs
node scripts\windows\run-windows-client-bypass-acceptance-guard.mjs
node scripts\windows\run-windows-client-app-guard-dns-acceptance-guard.mjs
node scripts\windows\run-windows-client-installer-enrollment-acceptance-guard.mjs
node scripts\windows\run-windows-client-commissioning-guard.mjs
```

Closure criteria:

- Live packet path proves only signed tunnel-source to protected VIP/DNS tuples pass.
- Direct LAN/backend/IP bypass is denied.
- Revocation removes sessions and firewall tuples.
- Gateway failover evidence matches the accepted HA mode.
- Windows service, installer, WFP, protected DNS, TPM/RA, and uninstall behavior pass target evidence checks.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-pq-and-key-lifecycle"></a>
#### PQ and Key Lifecycle

Related tracker row:

- `ST-PROD-007`

Arrange:

- Approved ML-DSA/ML-KEM provider package or signed exception.
- Key ceremony, custody, rotation, restore, revocation, downgrade rejection, and interoperability evidence.
- RFC 9370 tunnel evidence where required by the approved profile.

I will run:

```powershell
node scripts\assurance\run-entropy-key-rotation-acceptance-guard.mjs
node scripts\assurance\run-security-assurance-acceptance-guard.mjs
node scripts\assurance\sign-verified-pqc-capability-evidence.mjs
```

Closure criteria:

- The release claims only the PQ/hybrid profile that has commissioned evidence.
- Key lifecycle material is signed, retained, and recoverable through the accepted process.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-support-assistant-production-acceptance"></a>
#### Support Assistant Production Acceptance

Related tracker row:

- `ST-PROD-010`

Arrange:

- Approved governed deployment decision for deterministic-only mode or the approved model/runtime.
- Language, safety, isolation, DLP, support-bundle redaction, capacity, HA, logging, and access-control evidence.
- Named support owner, escalation path, and break-glass procedure.

I will run:

```powershell
npm --prefix support-assistant test
npm --prefix support-assistant run build
node scripts\assurance\run-security-assurance-acceptance-guard.mjs
```

Closure criteria:

- The assistant cannot emit secrets or unredacted support bundles.
- The deployed mode matches the signed governance decision.
- Support evidence is retained in the approved immutable evidence store.

<a id="ref-operations-51-production-blocker-handoff-and-closure-plan-ready-to-continue-checklist"></a>
### Ready-To-Continue Checklist

Give me one of these signals when ready:

- `TEST_DATABASE_URL is set locally; run PostgreSQL integration and capacity.`
- `History rewrite approved; purge the runtime path from Git history.`
- `Site evidence is staged at <path>; run site/external HA guards.`
- `Target evidence is staged at <path>; run packet/VPN/firewall/Windows guards.`
- `Production dossier evidence is staged at <path>; assemble and verify final dossier.`

Each staged path should contain non-secret evidence files and hashes. Secret values stay in environment variables, vaults, HSMs, or the commissioned service itself.

At any point, ask me to run the release blocker gate:

```powershell
node scripts\assurance\run-production-readiness-blocker-gate.mjs
```

It is expected to fail until every production tracker row is accepted, runtime
secret history remediation is closed, and saved PostgreSQL integration/capacity
evidence exists outside the source tree.


<!-- reference-chapter:ref-trackers-secure-transmission-production-tracker -->
<a id="ref-trackers-secure-transmission-production-tracker"></a>

## secureTransmission Production Tracker

> Historical source record; not reverified on 21 September 2026.


Machine-authoritative source: `trackers/secure-transmission-production-tracker.json`.

Allowed statuses: `NOT_STARTED`, `IN_PROGRESS`, `BLOCKED_EXTERNAL`, `DEV_VERIFIED`, `QA_VERIFIED`, `SITE_VERIFIED`, `ACCEPTED`.

| ID | Clause | Component | Owner | Dependency | Status | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| ST-PROD-001 | SOW Rev1/Appx baseline | Compliance matrix and implementation authority | purchaser contracting/security authority | signed RFI closure for precedence, PQ activation, gateway/proxy count, trusted time, logging HA, RPO/RTO, retention, warranty and SLA | BLOCKED_EXTERNAL | Docs/STATUS.md#ref-operations-31-production-software-plan-implementation;Docs/STATUS.md#external-blocker-register |
| ST-PROD-002 | BOQ D.1-D.6 | T-30 survey workbook | secureTransmission | site visit and signed readiness answers | DEV_VERIFIED | Docs/OPERATIONS.md#ref-operations-32-t30-site-survey-readiness-workbook |
| ST-PROD-003 | Appendix II-b.38-55 | HexShield integration contract | shared | HexShield release and evidence | DEV_VERIFIED | Docs/OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack;Docs/OPERATIONS.md#ref-operations-34-external-team-requirements-and-acceptance |
| ST-PROD-004 | DNS/registry boundary | HexDNS integration contract | shared | HexDNS release and evidence | DEV_VERIFIED | Docs/OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack;Docs/OPERATIONS.md#ref-operations-34-external-team-requirements-and-acceptance |
| ST-PROD-005 | Appendix II-b.1-16 | strongSwan IKEv2/IPsec broker/gateway production acceptance | secureTransmission | approved governed strongSwan product/profile and commissioned XFRM packet-path, capacity, failover, revocation, no-bypass and soak evidence | NOT_STARTED | Docs/STATUS.md#ref-demo-29-vpn-firewall-implementation-status;Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;Docs/ARCHITECTURE.md#ref-architecture-40-strongswan-ipsec-architecture-brief;governance/no-open-source-production-disposition.json#TUNNEL-001;governance/no-open-source-production-disposition.json#OSS-001 |
| ST-PROD-006 | Appendix II-b.17-37 | Firewall PEP signed policy and drift production acceptance | secureTransmission | approved governed firewall stack and commissioned nftables/conntrack and Windows WFP enforcement, drift, removal, no-bypass and failure evidence | NOT_STARTED | Docs/STATUS.md#ref-demo-29-vpn-firewall-implementation-status;Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;governance/no-open-source-production-disposition.json#OSS-001 |
| ST-PROD-007 | SOW PQ profile | SignedEnvelopeV2 and post-quantum provider production acceptance | secureTransmission | approved governed ML-DSA/ML-KEM provider and commissioned key ceremony, rotation/restore, interoperability and RFC 9370 tunnel evidence | NOT_STARTED | Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;Docs/ARCHITECTURE.md#ref-architecture-41-layman-pqc-architecture-and-onboarding;governance/no-open-source-production-disposition.json#PQC-001 |
| ST-PROD-008 | Integration APIs | Integration adapter runtime production acceptance | secureTransmission | approved governed runtime, released compliant HexDNS/HexShield APIs, supply-chain evidence and commissioned site HA execution | NOT_STARTED | Docs/OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack;Docs/OPERATIONS.md#ref-operations-34-external-team-requirements-and-acceptance;Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;governance/no-open-source-production-disposition.json#OSS-001;governance/no-open-source-production-disposition.json#HEX-001 |
| ST-PROD-009 | Windows client | Windows service, JavaFX client and signed installer production acceptance | secureTransmission | approved governed runtime/toolchain plus signed installer, TPM/RA, IKEv2/IPsec, WFP/DNS, target-hardware and supply-chain evidence | NOT_STARTED | Docs/STATUS.md#ref-demo-29-vpn-firewall-implementation-status;Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;Docs/ARCHITECTURE.md#ref-architecture-40-strongswan-ipsec-architecture-brief;governance/no-open-source-production-disposition.json#OSS-001;governance/no-open-source-production-disposition.json#TUNNEL-001 |
| ST-PROD-010 | Support assistant | On-prem support assistant production acceptance | secureTransmission | approved governed deployment and model or deterministic-only disposition, language, capacity, HA and security evidence | NOT_STARTED | Docs/STATUS.md#ref-operations-31-production-software-plan-implementation;Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;governance/no-open-source-production-disposition.json#OSS-001 |
| ST-PROD-011 | Deployment | Kubernetes HA deployment and operations production acceptance | secureTransmission | approved governed platform BOM, signed T-30 values, offline supply-chain, HA, restore, rollback and as-built evidence | NOT_STARTED | Docs/OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide;Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;deploy/kubernetes/README.md;governance/no-open-source-production-disposition.json#OSS-001 |
| ST-PROD-012 | Repository hygiene | Evidence cleanup and guardrails | secureTransmission | approved immutable on-prem evidence-store import | DEV_VERIFIED | scripts/assurance/guard-repository-cleanliness.mjs;scripts/tests/guard-repository-cleanliness.test.mjs;scripts/assurance/guard-production-tracker-status.mjs;scripts/tests/guard-production-tracker-status.test.mjs;scripts/assurance/run-production-repository-preflight-guard.mjs;scripts/tests/run-production-repository-preflight-guard.test.mjs;scripts/assurance/generate-production-tracker-views.mjs;Docs/OPERATIONS.md#ref-operations-36-repository-evidence-governance;Docs/STATUS.md#external-blocker-register;C:\Users\labuser\Desktop\secureTransmission-evidence-store\repository-cleanup-20260727\manifest.json#sha256=E488A8A13213DAD6879DA6D17F439CB48E25C45E8DD50FAF5277B8E1AC5E1C6F;C:\Users\labuser\Desktop\secureTransmission-evidence-store\repository-cleanup-20260727\manifest-addendum-runtime.json#sha256=6240F3F5CFF828F7161C43D8FC2822DAC68930C5B8BC82E80907011A5425163D;C:\Users\labuser\Desktop\secureTransmission-evidence-store\repository-cleanup-20260727\manifest-addendum-root-proofpack-logs.json#sha256=6B2D845704D3A35CDBD07609676562FE7BA8870E6D978AD01C66A9919C601799;C:\Users\labuser\Desktop\secureTransmission-evidence-store\repository-cleanup-20260727\manifest-addendum-script-suite-20260727T123601Z.json#sha256=80318D288B623A99391B51F9630298BE43810E8B4061DC9D25094CE9D4A932B8 |
| ST-PROD-013 | Approved OSS governance and tunnel direction dated 2026-07-29 | Site governed-component approval and strongSwan production selection | purchaser contracting/licensing/security authority | signed approved governed-component list, strongSwan product/profile and PQ disposition, complete SBOM/provenance/license/support evidence and exception register | BLOCKED_EXTERNAL | Docs/STATUS.md#external-blocker-register;Docs/ARCHITECTURE.md#ref-operations-39-no-open-source-production-replatform;governance/no-open-source-production-disposition.json;scripts/assurance/guard-no-open-source-production.mjs |


<!-- reference-chapter:ref-trackers-production-readiness-audit-passes -->
<a id="ref-trackers-production-readiness-audit-passes"></a>

## Production Readiness Audit Passes

> Historical source record; not reverified on 21 September 2026.


Machine-readable companion: `trackers/production-readiness-audit-passes.json`.

<a id="ref-trackers-production-readiness-audit-passes-current-summary"></a>
### Current Summary

- `AUDIT-PASS-001`: DONE - repository source custody and local baseline gates.
- `AUDIT-PASS-002`: DONE - production guard audit for deployment, governance, offline supply chain, operations, and acceptance evidence.
- `AUDIT-PASS-003`: DONE - target/live acceptance guard audit for identity, broker edge, packet path, VPN HA, Windows client, and security assurance.
- `AUDIT-PASS-004`: DONE - assurance tooling, proof-pack, demo evidence, release assembly, and script-layout audit.
- `AUDIT-PASS-005`: DONE - operational demo, LAN inventory, Windows target evidence, and client commissioning script audit.
- `AUDIT-PASS-006`: DONE - remaining server/application tests, package metadata, and uncovered repository test surface audit.
- `AUDIT-PASS-007`: DONE - dependency, package-lock, and Node package supply-chain audit.
- `AUDIT-PASS-008`: DONE - committed runtime secret exposure, rotation, and Git history purge readiness audit.
- `AUDIT-PASS-009`: DONE - PostgreSQL-backed server integration and capacity gate accountability audit.
- `AUDIT-PASS-010`: DONE - production blocker handoff and closure-arrangement audit.
- `AUDIT-PASS-011`: DONE - operator discoverability for production blocker and PostgreSQL gates.
- `AUDIT-PASS-012`: DONE - release-readiness blocker gate and saved-evidence hard-stop audit.
- `AUDIT-PASS-013`: DONE - live evidence path boundary and PostgreSQL report custody audit.

<a id="ref-trackers-production-readiness-audit-passes-still-not-production-accepted"></a>
### Still Not Production-Accepted

- `BLOCKED_EXTERNAL`: `ST-PROD-001`, `ST-PROD-013`.
- `NOT_STARTED`: `ST-PROD-005`, `ST-PROD-006`, `ST-PROD-007`, `ST-PROD-008`, `ST-PROD-009`, `ST-PROD-010`, `ST-PROD-011`.
- `DEV_VERIFIED` but still needs site/customer acceptance: `ST-PROD-002`, `ST-PROD-003`, `ST-PROD-004`, `ST-PROD-012`.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-001---done"></a>
### AUDIT-PASS-001 - Done

Scope: Repository source custody, runtime secret hygiene, and baseline component gates.

Done:

- Removed copied generated demo runtime material from `demo-recommission-20260809-145231/runtime`.
- Added `.gitignore` coverage for future `demo-recommission-*` runtime snapshots.
- Hardened `scripts/assurance/guard-repository-cleanliness.mjs`.
- Added regression coverage in `scripts/tests/guard-repository-cleanliness.test.mjs`.
- Adjusted server Vitest timeout handling for crypto/process-heavy production security suites.
- Verified repository preflight and main local component suites.

Not done:

- Purge removed runtime secret material from Git history and any remote mirrors.
- Rotate any certificates, MFA enrollment artifacts, passwords, HMAC keys, session secrets, and tokens that were ever committed.
- Run PostgreSQL-backed server integration suites with `TEST_DATABASE_URL`.

Evidence:

- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `server npm run check`: pass with 536 non-Postgres tests passed and 25 Postgres tests skipped.
- `gateway-agent npm test`: 160 passed.
- `firewall-reconciler npm test`: 79 passed.
- `web npm test`: 93 passed.
- `support-assistant npm test`: 9 passed.
- `git diff --check`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-003---done"></a>
### AUDIT-PASS-003 - Done

Scope: Target/live acceptance guard audit for identity, broker edge, packet path, VPN HA, Windows client, and security assurance.

Done:

- Ran target/live acceptance guards for admin control plane, broker edge mTLS/CRL, production identity/PKI, entropy/key rotation, Linux data-plane commissioning, target packet-path evidence, VPN HA traffic, Windows client release/promotion/bypass/app-guard/DNS/installer/commissioning, on-prem dependencies, OpenVPN profile, LAN MVP, systemd/DAC, and security assurance.
- Ran target packet-path evidence bundle assembly, collector, and verifier tests.
- Found expected-failure guard tests that emitted timestamped runtime evidence into source-tree `test-evidence` directories.
- Patched admin control-plane, production identity/PKI, and Windows app-guard/DNS guard tests so both success and expected-failure paths write generated evidence to disposable temp paths.
- Removed generated timestamped runtime evidence artifacts from repo-local `test-evidence` directories and verified repository preflight stays clean.

Not done:

- This pass proves static/source and fixture-level acceptance guard behavior only; it does not replace live target-host packet captures, failover runs, signed site evidence, or immutable evidence-store custody.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- Production tracker rows `ST-PROD-005` through `ST-PROD-011` remain `NOT_STARTED` pending commissioned target acceptance evidence.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/run-admin-control-plane-acceptance-guard.test.mjs scripts/tests/run-broker-edge-mtls-crl-acceptance-guard.test.mjs scripts/tests/run-production-identity-pki-acceptance-guard.test.mjs scripts/tests/run-entropy-key-rotation-acceptance-guard.test.mjs`: 27 passed.
- `node --test scripts/tests/run-linux-dataplane-commissioning-guard.test.mjs scripts/tests/run-target-packet-path-acceptance-guard.test.mjs scripts/tests/run-vpn-ha-traffic-acceptance-guard.test.mjs scripts/tests/assemble-target-packet-path-evidence-bundle.test.mjs scripts/tests/verify-target-packet-path-evidence-bundle.test.mjs scripts/tests/collect-linux-target-packet-path-evidence.test.mjs`: 61 passed.
- `node --test scripts/tests/run-windows-client-release-acceptance-guard.test.mjs scripts/tests/run-windows-client-production-promotion-guard.test.mjs scripts/tests/run-windows-client-bypass-acceptance-guard.test.mjs scripts/tests/run-windows-client-app-guard-dns-acceptance-guard.test.mjs scripts/tests/run-windows-client-installer-enrollment-acceptance-guard.test.mjs scripts/tests/run-windows-client-commissioning-guard.test.mjs scripts/tests/run-windows-client-installer-scaffold-guard.test.mjs scripts/tests/generic-windows-client-release.test.mjs scripts/tests/build-windows-client-release-batch.test.mjs`: 44 passed.
- `node --test scripts/tests/run-security-assurance-acceptance-guard.test.mjs scripts/tests/run-onprem-dependencies-commissioning-guard.test.mjs scripts/tests/run-openvpn-management-profile-guard.test.mjs scripts/tests/run-lan-mvp-acceptance.test.mjs scripts/tests/run-systemd-dac-guard.test.mjs`: 28 passed.
- `node --test scripts/tests/run-admin-control-plane-acceptance-guard.test.mjs scripts/tests/run-production-identity-pki-acceptance-guard.test.mjs scripts/tests/run-windows-client-app-guard-dns-acceptance-guard.test.mjs`: 20 passed after evidence-output hygiene patches.
- No timestamped `20260830` runtime evidence files remained under `client/windows/test-evidence` or `deploy/kubernetes/test-evidence` after patched rerun.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- Tracker JSON parse check: pass.
- `git diff --check`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-007---done"></a>
### AUDIT-PASS-007 - Done

Scope: Dependency, package-lock, and Node package supply-chain audit.

Done:

- Audited production dependencies for `server`, `web`, `gateway-agent`, `firewall-reconciler`, and `support-assistant` with `npm audit` at moderate threshold.
- Audited all dependencies including dev dependencies for the same five package islands with `npm audit` at moderate threshold.
- Found `support-assistant` had no `package-lock.json`, which made `npm audit` impossible for that package island.
- Generated `support-assistant/package-lock.json` with `npm install --package-lock-only --ignore-scripts`.
- Verified package-lock sync across all five package islands with `npm ci --ignore-scripts --dry-run`.
- Added `scripts/assurance/guard-node-package-supply-chain.mjs` to reject package islands without lockfiles, public package islands, root lifecycle scripts, and lockfile metadata drift.
- Integrated the Node package supply-chain guard into production repository preflight.
- Added regression coverage for the Node package supply-chain guard and updated repository preflight tests.

Not done:

- `npm audit` results are point-in-time registry advisory checks and must be rerun during release cut.
- This pass does not provide signed SBOM, provenance attestations, offline registry mirroring, or artifact-store custody.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `npm --prefix server audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm --prefix web audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm --prefix gateway-agent audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm --prefix firewall-reconciler audit --omit=dev --audit-level=moderate`: found 0 vulnerabilities.
- `npm audit --omit=dev --audit-level=moderate` in `support-assistant` after lockfile generation: found 0 vulnerabilities.
- `npm audit --audit-level=moderate` for `server`, `web`, `gateway-agent`, `firewall-reconciler`, and `support-assistant`: found 0 vulnerabilities in each package island.
- Package island sanity check: 5 private package islands, `lockfileVersion` 3, no root lifecycle scripts.
- `npm ci --ignore-scripts --dry-run` passed in `server`, `web`, `gateway-agent`, `firewall-reconciler`, and `support-assistant`.
- `node scripts/assurance/guard-node-package-supply-chain.mjs`: pass.
- `node --test scripts/tests/guard-node-package-supply-chain.test.mjs scripts/tests/run-production-repository-preflight-guard.test.mjs`: 6 passed.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass with `node_package_supply_chain` included.
- `git diff --check`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-008---done"></a>
### AUDIT-PASS-008 - Done

Scope: Committed runtime secret exposure, rotation, and Git history purge readiness audit.

Done:

- Confirmed the current tracked tree no longer contains `demo-recommission` runtime secret-bearing paths.
- Ran a focused current-tree content scan for known committed runtime/demo secret markers and found no matches outside governed source and trackers.
- Confirmed Git history still contains removed runtime material introduced by `d7153b6966d19c40c7a80be30a1233499c4b2475` and removed by `f23c6b739d58b9b4eae36b3bd66af821b9d2b93c`.
- Inventoried 26 history-resident runtime artifacts spanning TLS material, tunnel PKI material, MFA enrollment material, gateway tokens, HMAC keys, field encryption material, database credentials, session material, and trust keyrings.
- Created `trackers/runtime-secret-exposure-remediation.json` and `trackers/runtime-secret-exposure-remediation.md` as the dedicated rotation and destructive history-purge readiness tracker.
- Verified repository cleanliness and production repository preflight still pass after adding the remediation tracker.

Not done:

- All exposed certificate, token, HMAC, database credential, session, MFA enrollment, field encryption, and trust-key material must be rotated or reissued before production use.
- Git history must be rewritten to purge `demo-recommission-20260809-145231/runtime` from `main`, `origin/main`, `origin/check-01`, tags, remote mirrors, forks, and developer clones.
- Immutable evidence-store and release-custody proof must be updated after rotation and history purge.
- This pass intentionally did not perform destructive Git history rewrite or remote-force updates.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.

Evidence:

- `git ls-files` path scan for runtime/demo secret-bearing names: no current tracked runtime secret path matches.
- Current-tree `rg` content scan for known runtime/demo secret markers: no matches.
- `git log --all -- demo-recommission-20260809-145231/runtime`: introduced by `d7153b6966d19c40c7a80be30a1233499c4b2475` and removed by `f23c6b739d58b9b4eae36b3bd66af821b9d2b93c`.
- `git rev-list --all --objects` history inventory: 26 exposed runtime artifact object paths recorded in `trackers/runtime-secret-exposure-remediation.json`.
- Tracker JSON parse check: pass.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `git diff --check`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-009---done"></a>
### AUDIT-PASS-009 - Done

Scope: PostgreSQL-backed server integration and capacity gate accountability audit.

Done:

- Inventoried the server PostgreSQL-backed test surface: six integration suites plus one explicit capacity suite.
- Confirmed `TEST_DATABASE_URL` is not set in the current environment.
- Ran `npm --prefix server run test:postgres` without `TEST_DATABASE_URL` and confirmed it exits 0 while skipping all 6 PostgreSQL files and all 24 PostgreSQL tests.
- Added `scripts/assurance/run-server-postgres-integration-gate.mjs` as a production-specific gate that fails before Vitest when `TEST_DATABASE_URL` is missing.
- The new gate requires the exact six PostgreSQL suite files, rejects skipped/failed/cancelled Vitest summaries, and never emits the database URL.
- Added `scripts/tests/run-server-postgres-integration-gate.test.mjs` coverage for the missing-URL failure, explicit capacity mode, and source-locked PostgreSQL suite selection.

Not done:

- Run `scripts/assurance/run-server-postgres-integration-gate.mjs` with `TEST_DATABASE_URL` pointed at a disposable or commissioned PostgreSQL database.
- Run `scripts/assurance/run-server-postgres-integration-gate.mjs --include-capacity` with `TEST_DATABASE_URL` and production-appropriate capacity inputs.
- The existing PowerShell capacity gate can still be used for disposable Docker-backed capacity evidence, but production evidence must use an approved immutable PostgreSQL image digest or a commissioned database.
- This pass does not provide PostgreSQL HA failover, backup/restore, PITR, TLS verify-full, RPO/RTO, live load, or site-owner acceptance evidence.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.

Evidence:

- PostgreSQL test surface: `postgres-tunnel-session`, `postgres-gateway-runtime`, `postgres-redemption-revocation`, `postgres-device-bootstrap-redemption`, `postgres-demo-onboarding`, `postgres-device-certificate-generation`, and `postgres-capacity`.
- `TEST_DATABASE_URL=not set`.
- `npm --prefix server run test:postgres` without `TEST_DATABASE_URL`: exited 0 with 6 files skipped and 24 tests skipped.
- `node scripts/assurance/run-server-postgres-integration-gate.mjs` without `TEST_DATABASE_URL`: expected fail with `database_url_present=false`.
- `node scripts/assurance/run-server-postgres-integration-gate.mjs --include-capacity` without `TEST_DATABASE_URL`: expected fail with `capacity_included=true`.
- `node --test scripts/tests/run-server-postgres-integration-gate.test.mjs`: 3 passed.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-010---done"></a>
### AUDIT-PASS-010 - Done

Scope: Production blocker handoff and closure-arrangement audit.

Done:

- Created `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` as the operator-facing closure plan for what must be arranged before the remaining blockers can be completed.
- Mapped the fast path for Git history purge and rotation, PostgreSQL integration and capacity, purchaser authority blockers, site/external service evidence, target packet-path/VPN/firewall/Windows evidence, PQ/key lifecycle, support assistant acceptance, and final dossier acceptance.
- Documented how to provide sensitive inputs safely: secrets stay in local environment variables, vaults, HSMs, or commissioned services rather than chat or issue comments.
- Added `scripts/tests/production-blocker-handoff-doc.test.mjs` to source-lock coverage of every remaining production tracker row family and the hardest closure commands.
- Verified the handoff document does not break repository cleanliness.

Not done:

- No external blocker was closed by this pass; it is an arrangement document and accountability guard.
- The runtime secret rotation/history purge from `AUDIT-PASS-008` still requires approval and external rotation proof.
- The PostgreSQL integration and capacity gates from `AUDIT-PASS-009` still require `TEST_DATABASE_URL`.
- Purchaser-owned rows `ST-PROD-001` and `ST-PROD-013` still need signed external authority evidence.
- Site and target acceptance rows `ST-PROD-002` through `ST-PROD-012` still need commissioned evidence before promotion to `SITE_VERIFIED` or `ACCEPTED`.

Evidence:

- `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` created.
- `node --test scripts/tests/production-blocker-handoff-doc.test.mjs`: 3 passed.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.
- `git diff --check`: pass with existing CRLF warnings only.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-011---done"></a>
### AUDIT-PASS-011 - Done

Scope: Operator discoverability for production blocker and PostgreSQL gates.

Done:

- Audited `scripts/assurance/README.md`, `scripts/README.md`, `README.md`, and existing script-layout tests for references to the new production blocker handoff and PostgreSQL gate.
- Found `scripts/assurance/README.md` was only a stub and did not tell operators to run the production repository preflight or the PostgreSQL integration gate.
- Found `scripts/README.md` did not link to the production blocker handoff document.
- Found `README.md` still claimed the default server test skips 15 database-gated tests even though the current database-gated surface is 25 tests when capacity is included.
- Updated `scripts/assurance/README.md` with first-check commands, PostgreSQL gate semantics, capacity mode, disposable Docker capacity helper, and secret-handling guidance.
- Updated `scripts/README.md` and `README.md` to link the blocker handoff document.
- Updated `README.md` to state the current 25 database-gated skip boundary and point production operators at the fail-closed PostgreSQL gate.
- Extended `scripts/tests/script-layout.test.mjs` to source-lock the blocker handoff link, PostgreSQL gate commands, capacity mode command, and current skip count.

Not done:

- This pass improved operator discoverability only; it did not close external evidence blockers.
- The PostgreSQL integration/capacity gates still need `TEST_DATABASE_URL`.
- The runtime secret rotation/history purge still requires approval and external rotation proof.
- Purchaser and site acceptance evidence remains outstanding for `ST-PROD-001` through `ST-PROD-013` as recorded in the production tracker.

Evidence:

- `node --test scripts/tests/script-layout.test.mjs scripts/tests/production-blocker-handoff-doc.test.mjs`: 7 passed.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-012---done"></a>
### AUDIT-PASS-012 - Done

Scope: Release-readiness blocker gate and saved-evidence hard-stop audit.

Done:

- Added `scripts/assurance/run-production-readiness-blocker-gate.mjs` as a release-level hard stop separate from the source-tree preflight.
- The blocker gate fails until all production tracker rows are `ACCEPTED`, runtime secret history remediation is closed, and saved PostgreSQL integration/capacity gate evidence is present.
- The blocker gate reports the current live state as 13 non-accepted production tracker rows, runtime secret remediation still `BLOCKS_PRODUCTION`, destructive history purge not recorded, and missing saved PostgreSQL integration/capacity evidence.
- Hardened `scripts/assurance/run-server-postgres-integration-gate.mjs` so saved evidence can be written with `--output` and no longer includes raw child stdout/stderr tails.
- Added `scripts/tests/run-production-readiness-blocker-gate.test.mjs` coverage for current fail-closed behavior, synthetic fully accepted pass behavior, rejection of PostgreSQL evidence containing raw child output tails, and source-locked blocker categories.
- Extended `scripts/tests/run-server-postgres-integration-gate.test.mjs` to verify `--output` evidence and absence of raw child output tails.
- Updated `scripts/assurance/README.md` and `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` to include the new release blocker gate.

Not done:

- The release blocker gate intentionally fails in the current environment and should continue to fail until external acceptance inputs are staged.
- The production tracker still has 13 rows not `ACCEPTED`.
- Runtime secret rotation/history purge still requires approval and rotation proof.
- Saved PostgreSQL integration/capacity evidence still needs `TEST_DATABASE_URL` and a successful `--include-capacity` run.
- This pass did not close purchaser, site, target packet-path, VPN/firewall, Windows client, PQ/key lifecycle, support assistant, immutable evidence-store, or final dossier acceptance blockers.

Evidence:

- `node --test scripts/tests/run-production-readiness-blocker-gate.test.mjs scripts/tests/run-server-postgres-integration-gate.test.mjs scripts/tests/script-layout.test.mjs scripts/tests/production-blocker-handoff-doc.test.mjs`: 15 passed.
- `node scripts/assurance/run-production-readiness-blocker-gate.mjs`: expected fail with `blocker_count=16`.
- `node scripts/assurance/guard-repository-cleanliness.mjs`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-013---done"></a>
### AUDIT-PASS-013 - Done

Scope: Live evidence path boundary and PostgreSQL report custody audit.

Done:

- Audited the release-readiness blocker gate and PostgreSQL integration gate for saved-evidence path handling.
- Found the release blocker gate defaulted missing PostgreSQL evidence to `trackers/server-postgres-integration-evidence.json`, which could encourage generated live evidence inside the source tree.
- Changed `scripts/assurance/run-production-readiness-blocker-gate.mjs` to require `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` instead of defaulting to a repo-local evidence path.
- Changed the release blocker gate to reject `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` values that point inside the repository.
- Changed `scripts/assurance/run-server-postgres-integration-gate.mjs` so `--output` paths inside the source tree fail closed before writing evidence.
- Updated `scripts/assurance/README.md`, `README.md`, and `Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan` to use an external evidence-store output path and the explicit `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` variable.
- Extended tests to verify source-tree PostgreSQL evidence paths are rejected and saved PostgreSQL evidence does not retain raw child stdout/stderr tails.

Not done:

- The release blocker gate still intentionally fails because external evidence is not staged.
- A real external evidence-store path still needs to be provided through `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` after running the PostgreSQL gate with `TEST_DATABASE_URL`.
- Runtime secret rotation/history purge and all purchaser/site/target acceptance blockers remain outstanding.

Evidence:

- `node --test scripts/tests/run-production-readiness-blocker-gate.test.mjs scripts/tests/run-server-postgres-integration-gate.test.mjs scripts/tests/script-layout.test.mjs scripts/tests/production-blocker-handoff-doc.test.mjs`: 17 passed.
- `node scripts/assurance/run-production-readiness-blocker-gate.mjs`: expected fail with `blocker_count=16` and missing `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH`.
- `node scripts/assurance/run-server-postgres-integration-gate.mjs --output=trackers/server-postgres-integration-evidence.json`: expected fail because output points inside the source tree.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-006---done"></a>
### AUDIT-PASS-006 - Done

Scope: Remaining server/application tests, package metadata, and uncovered repository test surface audit.

Done:

- Inventoried package islands and confirmed there is no root `package.json`; `server`, `gateway-agent`, `firewall-reconciler`, `web`, and `support-assistant` own their own package scripts.
- Confirmed `TEST_DATABASE_URL` is not set, so PostgreSQL-backed integration suites remain an explicit blocker rather than silently passing.
- Ran focused runtime gates for control-plane capacity, gateway policy materialization, gateway revocation latency, revoke-to-firewall policy removal, firewall tuple removal, gateway ACK rotation, firewall/gateway ACK rotation, and gateway fleet lifecycle acceptance.
- Ran server typecheck and build.
- Fixed server gateway-policy materialization gate result logic so it no longer fails on stale exact child-suite pass counts after test coverage grows.
- Re-ran the slow server gateway-policy materialization gate successfully after the fix.
- Verified no timestamped `20260831` runtime evidence files remained under repo-local evidence directories and re-ran repository preflight cleanly.

Not done:

- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- PostgreSQL capacity suite still needs `TEST_DATABASE_URL` plus `RUN_CAPACITY_TEST=1` when running the heavier capacity path.
- This pass does not replace production database HA, live production load, target packet-path evidence, or site/customer acceptance.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `TEST_DATABASE_URL=not set`.
- `node --test scripts/tests/run-server-gateway-policy-materialization-gate.test.mjs`: 2 passed after gate summary-parser fix.
- `node --test scripts/tests/run-control-plane-capacity-gate.test.mjs scripts/tests/run-gateway-revocation-latency-gate.test.mjs scripts/tests/run-revoke-to-firewall-policy-gate.test.mjs`: 8 passed.
- `node --test scripts/tests/run-firewall-tuple-removal-gate.test.mjs scripts/tests/run-gateway-ack-rotation-gate.test.mjs scripts/tests/run-firewall-gateway-ack-rotation-gate.test.mjs scripts/tests/run-gateway-fleet-lifecycle-acceptance-guard.test.mjs`: 13 passed.
- `npm --prefix server run typecheck`: pass.
- `npm --prefix server run build`: pass.
- No timestamped `20260831` runtime evidence files remained under `server/test-evidence`, `client/windows/test-evidence`, or `deploy/kubernetes/test-evidence`.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- Tracker JSON parse check: pass.
- `git diff --check`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-004---done"></a>
### AUDIT-PASS-004 - Done

Scope: Assurance tooling, proof-pack, demo evidence, release assembly, and script-layout audit.

Done:

- Ran script layout, production tracker status, repository preflight, production dossier artifact assembly, production dossier verification-suite orchestration, signature report verification/writing, local proof-pack orchestration, proof-pack summary verifier source locks, PQC capability signing, backup attestation, demo evidence manifest, and demo/runbook tooling tests.
- Confirmed retained proof-pack and demo-manifest verifier cases now skip cleanly when their archived fixtures are outside the cleaned repository.
- Verified no timestamped `20260830` runtime evidence files remained under repo-local `test-evidence` directories after the pass.
- Re-ran repository preflight cleanly after the pass.

Not done:

- Retained proof-pack and demo-manifest fixture verification must be run against the immutable evidence store for live production acceptance.
- This pass does not replace live production dossier signing by approved site principals.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/script-layout.test.mjs scripts/tests/guard-production-tracker-status.test.mjs scripts/tests/run-production-repository-preflight-guard.test.mjs scripts/tests/production-stop-condition-coverage.test.mjs`: 10 passed.
- `node --test scripts/tests/assemble-production-dossier-artifact-set.test.mjs scripts/tests/run-production-dossier-verification-suite.test.mjs scripts/tests/run-production-dossier-verification-suite-proof.test.mjs scripts/tests/verify-production-dossier-signature-reports.test.mjs scripts/tests/write-production-dossier-signature-report.test.mjs scripts/tests/write-production-dossier-signature-report-set.test.mjs`: 110 passed, 1 skipped.
- `node --test scripts/tests/run-local-proof-pack.test.mjs scripts/tests/verify-local-proof-pack-summary.test.mjs scripts/tests/verify-local-proof-pack-summary-node.test.mjs scripts/tests/sign-verified-pqc-capability-evidence.test.mjs scripts/tests/backup-attestation-v2.test.mjs`: 11 passed, 105 skipped.
- `node --test scripts/tests/verify-demo-evidence-manifest.test.mjs scripts/tests/write-demo-evidence-manifest.test.mjs scripts/tests/demo-runbook.test.mjs scripts/tests/three-pc-demo-runbook.test.mjs scripts/tests/lan-mvp-operator-runbook.test.mjs scripts/tests/demo-windows-network-contract.test.mjs`: 25 passed, 32 skipped.
- No timestamped `20260830` runtime evidence files remained under `client/windows/test-evidence` or `deploy/kubernetes/test-evidence`.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `git diff --check`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-005---done"></a>
### AUDIT-PASS-005 - Done

Scope: Operational demo, LAN inventory, Windows target evidence, and client commissioning script audit.

Done:

- Ran operational demo orchestration tests for local firewall configuration, local host preparation, demo gateway login/session binding, demo refresh, secure app setup/test, and integrated demo topology.
- Ran LAN inventory, Windows target evidence collector, demo client installer, Windows client device-control, and Windows LAN demo tests.
- Ran Windows dotnet acceptance script source-lock test.
- Verified the pass left no timestamped `20260830` runtime evidence files under repo-local `test-evidence` directories.
- Re-ran repository preflight cleanly after the pass.

Not done:

- One hydrated OneDrive TLS-reader fixture test remained skipped because the local checkout does not include hydrated generated files.
- This pass does not replace live multi-machine demo execution, target Windows host evidence collection, or customer/site acceptance.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/configure-demo-firewall.test.mjs scripts/tests/configure-local-demo-host.test.mjs scripts/tests/demo-gateway-login.test.mjs scripts/tests/demo-refresh.test.mjs scripts/tests/setup-secure-app-demo.test.mjs scripts/tests/test-secure-app-demo.test.mjs scripts/tests/integrated-demo-topology.test.mjs`: 58 passed, 1 skipped.
- `node --test scripts/tests/register-lan-inventory.test.mjs scripts/tests/collect-windows-client-target-evidence.test.mjs scripts/tests/install-secure-app-client.test.mjs scripts/tests/windows-client-device-control-plane.test.mjs scripts/tests/windows-lan-demo.test.mjs`: 30 passed.
- `node --test scripts/tests/run-windows-client-dotnet-acceptance.test.mjs`: 1 passed.
- No timestamped `20260830` runtime evidence files remained under `client/windows/test-evidence` or `deploy/kubernetes/test-evidence`.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- Tracker JSON parse check: pass.
- `git diff --check`: pass.

<a id="ref-trackers-production-readiness-audit-passes-audit-pass-002---done"></a>
### AUDIT-PASS-002 - Done

Scope: Production guard audit for deployment, governance, offline supply chain, operations, and acceptance evidence.

Done:

- Ran production-promotion, offline supply-chain, production dossier, OSS governance, operations resilience, external access, external HA services, on-prem workbook, gateway/firewall production config, Kubernetes data-plane, kubeadm HA, Helm render, integration worker, and runtime crypto contract guard suites.
- Fixed firewall production-config guard self-contained fixtures so Linux POSIX runtime path requirements are preserved while Windows audit runs resolve generated fixture files correctly.
- Fixed gateway production-config source check to tolerate CRLF line endings while still locking service-token revocation readiness withdrawal.
- Fixed Kubernetes data-plane shortcut mutation tests to inject negative fixture keys with CRLF-tolerant replacements.
- Fixed runtime crypto contract validation tests to accept CRLF line endings in YAML fixtures.
- Removed generated timestamped test-evidence JSON files from the source tree and re-ran repository preflight cleanly.

Not done:

- Production is not accepted until live on-prem/site evidence, signed purchaser approvals, and immutable evidence-store custody are complete.
- External blockers `ST-PROD-001` and `ST-PROD-013` remain outside repository control.
- Production tracker rows `ST-PROD-005` through `ST-PROD-011` remain `NOT_STARTED`.
- Production tracker rows `ST-PROD-002`, `ST-PROD-003`, `ST-PROD-004`, and `ST-PROD-012` remain `DEV_VERIFIED` and still need site/customer acceptance.
- PostgreSQL-backed server integration suites still need `TEST_DATABASE_URL`.
- Previously committed runtime/demo secrets still require rotation and Git history/remote mirror purge before production use.

Evidence:

- `node --test scripts/tests/guard-no-open-source-production.test.mjs scripts/tests/run-production-promotion-preflight-guard.test.mjs scripts/tests/run-offline-supply-chain-acceptance-guard.test.mjs scripts/tests/run-production-acceptance-dossier-guard.test.mjs`: 30 passed.
- `node --test scripts/tests/run-operations-resilience-acceptance-guard.test.mjs scripts/tests/run-external-access-contract-guard.test.mjs scripts/tests/run-external-ha-services-acceptance-guard.test.mjs scripts/tests/run-onprem-site-workbook-guard.test.mjs`: 32 passed.
- `node --test scripts/tests/run-gateway-production-config-guard.test.mjs scripts/tests/run-firewall-production-config-guard.test.mjs scripts/tests/run-kubernetes-dataplane-acceptance-guard.test.mjs scripts/tests/run-kubeadm-ha-bootstrap-guard.test.mjs`: 14 passed.
- `node --test deploy/kubernetes/validation/validate-production-guard.test.mjs deploy/kubernetes/validation/validate-ha-render.test.mjs deploy/kubernetes/validation/validate-integration-worker-render.test.mjs deploy/kubernetes/validation/validate-runtime-crypto-contract.test.mjs`: 22 passed.
- `node --test scripts/tests/write-production-dossier-live-evidence-readiness.test.mjs scripts/tests/verify-production-dossier-static-guard-evidence.test.mjs scripts/tests/verify-production-dossier-signer-policy.test.mjs scripts/tests/verify-production-dossier-artifact-custody.test.mjs`: 105 passed.
- `node --test scripts/tests/guard-repository-cleanliness.test.mjs`: 6 passed.
- `node scripts/assurance/run-production-repository-preflight-guard.mjs`: pass.
- `git diff --check`: pass.


<!-- reference-chapter:ref-trackers-runtime-secret-exposure-remediation -->
<a id="ref-trackers-runtime-secret-exposure-remediation"></a>

## Runtime Secret Exposure Remediation

> Historical source record; not reverified on 21 September 2026.


Machine-readable companion: `trackers/runtime-secret-exposure-remediation.json`.

Status: **BLOCKS_PRODUCTION**.

<a id="ref-trackers-runtime-secret-exposure-remediation-summary"></a>
### Summary

- HEAD no longer contains `demo-recommission-20260809-145231/runtime`.
- Current-tree content scan in `AUDIT-PASS-008` did not find private key, raw runtime secret, password, token, HMAC, PFX/PKCS12, or QRNG seed markers.
- Git history still contains 26 runtime artifacts from `demo-recommission-20260809-145231/runtime`.
- The material was introduced by `d7153b6966d19c40c7a80be30a1233499c4b2475` on `2026-08-09`.
- The material was removed by `f23c6b739d58b9b4eae36b3bd66af821b9d2b93c` on `2026-08-30`.
- Production remains blocked until rotation and destructive history purge are completed and verified.

<a id="ref-trackers-runtime-secret-exposure-remediation-rotate"></a>
### Rotate

- Reset demo administrator MFA enrollment and invalidate active sessions.
- Revoke and reissue gateway service tokens.
- Rotate bootstrap HMAC material and invalidate pending bootstrap/redemption artifacts.
- Rotate field encryption material; re-encrypt retained non-demo data or destroy contaminated demo stores.
- Rotate affected PostgreSQL role passwords.
- Rotate session signing/sealing material and invalidate sessions signed under the exposed value.
- Reissue TLS, tunnel, gateway-agent, gateway, application, and CA lineages; remove old trust anchors.
- Retire contaminated runtime trust key IDs and publish fresh public verifier material after a new ceremony.

<a id="ref-trackers-runtime-secret-exposure-remediation-purge"></a>
### Purge

Do not run a history rewrite casually. Required purge scope includes `main`, `origin/main`, `origin/check-01`, all tags, release archives, CI/cache/artifact mirrors, developer clones, and backup bundles.

Minimum validation after purge:

```powershell
git log --all --name-only --pretty=format: | Sort-Object -Unique | rg "(?i)(demo-recommission-.*/runtime|runtime/(secrets?|tls)|privkey\.pem|session_secret|postgres_password|field_encryption_key|device-certificate-bootstrap-hmac|gateway-agent-token|mfa-qr|\.pfx|\.p12|\.pkcs12)"
git rev-list --all --objects | rg "demo-recommission-20260809-145231/runtime/"
node scripts\assurance\run-production-repository-preflight-guard.mjs
```

Closure requires those history scans to return no exposed runtime paths, repository preflight to pass, and non-secret rotation evidence to be retained in the approved immutable evidence store.


<!-- reference-chapter:ref-changelog -->
<a id="ref-changelog"></a>

## Changelog

> Historical source record; not reverified on 21 September 2026.


<a id="ref-changelog-100---2026-07-13"></a>
### 1.0.0 - 2026-07-13

Initial executable Secure Transmission control-plane release.

<a id="ref-changelog-added"></a>
#### Added

- Authenticated administration portal and versioned Fastify REST API.
- PostgreSQL registries for applications, identities, devices, policies, changes, sessions, service tokens, signed artifacts, and audit events.
- Default-deny application policy evaluation with device certificate validity/revocation, posture, source-zone, identity/device groups, MFA strength, lifecycle, explicit deny, and bounded session TTL checks.
- Named administrator authentication with memory-hard password storage, encrypted/replay-protected TOTP, server-side sessions, CSRF/origin checks, RBAC, lockout, and rate limiting.
- Scoped, finite-lifetime gateway service tokens and replay-resistant Ed25519 configuration bundles with signed generations, bounded application windows, pinned key IDs, revision metadata, and disable tombstones.
- Keyed, append-only audit chain with verification endpoint/CLI.
- Security epochs that invalidate stale concurrent logins after credential, MFA, role, or status changes.
- Repeatable-snapshot policy decisions with the exact identity, device, application, and policy versions recorded in the audit chain.
- Finite-window, base-version-bound change execution tied to immutable external approval IDs and evidence digests; application and policy mutation plus approval consumption are atomic.
- Liveness, readiness, metrics, structured logs, migrations, and one-time bootstrap tooling.
- Static administration portal covering registry, policy, changes, artifacts, and audit workflows.
- Non-root Docker images, two API instances behind an HTTPS NGINX edge, PostgreSQL, file-mounted secrets, health checks, resource limits, and private networks.
- Offline image/release bundle, SBOM, checksums/signing, preflight, deployment, smoke, backup/restore, rollback, and redacted support tooling.
- Signed exact-file release allowlists, digest-bound build bases and loaded-image IDs, machine-validated site approval workbooks, canonical release activation, fail-closed post-start cleanup, and exact-migration-set rollback gates.
- Journaled, crash-recoverable release activation with immutable per-version environment snapshots, separately staged upgrade candidates, and canonical active-release/lock binding for every mutating operator command.
- Signed, encrypted backup recovery with exact backup/release binding, a durable private recovery gate, token-scoped validation, crash-consistent edge retirement, and exact-command restore/rollback resume workflows.
- Sanitized invalid-JSON handling, recovery-aware boot gating, runtime secret readability probes, and persistent state/output path protections that prevent writes inside signed release trees.
- Implemented-scope addendum, measurable acceptance gates, and forward deployment engineer troubleshooting manual.

<a id="ref-changelog-security-boundary"></a>
#### Security boundary

This release governs the software control plane. Campus DNS, CA/HSM/revocation, local identity/RADIUS, VPN/ZTNA/PQC tunnel, application proxy data plane, firewall/routing enforcement, SIEM/WORM archive, enterprise backup custody, and physical HA remain selected and commissioned site controls. Campus production acceptance requires their end-to-end tests and direct-IP denial.


