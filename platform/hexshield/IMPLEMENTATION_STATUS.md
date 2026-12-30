# HexShield Implementation Status

Last updated: 2026-12-23 22:22:22 IST

## Documentation verification

`DOCS-002` is `DONE_DEV_VERIFIED` for the documentation only. Product maturity
and production approval gates are unchanged. This review used `main` at
`f5ccf3f` and inspected the separate lab records at `bc0bb00`.

- [Product and deployment scope](docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md) covers the shared gateway, operator workflows, integration options, deferred SDK and pending site approvals.
- [Architecture](docs/architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md) and the [source map](docs/architecture/HEXSHIELD_CODE_STRUCTURE.md) identify the Node.js services, Envoy, management interfaces and optional snapshot provider.
- [Lab evidence](docs/overview/HEXSHIELD_MASTER_CONTEXT.md#crypto-agility-and-lab-evidence) distinguishes policy checks, software demonstrations and unverified physical QUANTERRA hardware.
- The [API contract notes](docs/api/CONTROL_PLANE_API_CONTRACTS.md#managed-application-dns) cover the managed DNS handler outside the OpenAPI list. The [production runbook](docs/runbooks/PRODUCTION_QA_READINESS.md#hexdns-candidate-status) distinguishes current and historical HexDNS pins and documents listener policy checks.

The local review covered Markdown links and anchors, file and script references,
shell syntax and JSON examples. All six README CLI examples ran successfully.
The unsafe HTTP example failed validation as expected. The focused documentation,
CLI, configuration, DNS, gateway, entropy, PQC and tracker tests passed.
The review did not deploy services, perform live DNS changes or grant QA, UAT,
hardware or production acceptance.

## Secure Transmission Provider Reconciliation

`HXV1-M2-048` is `DONE_DEV_VERIFIED` at implementation commit
`eb17ba74ac0428bc857f2df1ff91e2fbe54fc522`. HexShield now exposes a dedicated
HTTPS/mTLS plus scoped-bearer provider endpoint with durable coherent
application projection, purpose-separated Ed25519 signing, current/next key
support, protected VIP/route/certificate/backend/xDS/SDS/probe state,
positive monotonic source generation, explicit suspension/retirement and
retained tombstones. Real PostgreSQL worker and restore tests pass. The
reference V1 complete snapshot fits about 712 applications under 1 MiB; 1,000
applications exceed the cap and remain a `CONTRACT_CAPACITY_BLOCKER` pending a
versioned product/security decision. V2 is implemented but disabled pending
security approval. Production PKI/custody, live HexDNS, site HA/no-bypass,
independent QA/UAT, exact non-empty acceptance matrices, and production release
approval remain external or human gates. Current integration maturity is
`TECHNICALLY_COMPLETE_WITH_EXTERNAL_GATES`; production is not accepted.

## Current Active Slice

`HXV1-M0 - Canonical Docker-first V1 architecture and legacy cleanup` is `DONE_DEV_VERIFIED` on `main` at commit `c27811c0dcb8bae8081cc86ace71df092fec299e`. It establishes HexShield V1 as a Docker-first application-access security control plane with a supported CLI administration and diagnostic interface, separates historical CLI/toolkit material from current implementation evidence, adds current-architecture validation, and keeps live HexDNS, production custody, independent QA, UAT, and production approval as explicit external or human gates.

`HXV1-M1 - Stable live HexDNS integration` is `IN_PROGRESS` with `DEV_PARTIAL` evidence. The local sibling HexDNS repository was inspected read-only at `/Users/anuragkumar/Desktop/HexTool/hexdns`, clean branch `main`, observed HEAD `8fc0358ae09cfea9f3c552c38244f8d051613b41`, and pinned candidate commit `75d9b5998f0b2488f285f485edb8d070abe45401`. `npm run qa:hexdns:candidate-pin`, `npm run qa:hexdns:compat`, `node --test test/hexdns-live-gate.test.js`, and the retained bounded local lab `npm run qa:hexdns:full` evidence passed without printing raw ACME TXT values, tokens, Authorization headers, or private keys. This proves local HexDNS Manager/Agent/authoritative DNS-01 status and dedicated application-record observation only. Current source tests additionally prove the HexShield-owned worker path can activate HexDNS and Grafana through one shared gateway after DNS observation, backend health, gateway xDS/SDS ACK, certificate SDS ACK, and independent probe evidence (`test/gateway-deployment.test.js`). Production HexDNS execution, live full-stack activation through real step-ca/SDS/xDS/Keycloak/OPA/backend mTLS/probe, independent QA, UAT, and release approval remain external or human gates.

`HXV1-M2 - Production custody and security-provider qualification` is now `IN_PROGRESS`. `HXV1-M2-001` adds a complete key-class inventory, explicit custody-provider evaluation, the public `npm run qa:key-custody` gate, `docs/security/PRODUCTION_KEY_CUSTODY_APPROVAL.md`, `docs/runbooks/KEY_CUSTODY_QUALIFICATION.md`, and pending approval evidence at `evidence/approvals/key-custody-approval.json`. `HXV1-M2-002` closes local dev findings `HS-SEC-0013` and `HS-SEC-0014` by binding xDS/SDS ACK/NACK handling to an issued-response ledger and promoting LKG only after exact ACK. `HXV1-M2-003` closes local dev finding `HS-SEC-0008` by binding signed release attestation to full offline bundle verification, exact artifact set, unmanifested-member rejection, symlink rejection, and package `verify-signed`. `HXV1-M2-004` closes local dev finding `HS-SEC-0015` by enforcing production/stage PostgreSQL `sslmode=verify-full`, trusted root certificates, declared DB purpose, role-specific DSNs, shared API/worker/xDS/SDS policy, explicit lab plaintext opt-out, and a production role contract template. `HXV1-M2-005` closes local dev finding `HS-SEC-0017` by adding a durable worker side-effect ledger, stale-lease cancellation, duplicate-effect replay skip, certificate handler side-effect wrapping, and CP2 DNS-01 provider idempotency context propagation. `HXV1-M2-006` implemented a scoped runtime PKI mount candidate for `HS-SEC-0012` by replacing the broad reference PKI runtime mount with per-identity volumes and expanding the non-root key-custody smoke contract. `HXV1-M2-007` partially remediates `HS-SEC-0016` by keeping restore readiness fail-closed until application/xDS/SDS restore watermarks resolve, adding a narrow forward-recovery write allowance, enforcing exact checkpoint-generation state digests, and making application forward generation replay idempotent. `HXV1-M2-008` extends that `HS-SEC-0016` remediation with signed certificate, trust-bundle, and policy-bundle security-domain watermarks plus digest-bound recovery checks. `HXV1-M2-009` closes local dev finding `HS-SEC-0012` by retesting a fresh project-scoped Docker pki plus gateway stack, proving own-key access and foreign private-key denial across Envoy, backend, xDS, SDS, and probe, and fixing xDS/SDS acknowledgement compatibility for real Envoy nonce-bound ACK/NACK behavior. `HXV1-M2-010` proves the local Docker restore runtime gate for `HS-SEC-0016` against a disposable PostgreSQL container using an approved local image-reference override suitable for air-gapped labs. `HXV1-M2-021` adds `npm run qa:restore:checkpoint-custody`, binds production restore checkpoint verification to approved audit-checkpoint custody metadata, and proves fail-closed behavior for missing metadata, wrong key class, development filesystem fallback, SoftHSM fixture, and unapproved HSM references while preserving production DR/PITR and checkpoint-custody approval as external gates. `HXV1-M2-011` moves the active Envoy gateway pin from the affected 1.38.0 line to the patched Envoy 1.38.3 multi-arch digest, adds `npm run qa:envoy-advisory`, and records static negative gate, binary-version evidence, and full CP3 public-interface runtime regression for `HS-SEC-0010`. `HXV1-M2-012` adds `npm run cp3:envoy-embedded-nul-san-smoke` and proves through `npm run cp3:qa-public-interface-smoke` that the Docker reference gateway rejects a trusted backend certificate whose DNS SAN is DER-encoded as `backend.hexshield.test\0.attacker.test` with HTTP 503, then restores the original backend material and recovers to HTTP 200/backend mTLS. `HXV1-M2-022` adds `npm run qa:envoy-advisory:retest`, which aggregates the static advisory policy, focused negative tests, local no-pull image presence proof, and isolated no-network patched Envoy binary version proof while preserving embedded-NUL runtime, independent retest, QA/UAT, and production approval as separate gates. `HXV1-M2-023` parameterizes every reference Compose host-published port with loopback defaults, adds `npm run qa:compose-ports`, and verifies default plus alternate all-profile Compose renderings. `HXV1-M2-025` adds `npm run qa:compose-ports:runtime-preflight`; the retained run blocks before service startup because exact pinned Grafana, OpenTelemetry Collector, Alertmanager, and Prometheus images are missing locally, so `HS-SEC-0020` stays open for full alternate-port runtime and independent retest. `HXV1-M2-024` moves local finding `HS-SEC-0002` to `FIXED_DEV` by making fixture authentication require explicit fixture-lab opt-in, local lab deployment profile, and loopback API bind host while preserving the CP4 dashboard fixture smoke. `HXV1-M2-029` moves local finding `HS-SEC-0001` to `FIXED_DEV` by binding OIDC Authorization Code callbacks to the initiating browser transaction cookie, rejecting cross-cookie-jar and no-cookie callbacks, rejecting token/JWKS redirects, and bounding identity-provider timeout and response size. `HXV1-M2-030` moves local finding `HS-SEC-0004` to `FIXED_DEV` by requiring trusted manual DNS observer evidence before DNS_OBSERVED advancement, failing closed when no observer is configured, and denying caller/trusted evidence mismatches. `HXV1-M2-031` confirms `HS-SEC-0003` and partially remediates it by adding route/action/resource policy context, mutation role denial, authenticated mutation audit actors, and actor/action/resource-scoped idempotency. `HXV1-M2-032` extends that remediation with an executable published-operation authorization inventory, BFF authorization context and safe public access scope, application/domain/environment/site scope checks, and scoped maker/checker approval with generation/content-digest binding for production-like mutations; `HS-SEC-0003` remains `FIXING` until independent retest, QA/UAT, production identity/policy governance, and production Keycloak/OPA rollout evidence exist. `HXV1-M2-033` confirms `HS-SEC-0006` and partially remediates it by making BFF session create/revoke audit persistence fail closed, mapping audit-store failure to a safe API 503 without a session cookie, and adding append-only role/trigger guards for `audit_events` and `bff_session_events`; `HXV1-M2-034` adds redacted audit export checkpoint generation and stored-checkpoint verification through `hexshield audit`; `HS-SEC-0006` remains `FIXING` until comprehensive event coverage, bounded alert behavior, production retention/export approval, production checkpoint custody and DBA rollout, crash/restart proof, independent QA/UAT, and production approval exist. `HXV1-M2-035` partially remediates `HS-SEC-0024` by adding BFF session idle-timeout enforcement, CSRF-before-refresh ordering, idle-aware identity summary counts, migration 016 session lifecycle state, and an audited OIDC subject/user revoke-all helper; `HXV1-M2-036` extends `HS-SEC-0024` with a protected operator-only administrator API for scoped session revoke-all and public API contract coverage, and extends `HS-SEC-0006` with bounded redacted audit export API coverage. `HS-SEC-0024` remains `FIXING` until live IdP lifecycle integration, session fixation/rotation coverage, disabled-user refresh/account-state checks, browser lifecycle and direct API negatives, independent QA/UAT, and production approval exist. `HXV1-M2-026` hardens application registration backend URL validation by requiring an absolute HTTPS DNS host that exactly matches `backend_identity`, rejects credentials, IP literals, query strings, fragments, non-root paths, and unapproved ports, and normalizes accepted URLs before idempotency hashing/persistence. `HXV1-M2-027` implements rendered Compose role-network segmentation for `HS-SEC-0019`, isolates DB, PKI, ingress, backend, control, and observability paths, limits the backend bridge to Envoy plus the protected backend, moves xDS EDS to backend IP `172.31.1.82`, and adds `npm run qa:compose-networks`. `HXV1-M2-028` adds `npm run qa:compose-networks:runtime` and retained evidence at `evidence/execution/HXV1-M2-028-compose-network-runtime-reachability.json`; the local Docker pki/gateway/control/backend runtime matrix passed with required API/worker/xDS/SDS/probe flows, Envoy-to-backend mTLS, backend service-name denials, backend-IP denials to `172.31.1.82`, and project-scoped cleanup. Observability-profile runtime reachability, independent retest, QA/UAT, and production topology approval remain pending, so `HS-SEC-0019` stays `FIXING`. `HXV1-M2-013` removes the reference step-ca host publication and adds `npm run qa:step-ca-advisory` as a containment gate for `HS-SEC-0026`. `HXV1-M2-017` adds an approved local `hexshield/step-ca:0.30.2-go1.26.2-s17c` rebuild path, rebuilds both `step-ca` and `step` from pinned upstream modules with Go 1.26.2, adds `npm run qa:step-ca-advisory:runtime`, proves the built image metadata, and passes CP2 issuance plus restart replay on the rebuilt image. `HXV1-M2-018` removes the unused affected `step-kms-plugin` runtime-base binary after the first scanner rescan rematched GO-2026-4870/CVE-2026-32283, adds `npm run qa:step-ca-image:rescan`, and proves the final image has zero KeyUpdate advisory rematches in pinned Syft/Trivy/Grype evidence. `HXV1-M2-019` adds `npm run qa:step-ca-renewal:runtime`, fixes the SDS renewed-certificate null-body and PEM-chain serial path, and proves rebuilt-image issuance plus renewed SDS served-serial rotation with invalid-renewed-material NACK retention. `HXV1-M2-020` adds `npm run qa:step-ca-keyupdate` and proves the pinned local Go 1.26.2 upstream `crypto/tls` multiple-KeyUpdate regression plus final step-ca/step binary metadata; `HS-SEC-0026` still does not close because independent retest, QA/UAT, and production approval remain pending. `HXV1-M2-014` hides the global npm tree in every rendered Node service with noexec tmpfs and adds `npm run qa:node-runtime-tooling` as a containment gate for `HS-SEC-0029`. `HXV1-M2-015` moves every reference Node service to `hexshield/node-runtime:0.17.2-s17c`, built from the approved digest-pinned Node base with npm/npx/yarn/pnpm/corepack removed, adds `npm run qa:node-runtime-tooling:runtime`, proves package-manager unavailability for all 11 rendered Node service runtime probes, and passes CP2/CP3 runtime smokes; HXV1-M2-016 adds pinned Syft/Trivy/Grype image rescan and moves `HS-SEC-0029` to `FIXED_DEV` without claiming independent retest, QA_FULL, UAT, or production approval. `HS-SEC-0010` remains `FIXING` until independent retest, QA_FULL, UAT, and production approval gates pass. `HS-SEC-0016` remains open for production DR/PITR, production checkpoint custody approval, production certificate/trust/policy restore drills, independent QA, and UAT. `HS-SEC-0020` remains `FIXING` until missing exact images are imported or built, full alternate-port runtime passes, and independent retest passes. `HS-SEC-0026` remains `FIXING` until independent QA/UAT and production approval exist. The local software gate is developer-verifiable, but the M2 macro exit is not passed because production provider runtime approval is absent and remaining open P1 security findings remain under SEC-M2/SEC-M3 handling.

Latest HXV1-M2 security remediation status: `HXV1-M2-037` confirms and partially remediates `HS-SEC-0007` with bounded alert webhook body, timeout, batch, retained-history, stable malformed-input errors, and optional token-reference authentication. `HXV1-M2-039` extends `HS-SEC-0007` remediation with probe run-once single-flight/deadline controls and xDS JSON media, size, timeout, and malformed-input bounds. `HXV1-M2-040` extends `HS-SEC-0007` remediation with stable fail-closed BFF malformed cookie, role payload, stored role, and handler-side malformed route behavior. `HXV1-M2-041` extends `HS-SEC-0018` remediation with validated SDS generation manifests and persistence-failure rollback. `HXV1-M2-042` moves `HS-SEC-0021` to `FIXING` by adding a bounded HTTPS/mTLS external OPA decision client with local allow, deny, undefined, malformed, oversize, timeout, and outage regressions. `HXV1-M2-038` confirms and partially remediates `HS-SEC-0018` with SDS certificate/key/trust material validation before state promotion and PKI issued-material validation before live artifact publication. `HXV1-M2-043` adds SDS gateway serverAuth EKU validation and optional configured trust-chain validation. `HXV1-M2-044` adds optional required-owner UID validation and safe owner-policy digest manifest metadata before SDS promotion. `HXV1-M2-045` adds PKI request/trust atomic file writes, live runtime artifact staging, and pre-promotion failure preservation proof. `HXV1-M2-046` adds login-time account/device/workload posture checks before BFF cookie minting for fixture-login and OIDC-callback paths. `HXV1-M2-047` adds redacted `identity.session_creation_rejected` audit persistence and fail-closed audit-store outage handling for rejected session creation. These slices are `DEV_FULL` local developer evidence only. `HS-SEC-0007` is `FIXED_DEV` for local developer evidence and remains pending independent QA/UAT and production approval. `HS-SEC-0018` remains `FIXING` for concurrent reader old-or-new set proof, crash proof after first final-path rename or a stronger generation-pointer design, production custody-provider validation, independent QA/UAT, and production approval. `HS-SEC-0021` remains `FIXING` for production OPA topology, trust, HA/failover, signing custody, owner approval, independent QA/UAT, and production approval. `HS-SEC-0006` remains `FIXING` for comprehensive production event coverage, production retention/export and checkpoint custody approval, crash/restart proof, independent QA/UAT, and production approval. `HS-SEC-0024` remains `FIXING` for live IdP lifecycle integration, production account/device/workload provider evidence, browser lifecycle/direct API negative QA, independent QA/UAT, and production approval.

`HXV1-M3 - Independent black-box QA, UAT readiness, and smooth user experience` is now `IN_PROGRESS_WITH_EXTERNAL_GATES`. `HXV1-M3-001` adds `docs/uat/HEXSHIELD_V1_UAT_PLAN.md`, `docs/uat/HEXSHIELD_V1_UAT_SCRIPT.md`, `docs/uat/HEXSHIELD_V1_ACCEPTANCE_MATRIX.md`, `evidence/approvals/uat-signoff.json`, `npm run qa:uat:readiness`, and focused test coverage. `HXV1-M3-002` adds `npm run qa:m3:isolated-public`, which requires clean committed source by default, records a transient source archive hash, runs public command surfaces, retains separate QA evidence under `evidence/execution/HXV1-M3-002-isolated-public-qa.json`, and passed with classification `DONE_AUTOMATED_QA` at commit `d17e50c63056944a6ecccc3f0c58204ce8157cc1`. The M3 package is automated-QA ready, but independent human QA, UAT signoff, live HexDNS, production custody, production release signing, and production readiness remain pending external or human gates.

`HXV1-M4 - Production topology, performance, supply chain, and release candidate` is now `IN_PROGRESS_WITH_EXTERNAL_GATES`. `HXV1-M4-001` adds `docs/performance/HEXSHIELD_V1_CAPACITY_AND_LIMITS.md`, `docs/release/HEXSHIELD_V1_RELEASE_READINESS.md`, `docs/release/HEXSHIELD_V1_GO_NO_GO.md`, `evidence/performance/release-candidate-summary.json`, `evidence/release/release-candidate.json`, pending approval artifacts for performance/security/QA/UAT/operations/custody/release signoff, `npm run qa:m4:release-readiness`, and focused test coverage. `HXV1-M4-002` adds `npm run qa:m4:rc-technical` and retained local evidence at `evidence/execution/HXV1-M4-002-local-rc-technical-gate.json`; release-readiness, supply-chain, current-commit local API/dashboard/worker benchmarks, and CP6 release regression passed. `HXV1-M4-003` adds `npm run qa:m4:soak-retest` and retained full-duration local bounded soak evidence at `evidence/execution/HXV1-M4-003-full-duration-soak-retest.json`; the 1800-second local soak passed with 27208 requests, zero errors, p95 18.683 ms, RSS growth 8.405 percent, and threshold_result PASS. `HXV1-M4-004` adds `npm run qa:m4:release-supply-chain` and retained clean-source evidence at `evidence/execution/HXV1-M4-004-release-supply-chain.json`; local SBOM summary, license inventory, npm audit, image inventory, source provenance digest, and local lab signed-checksum verification passed while production signing/provenance approval remains pending. `HXV1-M4-005` adds `npm run qa:m4:external-scanners` and retained clean-source BLOCKED_EXTERNAL evidence at `evidence/execution/HXV1-M4-005-external-scanner-qualification.json` because Trivy, Grype, OSV Scanner, Semgrep, exact release-candidate artifacts, and scanner database freshness metadata are unavailable. `HXV1-M4-006` adds `npm run qa:m4:production-topology` and retained clean-source BLOCKED_EXTERNAL evidence at `evidence/execution/HXV1-M4-006-production-topology-qualification.json` because no approved production-like topology descriptor, exact release candidate, approved load shape, database-pool saturation evidence, failure/recovery evidence, sanitized evidence bundle hash, or Product/SRE approval exists. `HXV1-M4-007` adds `npm run qa:m4:release-decision` and retained clean-source BLOCKED_EXTERNAL_OR_HUMAN evidence at `evidence/execution/HXV1-M4-007-release-decision.json`; the gate reports 15 open blockers and keeps release-candidate creation disallowed. The package is developer-verified as release-readiness preparation only: no final 1.0.0 release candidate, production approval, QA_FULL, live HexDNS proof, production custody proof, production release signing/provenance approval, external scanner proof, production-topology performance proof, database-pool saturation proof, Product/SRE performance approval, or human approval is claimed.

`SEC-M2 - Adversarial attack campaigns and finding confirmation` remains pending behind the active HXV1 macro sequence. It starts from the developer-verified SEC-M1 baseline commit `561685b2113383c429be9bdc3446f305493ddd56`; Campaigns A through P must reproduce or reject the 30 initial findings, record reachability and preconditions, add safe negative regressions where permitted, and rank confirmed weaknesses before SEC-M3 remediation begins.

SEC-M1 is `DONE_DEV_VERIFIED`/`DEV_FULL`. Its security documents, evidence schema, 30 sanitized initial finding records, source/history/dependency/SBOM/image scanner summaries, official-advisory applicability notes, isolated runtime baseline, cleanup proof, tracker reconciliation, and negative evidence-validator tests are committed. Digest-pinned Semgrep, Gitleaks, TruffleHog, Trivy, Grype, OSV-Scanner, and Syft ran with recorded rule/database freshness; raw scanner output and its protected temporary workspace were removed after sanitized aggregation. The reference fixed-port collision and the successful alternate-port isolated runtime are distinguished explicitly. ZAP, testssl.sh, h2spec, and local Cosign release verification remain assigned to SEC-M2. `SEC-M3` and `SEC-M4` are `NOT_STARTED`. No scanner match is automatically confirmed, no product remediation is credited, no independent human QA/UAT is claimed, and neither `LOCAL_SECURITY_MATURE` nor production readiness is claimed.

Goal continuation at commit `b9950e3` found that phase-level remediation was implemented, but the persistent objective still lacked per-finding evidence enforcement, comparable protected-path/resource benchmarks, target-instrumented soak, and expanded restore/upgrade maturity gates. Finding-level evidence and tracker enforcement are now implemented for 20 audit findings after `REL-006` known worker-event handling and `REL-007` restore anti-replay/forward-recovery evidence. SP-M3 is developer-verified from current-commit API, dashboard, worker, and default 30-minute soak benchmarks. SP-M4 is developer-verified for local automatable regression, release integrity, failure regression, evidence readiness, Docker hardening, supply chain, browser, and restore checks; external scanners, production signing/provenance approval, live HexDNS, production custody, independent QA, UAT, and production approval remain external gates.

`SP-M1-001` through `SP-M4-001` are developer-verified remediation gates from the evidence-based maturity assessment at starting commit `1e67ce8e01024015e97a089f6952a91bb52f4917`. Focused security verification passed; disposable PostgreSQL worker concurrency/recovery verification passed; durable xDS/SDS, atomic key replacement, bounded API/OIDC inputs, cursor pagination, set-based activation state, performance indexes, operational metrics, restore anti-replay, and forward recovery are implemented. The fresh CP3 Docker aggregate passed Envoy/xDS/SDS/backend mTLS/manual DNS/signed probe/browser/outage workflows. Current-commit API, dashboard, worker, and default 30-minute soak benchmarks passed local provisional limits. The SP-M4 macro passed 334/336 repository tests with two expected environment-gated skips, lint, format, secret scan, Playwright desktop/mobile workflows, Docker hardening, supply-chain checks, and tracker validation; CP6 release regression and CP7 evidence-readiness gates also passed.

The latest coherent reliability remediation commits are `70838eb` and `269ccd0`, which add signed restore checkpoint reconciliation, restore guard fail-closed behavior, restored outbox quarantine, xDS/SDS restore watermarks, forward recovery generation, the public `npm run qa:restore:runtime` gate, deterministic xDS/SDS TLS test issuance, explicit service-worker handling for the known `application.registered` event, and a Docker backup/restore smoke fix that avoids restoring duplicate singleton guard rows.

This remediation does not claim production maturity. Product/SRE objective approval, production-topology load/database-pool saturation, external image/SAST scanners, production release signing/provenance approval, live HexDNS, production hardware custody, independent QA, UAT, and production approval remain pending or blocked externally.

`HS-M3-001 - Macro recovery operations dashboard and automated QA gate` is dev/runtime verified from a fresh Goal Mode macro run. The run started from commit `0600c2b9233fbb360a25d806a98b2d3b3e6649cd` and passed local Prometheus, Grafana, Alertmanager delivery, OpenTelemetry metrics/trace/log export, backup/restore, HA, release integrity, failure regression, release regression, CP7 automated QA, and evidence-readiness gates. Historical `HS-M4-*` HexDNS candidate evidence is superseded for current release-candidate pinning by `HXV1-M1-001` at HexDNS candidate commit `a926f673518c26b206ea1faa33234d77c5c8e81a`. The HexShield-side dedicated application-record adapter remains bound to contract version `hexdns-hexshield-application-record-v1`, disabled by default, and rejects generic record CRUD substitutes. This is not live HexDNS proof. Production operations approvals, live HexDNS endpoint/scoped credentials/safe domains/gateway target/Agent publication, production custody, independent QA, UAT, `QA_FULL`, and production readiness are not claimed.

`HS-M2-001 - Macro identity policy and certificate lifecycle gate` remains dev/runtime verified from a fresh Goal Mode macro run. The run started from commit `97b904f173fd17e4b7e576d7ef41f0306e57ee3b`, passed CP4 auth, policy, runtime policy, identity dashboard, secret reference/rotation, local OPA runtime, signed OPA bundle rollout, and local Keycloak Authorization Code runtime smokes, then passed CP5 renewal/lifecycle tests and Docker renewed-SDS served-serial plus NACK recovery. This macro gate is still developer-run local fixture/runtime evidence: production Keycloak realm/TLS/HA/governance evidence, production OPA HA/distribution rollout evidence, production key-custody approval, independent QA, UAT, `QA_FULL`, and production readiness are not claimed.

`HS-M1-001 - Macro secure application runtime gate` remains dev/runtime verified from a fresh Docker CP3 reference-path run. The run started from commit `3053f9ab78017262836479f70dff71d8b6206daa`, issued a real local certificate through step-ca plus the HexDNS DNS-01 fixture, started the Docker gateway profile, and passed `npm run cp3:qa-public-interface-smoke` across Envoy runtime, authenticated xDS, authenticated SDS, SDS rotation/NACK retention, backend mTLS DNS SAN and SPIFFE URI SAN negative paths, independent probe activation, manual DNS operator workflow, dashboard workflow/accessibility, and control-plane outage continuity. This macro gate is still developer-run local runtime evidence: `QA_FULL`, live HexDNS proof, automated HexDNS application-record deployment, Agent publication proof, production key-custody approval, independent QA, UAT, and production readiness are not claimed.

`CP7 - Automated QA and dashboard completion` remains the latest detailed technical phase. `CP7A-001` is dev-verified for a local automated QA handoff gate that aggregates dashboard fixture accessibility/workflow, CP4 auth/policy/dashboard API smokes, CP6 failure-regression, and CP6 release-regression while keeping independent QA, UAT, and live HexDNS as separate gates. `CP7B-001` is dev-verified for prepared live HexDNS QA command preflights and the operator runbook; the commands distinguish skipped, blocked, failed, and passed states and still produce no live HexDNS evidence until a real endpoint, scoped credentials, trust material, safe domain, and gateway target exist. `CP7C-001` is dev-verified for local evidence-readiness validation and stricter anti-hallucination tracker checks across feature manifests. `CP7D-001` is dev-verified for pinning the read-only HexDNS repository at commit `70abd5a612fe6d11d82cbbc686253eb5dced89ca`, adding a HexShield-side contract snapshot, machine-readable summary/diff evidence, and deterministic `TEST_FIXTURE_ONLY` DNS-01 scenarios. `CP7E-001` is dev-verified for stricter evidence/tracker validation covering manual DNS, human UAT, production custody, commit existence, referenced evidence paths, HexDNS snapshot consistency, and retired DNS product-name strings. `CP7F-001` is dev-verified for document-status and execution-state governance validation covering `CURRENT_STATE` commit/worktree consistency and stale document-status phrase rejection. `CP7G-001` is dev-verified for repinning the read-only HexDNS repository at commit `cbff86c13fddcbdec984b8e45172c1048288d17e`, adding Agent DNS-01 contract drift fixtures for `intent_recorded` and `ACME_DNS01_AGENT_REQUIRED`, and mapping those states in the HexShield DNS-01 adapter without claiming live HexDNS proof. `HS-M4-002` is dev-verified for the HexShield-side dedicated application-record adapter and sibling-repository compatibility gate. `CP6A-001` through `CP6K-001` remain dev/runtime verified for API metrics, local Prometheus scraping, local Grafana dashboard plus alert-rule provisioning, local OpenTelemetry Collector metrics/trace/log pipelines, local Alertmanager delivery, local PostgreSQL logical backup/restore, local multi-API/multi-worker runtime evidence, local release-integrity/anti-rollback evidence, local automated failure-regression evidence, and a local automated release-regression gate. `CP5A-001` through `CP5H-001` remain dev/runtime verified for renewal scheduling, worker request enqueue, renewal issuance request handling, renewed-certificate SDS bridge behavior, targeted revocation planning, activation blocking for revoked or expired certificates, trust-bundle transition gates, activation saga forward recovery, and Docker runtime renewed served-serial plus NACK recovery. CP4 automatable identity and policy work is dev-verified through `CP4L-001`; supporting commit `675cfa1` stabilizes the CP4 OIDC fixture token validity window. CP3 remains split into internal implementation, external integration, and human signoff gates: `CP3A` through `CP3F` are dev-verified, `CP3G` is blocked externally for live HexDNS DNS-01 and application-record execution evidence, and `CP3H` remains pending/blocking for independent human QA/UAT signoff. CP4 production Keycloak realm/TLS/HA/governance evidence, target secret-provider approval, production OPA HA/distribution rollout, production custody, CP6 production HA/release approval evidence, and independent QA/UAT remain pending external/human gates.

`CP7H-001 - Public API contract reconciliation and human-QA handoff` is developer-verified at commit `2e40afd`. It inventories 24 public path templates and 25 operations, reconciles source behavior with the OpenAPI contract and human-QA cards, documents internal runtime boundaries and the server-rendered dashboard handoff, adds stable error codes and manual-DNS idempotency, and passes the contract, negative, frontend-handoff, focused API, and full local test gates. This evidence is fixture/local developer evidence only; it does not prove live HexDNS, interactive browser mutations, independent QA/UAT, production custody, or production readiness.

`DOCS-001 - As-built documentation map and QA reading sequence reconciliation` is developer-verified through commit `895d50e`. It updates the maintained README, docs index, master context, development bootstrap, product context, document status index, test strategy, core runbook, implementation status, and work queue to reflect CP7H; adds `docs/api/README.md` as the QA-first API documentation map; classifies historical requirements, handoff, planning, KT, and old HexDNS compatibility material; adds folder-level current/mixed/historical/deferred classification; corrects the stale product-context CLI/toolkit-only wording; and preserves external live HexDNS, production custody, independent QA, UAT, and production-readiness gates.

`GA-004 - Documentation finalization` is developer-verified at commit `71b2967` for human-QA readiness preparation. It adds `docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md`, updates the GA readiness gate template, exposes `npm run qa:human:readiness`, and records `evidence/features/GA-004.json`. This gives QA one ordered local/API/runtime/browser/operations execution path and a redacted evidence package format. It does not provide human QA signoff, UAT, live HexDNS evidence, production custody, production approvals, or production readiness.

`GA-005 - Client and UI reflection` was developer-verified at commit `71b2967` for the earlier dashboard/frontend QA scope. The current dashboard is still server-rendered by the API service, but it now includes server-posted operator forms for application onboarding, lifecycle actions, certificate requests, and access/session operations. Browser-side JavaScript still must not call xDS, SDS, PostgreSQL, HexDNS fixture, Envoy admin, worker-control endpoints, Keycloak admin APIs, OPA admin APIs, or Docker services. It does not add a separate frontend console service or product-owner signoff.

`PROD-QA-001 - Production QA preflight gates and external readiness evidence` is developer-verified for software-side production QA preparation. It adds `docs/runbooks/PRODUCTION_QA_READINESS.md`, exposes `npm run qa:production:preflight`, records the current stable HexDNS candidate pin without live DNS mutation, includes the HXV1-M2 key-custody approval package, and keeps production key custody, production Keycloak/OPA, production operations, live HexDNS, independent QA, UAT, and production readiness as explicit external or human gates.

## Last Completed Slice

`HXV1-M0 - Canonical Docker-first V1 architecture and legacy cleanup` at commit `c27811c0dcb8bae8081cc86ace71df092fec299e`.

## Last Blocked Slice

`HXV1-M2 - Production custody and security-provider qualification` remains blocked for macro exit because approved production provider runtime evidence, security/operations approver signoff, production DR/PITR and checkpoint-custody proof for `HS-SEC-0016`, independent retest and QA/UAT/production approval evidence for `HS-SEC-0026`, and closure or accepted disposition of the remaining open P1 findings are absent.

## Current Action Mode

`IN_PROGRESS_WITH_EXTERNAL_GATES`

The control-plane baseline, CP1, CP2, CP3A through CP3F, CP4A-001 through CP4L-001 identity/policy work, CP5A-001 through CP5H-001 lifecycle work, CP6A-001 through CP6K-001 operations/release work, CP7A-001 automated QA handoff, CP7B-001 live HexDNS QA command preflight, CP7C-001 evidence-readiness validation, CP7D-001 pinned HexDNS contract fixtures, CP7E-001 tracker/evidence hardening, CP7F-001 document-status governance validation, CP7G-001 pinned Agent DNS-01 contract drift handling, CP7H-001 public API contract reconciliation, GA-004 human-QA documentation preparation, GA-005 client/UI QA reflection, HS-M4-001 read-only HexDNS candidate observation, HS-M4-002 HexDNS application-record adapter compatibility, HS-M4-003 Docker runtime/dashboard browser QA handoff, and PROD-QA-001 production-QA preflight remain dev-verified. The CP3 macro phase is not globally blocked: live HexDNS proof, Agent DNS-01 publication proof, production hardware/secret-store custody validation where required, and independent QA/UAT are isolated as external or later gates. CP4 production Keycloak realm/TLS/HA/governance evidence, target secret-provider approval, production OPA HA/distribution rollout, CP6 production HA/release approval evidence, independent QA, and UAT remain external/human gates while unblocked work proceeds.

## Current Verification Level

`DEV_FULL` for `HXV1-M0`; `HXV1-M1` is `BLOCKED_EXTERNAL` for live execution with the stable candidate pin locally verified by `npm run qa:hexdns:candidate-pin`, `npm run qa:hexdns:compat`, and `node --check scripts/qa/hexdns-candidate-pin.mjs`. `HXV1-M2-001` is locally developer-verifiable for inventory/provider gate behavior, `HXV1-M2-002` is locally developer-verified for xDS/SDS ACK-gated LKG remediation, `HXV1-M2-003` is locally developer-verified for signed offline release verification remediation, `HXV1-M2-004` is locally developer-verified for production PostgreSQL policy and role separation remediation, `HXV1-M2-005` is locally developer-verified for worker external side-effect fencing remediation, `HXV1-M2-006` is the implemented scoped runtime PKI mount candidate, `HXV1-M2-007` is `DEV_PARTIAL` for application/xDS/SDS restore readiness remediation, `HXV1-M2-008` is `DEV_PARTIAL` for certificate/trust-bundle/policy-bundle security-domain restore watermarks with local digest-bound negative regressions, `HXV1-M2-009` is `DEV_FULL` for local Docker reference-profile `HS-SEC-0012` runtime key-isolation closure, `HXV1-M2-010` is `DEV_FULL` for local Docker restore runtime proof of `HS-SEC-0016`, `HXV1-M2-021` is `DEV_FULL` for the local restore checkpoint custody fail-closed gate for `HS-SEC-0016`, `HXV1-M2-034` is `DEV_FULL` for redacted audit export checkpoint verification under `HS-SEC-0006`, `HXV1-M2-035` is `DEV_FULL` for local BFF idle-session and subject-revocation lifecycle controls under `HS-SEC-0024`, `HXV1-M2-036` is `DEV_FULL` for protected session revoke API and bounded redacted audit export API coverage under `HS-SEC-0024`/`HS-SEC-0006`, `HXV1-M2-046` is `DEV_FULL` for login-time account/device/workload posture checks before BFF cookie minting under `HS-SEC-0024`, `HXV1-M2-047` is `DEV_FULL` for rejected session creation audit persistence under `HS-SEC-0006`/`HS-SEC-0024`, `HXV1-M2-037` is `DEV_FULL` for bounded alert webhook delivery surface coverage under `HS-SEC-0007`, `HXV1-M2-038` is `DEV_FULL` for SDS certificate material validation before promotion under `HS-SEC-0018`, `HXV1-M2-039` is `DEV_FULL` for probe run-once and xDS JSON bounded request handling under `HS-SEC-0007`, `HXV1-M2-040` is `DEV_FULL` for BFF malformed cookie/role/route stable-error handling under `HS-SEC-0007`, `HXV1-M2-043` is `DEV_FULL` for SDS gateway serverAuth EKU and configured trust-chain validation under `HS-SEC-0018`, `HXV1-M2-044` is `DEV_FULL` for SDS owner UID custody validation under `HS-SEC-0018`, `HXV1-M2-045` is `DEV_FULL` for PKI runtime artifact staging and pre-promotion partial-write preservation under `HS-SEC-0018`, `HXV1-M2-011`/`HXV1-M2-012` are local remediation and original-path retest evidence for `HS-SEC-0010`, `HXV1-M2-013` is `DEV_PARTIAL` containment for `HS-SEC-0026`, `HXV1-M2-017` is `DEV_FULL` for the patched-Go step-ca rebuild and CP2 issuance/restart evidence, `HXV1-M2-018` is `DEV_FULL` for local pinned Syft/Trivy/Grype step-ca image advisory rescan with zero KeyUpdate rematches, `HXV1-M2-019` is `DEV_FULL` for rebuilt-image renewal runtime regression, `HXV1-M2-020` is `DEV_FULL` for bounded upstream Go multiple-KeyUpdate regression, `HXV1-M2-014` is static containment for `HS-SEC-0029`, `HXV1-M2-015` is `DEV_FULL` for local Docker Node runtime package-manager removal and runtime proof, and `HXV1-M2-016` is `DEV_FULL` for local pinned Syft/Trivy/Grype image rescan and package-manager advisory rematch that moves `HS-SEC-0029` to `FIXED_DEV`. The HXV1-M2 macro remains `DEV_PARTIAL`/`IN_PROGRESS` because production custody approval, production DR/PITR and production checkpoint-custody approval/drill evidence for `HS-SEC-0016`, and remaining open P1 finding closure are absent. `DEV_FULL` for `SEC-M1`; `SEC-M2` remains in progress. `NONE` for unreached SEC-M3 and SEC-M4 campaign closure. `QA_FULL` is not claimed.

`DEV_FULL` for CP0, S18A/S18B/S18C, and S19A. `QA_FULL` is not claimed.

`DEV_FULL` for CP1. `QA_FULL` is not claimed.

`DEV_FULL` for CP2 using real Docker `step-ca` with the HexDNS DNS-01 fixture. `QA_FULL` is not claimed.

`DEV_PARTIAL` for CP3 overall with `IN_PROGRESS_WITH_EXTERNAL_GATES` because external and human gates remain. `CP3A` is `DEV_FULL` for the Docker Envoy runtime/data-plane reference path. `CP3B` is `DEV_FULL` for internal xDS lifecycle controls. `CP3C` is `DEV_FULL` for internal SDS lifecycle controls. `CP3D` is `DEV_FULL`/`DONE_DEV_VERIFIED` for backend mTLS and network isolation developer-runtime evidence. `CP3E` is `DEV_FULL`/`DONE_DEV_VERIFIED` for the stronger probe contract after Docker runtime rerun. `CP3F` is `DEV_FULL`/`DONE_DEV_VERIFIED`; CP3F-001 dev-verifies the persisted-state dashboard route and technical evidence renderer, CP3F-002 dev-verifies a fixture dashboard accessibility smoke plus Playwright desktop/mobile fixture inspection, CP3F-003 dev-verifies Docker runtime dashboard accessibility smoke, CP3F-004 dev-verifies dashboard onboarding/workflow/failure-state smoke in fixture mode plus Docker runtime workflow surface, CP3F-005 dev-verifies Playwright browser fixture workflow/keyboard/responsive behavior, and CP3F-006 dev-verifies Playwright browser workflow against the Docker runtime dashboard. CP4-backed identity/policy/session/device runtime workflow implementation and independent QA remain pending. `CP3D` now has DNS_SAN runtime evidence, Docker runtime wrong expected backend DNS SAN rejection/recovery, Docker runtime expired/untrusted backend certificate rejection/recovery, Docker runtime SPIFFE_URI_SAN acceptance/wrong-URI rejection/recovery, local SPIFFE_URI_SAN policy validation, and local wrong-SAN/expired/untrusted-chain failure validation. Production SPIFFE/SPIRE issuance and production custody remain external gates. `CP3G` is `BLOCKED` for live HexDNS DNS-01 and application-record execution evidence pending external endpoint, scoped credentials, trust material, safe domain, gateway target, and Agent-publication evidence; the dedicated contract is pinned locally by HXV1-M1. `CP3H` remains `QA_PENDING`/blocked on independent human QA/UAT signoff. `QA_FULL` is not claimed.

`DEV_PARTIAL` for CP4 overall because `CP4A-001` through `CP4L-001` are `DEV_FULL`/`DONE_DEV_VERIFIED` but production Keycloak realm/TLS/HA/governance evidence, target secret-provider approval, production OPA HA/distribution rollout evidence, independent QA, and UAT remain pending. `QA_FULL` is not claimed.

`DEV_PARTIAL` for CP5 overall because `CP5A-001` through `CP5H-001` are `DEV_FULL`/`DONE_DEV_VERIFIED`, including Docker runtime served-serial verification after renewed SDS rotation and renewed-material NACK recovery, but live HexDNS, production custody, independent QA, and UAT remain pending. `QA_FULL` is not claimed.

`DEV_PARTIAL` for CP6 overall because `CP6A-001` through `CP6K-001` are `DEV_FULL`/`DONE_DEV_VERIFIED` for local metrics/observability, alert delivery, trace/log export, logical backup/restore, multi-instance runtime evidence, local release-integrity/anti-rollback evidence, local automated failure-regression evidence, and local automated release-regression evidence, but production telemetry retention, production paging/incident-response signoff, production DR/PITR, production load-balancer/database HA and failover, production release signing/provenance approval, independent QA, and UAT remain pending. `QA_FULL` is not claimed.

`DEV_PARTIAL` for CP7 overall because `CP7A-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for local automated QA handoff evidence, `CP7B-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for prepared live HexDNS QA command preflights, `CP7C-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for evidence-readiness validation, `CP7D-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for the pinned read-only HexDNS contract snapshot and versioned fixtures, `CP7E-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for extended evidence/tracker anti-hallucination validation, `CP7F-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for document-status and execution-state governance validation, `CP7G-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for the newer pinned HexDNS Agent DNS-01 contract drift, and `CP7H-001` is `DEV_FULL`/`DONE_DEV_VERIFIED` for public source/OpenAPI/Markdown/test reconciliation, but independent QA, UAT, actual live HexDNS evidence, Agent DNS-01 publication proof, production custody, and production readiness remain pending. `QA_FULL` is not claimed.

`DEV_FULL` for CP7H-001 with public source/OpenAPI/Markdown/test reconciliation, stable error and idempotency negative paths, frontend handoff validation, and full local regression. Live HexDNS, production custody, independent QA, UAT, and production readiness remain separate gates.

S17C remains `DEV_FULL`. S17D has historical L3 secure network evidence and live DNS-01 present/check/cleanup evidence, but the combined live HexDNS plus step-ca certificate E2E was not rerun in this CP2 slice.

`DEV_FULL` for GA-004/GA-005 documentation and UI/client QA-preparation gates. Human QA signoff, product-owner UI signoff, UAT, live HexDNS, production custody, and production readiness remain pending.

## QA Status

`QA_PENDING`

The CP3 public-interface handoff harness passed again on 2026-07-24 from a fresh Docker `pki` plus `gateway` stack as `HS-M1-001`, but no independent QA/UAT signer, external QA run record, or authorized acceptance artifact exists. Do not claim `QA_FULL`.

## Control Plane Phase 0 Baseline

- Repository root: `/Users/anuragkumar/Desktop/HexShield`.
- Branch: `main`.
- Starting HEAD: `9f29dcd0174e6aa7d829797f9a04f9b24972d581`.
- Upstream: `origin/main`; local branch is ahead by two commits.
- Pre-existing uncommitted files: `.DS_Store`, `docs/.DS_Store`, `examples/.DS_Store`, and `internal/.DS_Store`. These are treated as unrelated local artifacts and must not be committed by CP0.
- Current version: `0.17.2-s17c`.
- Current product classification: Docker-first application-access security control plane with a supported CLI administration and diagnostic interface. The CLI retains implemented local verification for config, policy, redaction, DNS-01 adapter contract paths, certificate diagnostics, renderers, audit, packaging, device planning, QRNG/PQC evidence, setup, doctor, and operator workflows, but it is not the complete HexShield product architecture.
- Historical CP0 target control-plane classification was DESIGN_ONLY / NOT_FOUND until implementation and runtime verification; the current V1 Docker-first control plane is documented and developer-verified above.
- Tracker authority: Markdown authoritative; CSV and JSON deterministic mirrors; XLSX historical.
- Context pack: `docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md`.
- HexDNS snapshot: `docs/integrations/HEXDNS_HANDOFF_SNAPSHOT.md`.
- Current state JSON: `evidence/execution/CURRENT_STATE.json`.
- CP0 baseline commit: `484e951`.

Pre-edit verification on 2026-07-23 passed:

- `npm test` - 164 pass, 1 expected sandbox skip, 0 fail.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run build` - passed.
- `npm run secret-scan` - passed.
- `npm run ga-readiness` - passed.
- `git diff --check` - passed.

Post-edit CP0 verification on 2026-07-23 passed:

- `npm test` - 167 pass, 1 expected sandbox skip, 0 fail.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run build` - passed.
- `npm run secret-scan` - passed.
- `npm run ga-readiness` - passed.
- `npm run tracker:validate` - passed with 91 rows.
- `git diff --check` - passed.

## Control Plane Phase 1 Foundation

- Implemented: `pg` dependency and lockfile; `.gitignore`; PostgreSQL migration; API service; worker service; application registry; generation 1; idempotency table; outbox and worker inbox; audit events; dashboard shell; initial OpenAPI contract later reconciled in CP7H; Compose definition; CP1 smoke script; Compose smoke script; control-plane tests.
- Local runtime smoke passed against project-scoped `postgres:16-alpine`: registration returned 201, idempotency replay returned 201, one application persisted, one outbox event processed, and two audit events existed.
- CP1 foundation commit: `ee47a04`.
- CP1 verification commit: `cd00525`.
- Docker Compose smoke passed: db/api/worker started, API was healthy, registration returned 201, idempotency replay returned 201, dashboard returned 200 and included `app.hexshield.test`, outbox pending was 0, outbox processed was 1, and audit events were 2.
- API/worker restart smoke passed: after restart, app persisted, fresh idempotent registration returned 201, outbox processed increased from 1 to 2, audit events increased from 2 to 4, and dashboard returned 200.
- Full local verification passed after CP1 code: `npm test` with 171 pass, 1 expected sandbox skip, 0 fail; `npm run lint`; `npm run fmt`; `npm run build`; `npm run secret-scan`; `npm run ga-readiness`; `npm run tracker:validate`; `git diff --check`.
- Cleanup: project-scoped `hexshield-cp1-db` container was stopped.
- Not complete: black-box QA signoff, UAT, production authentication, final dashboard wizard, PKI, HexDNS application DNS, xDS/SDS, Keycloak, OPA, backup/restore, and HA.

## Control Plane Phase 2 Real PKI

- Implemented: `acme-client@5.4.0`; Docker `pki` profile; official pinned `smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270`; project-local dev CA password preparation; redacted `step-ca` initialization wrapper; HexDNS DNS-01 provider under `internal/integrations/hexdns/`; Docker HexDNS DNS-01 fixture; certificate request/version/renewal inventory migration; real ACME DNS-01 issuer; API certificate request/list routes; worker certificate issuance handler; dashboard Certificate Center; CP2 smoke; CP2 focused tests; evidence manifest.
- CP2 implementation commit: `3fe8849`.
- Development CA initialization passed with no secret output after the wrapper path was added. The dev root fingerprint recorded for this run is `4f79ec21fd94313126a1a9b8c6b022fd18355b994e9fd736b1a2018300736a54`.
- Real issuance smoke passed through public API and Docker services: registered `app.hexshield.test`, requested a `gateway-server` certificate, completed ACME DNS-01 through the HexDNS fixture, received and validated a real certificate from `step-ca`, persisted one certificate request, one immutable certificate version, one renewal job, and showed `Certificate issued` in the dashboard.
- Replay and restart smoke passed: after restarting `hexshield-step-ca` and `hexshield-worker`, the same public smoke replayed idempotently with the same request and certificate IDs, one certificate version, no pending outbox, and zero fixture TXT records after cleanup.
- Negative/failure checks passed: invalid profile returned HTTP 400; HexDNS provider rejects HTTP unless explicit lab fixture mode allows it; HexDNS failure details redact sensitive TXT proof values; issuer configuration fails closed when endpoints are missing; missing certificate validation input fails closed.
- Security result: no custom CA, custom ACME server, custom TLS stack, direct PowerDNS access, direct HexDNS PostgreSQL access, or zone-file writes were added. Private-key bytes are written only to protected runtime artifact files; PostgreSQL stores metadata and key references only. Raw DNS-01 TXT values are not printed in API, dashboard, evidence, or tracker output.
- Evidence: `evidence/features/CP2-001.json`.
- At the original CP2 verification, live HexDNS Manager API black-box proof, Envoy SDS activation, certificate `ACTIVE` state, zero-downtime rotation, revocation, production CA custody, QA/e2e/manual acceptance, SBOM artifact generation, and a detailed Docker image CVE report were incomplete; Docker Scout could not provide that historical report. SEC-M1 now records a digest-pinned Syft source SBOM and independent Trivy/Grype image results separately, with official-advisory applicability review still open and no historical CP2 claim upgraded.

## Control Plane Phase 3 Gateway Runtime

- Implemented in `CP3-001`: pinned official `envoyproxy/envoy:v1.38.0@sha256:8146b97ee61a42cd216514709e4e3198af75f014974e3d9f310aef9c901fcbdf`; Docker `gateway` profile; internal test backend; static Envoy HTTP Connection Manager listener; TLS inspector; required SNI; exact `app.hexshield.test` filter chain; exact Host/:authority virtual host; no default filter chain; no wildcard route; identity-header stripping; CP2-issued certificate artifact publication to a stable runtime path; CP3 gateway smoke and focused tests.
- Implemented in `CP3-002`: backend and gateway runtime certificate issuance helper; `backend.hexshield.test` backend-server certificate; `gateway-a.hexshield.test` gateway-client certificate; backend HTTPS server requiring client certificates; Envoy upstream TLS 1.3, SNI `backend.hexshield.test`, trusted CA validation, backend DNS SAN match, and gateway client certificate presentation; safe Envoy access log response details; CP3 smoke assertions for backend mTLS authorization.
- Implemented in `CP3-003`: `hexshield-xds` Docker service; Envoy bootstrap with node ID `gateway-a` and REST xDS cluster; dynamic LDS/RDS/CDS resources for the reference application path; xDS `/state`; node-scope enforcement; ACK/NACK request handler; last-known-good fallback; xDS smoke script and focused tests.
- Implemented in `CP3-004`: application activation migration; probe-result API; activation event timeline; Docker `hexshield-probe` service; independent probe that verifies TLS to Envoy, exact SNI/Host, backend mTLS client subject `gateway-a.hexshield.test`, and identity-header sanitization; dashboard Activation Timeline and Activation Summary; `npm run cp3:probe-smoke`; focused `ACTIVE` gate tests.
- Implemented in `CP3-005`: `hexshield-sds` gRPC service; minimal maintained-protobuf descriptors for Envoy SDS `SecretDiscoveryService`; remote SDS over mTLS with SDS server identity `sds.hexshield.test` and gateway client identity `gateway-a.hexshield.test`; xDS listener `tls_certificate_sds_secret_configs`; Envoy `sds_cluster` with HTTP/2, TLS 1.3, root CA, client certificate, and SDS server DNS SAN validation; SDS state endpoint; `npm run cp3:sds-smoke`; focused SDS ACK/NACK/last-known-good tests.
- Implemented in `CP3-006`: development-profile SDS `/rotate` and `/inject-invalid` controls; gateway-server-v2 certificate artifact issuance; live served-certificate serial smoke; SDS rejected-version tracking from NACK nonce; last-known-good retention after invalid SDS response; post-failure gateway and independent probe regression.
- Implemented in `CP3-007`: Docker outage smoke `scripts/cp3/outage-smoke.mjs`; public `npm run cp3:outage-smoke`; xDS and SDS control-plane service stop through Docker Compose; xDS/SDS endpoint unavailability checks; before/after gateway TLS checks; served-certificate serial retention; exact Host/SNI negative checks; direct-backend block verification.
- Implemented in `CP3-008`: REST EDS endpoint discovery for `test_backend`; Envoy CDS now references EDS instead of embedding the backend `load_assignment`; xDS `/v3/discovery:endpoints`; endpoint ACK/NACK/last-known-good state; HXV1-M2-027 later moved the current Docker reference backend static IP to `172.31.1.82` on the backend-only subnet; EDS-backed gateway, outage, and probe regression evidence.
- Implemented in `CP3-009`: static Envoy admin loopback binding and no-host-port assertions; public `npm run cp3:admin-smoke`; Docker host port inspection for `envoy-gateway-a`; host negative probe to `127.0.0.1:9901`; gateway app port publication check for `127.0.0.1:19443`.
- Implemented in `CP3-010`: ADR-CP-022 accepts the CP3 xDS posture: independent REST LDS/RDS/CDS/EDS plus remote gRPC SDS remain the reference path, and ADS/gRPC aggregation is deferred to a later multi-gateway, HA, or control-plane scaling slice with its own runtime verification.
- Implemented in `CP3-011`: Envoy runs as Docker user `101:101`; worker-published live runtime private-key artifacts are chowned to `101:101` and remain mode `0600`; public CA trust is copied to `/var/lib/hexshield/pki/trust/root_ca.crt` with mode `0644`; Envoy-facing bootstrap and xDS validation contexts read the public runtime trust copy instead of traversing the protected step-ca volume; public `npm run cp3:nonroot-key-custody-smoke` verifies the runtime process UID/GID and file modes.
- Implemented in `CP3-012`: public `npm run cp3:qa-public-interface-smoke` aggregates the CP3 admin exposure, non-root key custody, exact gateway identity, xDS, SDS, SDS rotation/NACK retention, manual DNS onboarding, independent probe activation, and control-plane outage continuity smokes into one redacted QA handoff summary. The harness requires `HEXSHIELD_CP3_ROOT_CA`, runs outage continuity last, reports `QA_PENDING`, and keeps `qa_full_claimed` false.
- Implemented in `CP3-014`: public API manual application DNS endpoints generate the exact operator HexDNS request for the approved Envoy gateway target, set `DNS_MANUAL_ACTION_REQUIRED`, record independent authoritative observation as `DNS_OBSERVED`, reject backend/unapproved targets, expose the dashboard DNS action/verified states, and keep future HexDNS application-record automation disabled as `BLOCKED_EXTERNAL`.
- Implemented in `CP3-015`: REST xDS is served over HTTPS mTLS with xDS server identity `xds.hexshield.test` and gateway client identity `gateway-a.hexshield.test`; Envoy validates the xDS server DNS SAN and presents its gateway client certificate; unauthenticated discovery is rejected with safe 403 errors while `/state` exposes only safe request counters and peer identity.
- Implemented in `CP3-016`: SDS now delivers a versioned backend trust-bundle validation-context secret `hexshield.test/backend-trust-bundle` at version `gateway-a-trust-v1`; the secret carries the trusted CA filename reference plus backend DNS SAN matcher, Envoy ACKs it over mTLS SDS, and the backend cluster consumes it instead of a direct file-mounted validation context.
- Implemented in `CP3-017`: the dynamic Envoy listener now advertises ALPN `h2` and `http/1.1`, the HTTP Connection Manager uses automatic codec detection with explicit HTTP/2 options, public `npm run cp3:h2-authority-smoke` verifies negotiated HTTP/2 through the public gateway, exact `:authority` acceptance for `app.hexshield.test`, 404 rejection for backend/raw-IP/malicious-suffix authorities, backend mTLS authorization, and identity-header sanitization, and the aggregate CP3 handoff harness includes the check before outage continuity.
- Implemented in `CP3-018`: SDS now requires the approved gateway client certificate DNS identity `gateway-a.hexshield.test` in addition to node ID `gateway-a` before serving node-scoped secrets. SDS state exposes safe expected identity, authenticated request counters, and last authenticated identity for both the gateway certificate secret and backend trust-bundle secret; missing or wrong authenticated identities fail closed in focused tests.
- Recorded in `CP3-022`: automated HexDNS application-record integration was previously blocked because the verified HexDNS contract covered DNS-01 only. `HS-M4-002` now implements the feature-gated HexShield application-record adapter against the dedicated HexDNS contract, while live HexDNS execution evidence and production release acceptance remain external gates.
- CP3-001 implementation commit: `b7155f0`.
- CP3-002 implementation commit: `c0eba2a`.
- CP3-003 implementation commit: `7807b6b`.
- CP3-004 implementation commit: `2b06e3d`.
- CP3-005 implementation commit: `ac1c5c0`.
- CP3-006 implementation commit: `f9c037b`.
- CP3-007 implementation commit: `b267a4a`.
- CP3-008 implementation commit: `21082306a6731589cc6da1cdec410b6dcc6bc60a`.
- CP3-009 implementation commit: `f3d8f9d6c4d6925fe3bfd324625269862c12cb11`.
- CP3-010 decision commit: `1a8ad9f367fa9b60bbaf95ba579d07bd1e6313d8`.
- CP3-011 implementation commit: `c9c692863362d9a86e455bf3884cb3018f7c7fd4`.
- CP3-012 implementation commit: `a15db4b84d9309711fcfcf7e78cf39c6321f356d`.
- CP3-012 harness update commit: `03d5d4cf1d3b42aebbd2f315a7ae75df0fa5405d`.
- CP3-013 blocker evidence commit: `9f8d3a63ee12cfedb683caa62ed350b0be0e0a9b`.
- CP3-014 implementation commit: `6b0946c2cdc0ec9c8485647efe83eb96b9bb9f25`.
- CP3-014 runtime verification commit: `03d5d4cf1d3b42aebbd2f315a7ae75df0fa5405d`.
- CP3-015 implementation commit: `6853bd7a047fdd80047a90cde636af1dbfea2ada`.
- CP3-016 implementation commit: `2424eea72db6452dc398a4ad4aac9853043df0de`.
- CP3-017 implementation commit: `c55e3e33c608d7f65bc121aa68da1a79633af60c`.
- CP3-018 implementation commit: `ddc59d8c46961ef97b84f61edbb5aed0e2a8d48e`.
- CP3-019 original blocker evidence commit: `a6958d81db963628239247b9e58b4c2d1e964df2`; current CP3-019 local SPIFFE URI SAN policy validation commit: `6154918`.
- CP3-020 blocker evidence commit: `c12abd859e4628f7a4f67f9b9141f231ccf9fd08`.
- CP3-021 blocker evidence commit: `330ee042cadbeeb69a8f7e750b10cbddc2aee890`.
- CP3-022 blocker evidence commit: `ac7287164afc5b84633710e535e49baeb31f77db`.
- CP3 macro blocked status commit: `08f6443a3d7e280f8836c6fef424fa17aaa0a482`.
- HexDNS rename commit: `2de69c7`.
- Runtime smoke passed: CP2 issued a fresh `app.hexshield.test` gateway certificate; CP3 issued backend, gateway-client, xDS-server, SDS-server, and rotated gateway-server-v2 runtime certificates through the Docker PKI fixture; Envoy ran as UID/GID `101`; Envoy-required live private keys were `0600` owned by `101:101`; the public runtime trust bundle was `0644`; Envoy fetched dynamic LDS/RDS/CDS/EDS version `gateway-a-v1` over HTTPS mTLS from xDS identity `xds.hexshield.test` while authenticating as `gateway-a.hexshield.test`; unauthenticated xDS discovery returned HTTP 403; Envoy fetched SDS secret `app.hexshield.test/gateway-server` version `gateway-a-sds-v1` over mTLS as authenticated client identity `gateway-a.hexshield.test` and ACKed it; Envoy fetched SDS validation-context secret `hexshield.test/backend-trust-bundle` version `gateway-a-trust-v1` as authenticated client identity `gateway-a.hexshield.test` and ACKed it; Docker admin smoke verified the Envoy admin listener is loopback-only, port 9901 is not published, host access to `127.0.0.1:9901` is blocked, and the application gateway remains published on `127.0.0.1:19443`; SDS rotation pushed `gateway-a-sds-v2` without Envoy restart, Envoy ACKed it, and the live served serial changed; invalid SDS pushed `gateway-a-sds-bad-v1`, Envoy NACKed the rejected nonce while retaining ACK/LKG `gateway-a-sds-v2`, and the live served serial stayed on the rotated certificate; manual DNS onboarding rejected backend targets, generated `DNS_MANUAL_ACTION_REQUIRED`, rejected backend authoritative observation, accepted gateway authoritative observation as `DNS_OBSERVED`, and displayed the dashboard DNS states; stopping `hexshield-xds` and `hexshield-sds` made their state endpoints unavailable while Envoy continued serving the EDS-backed last-good data plane with the same certificate serial; Envoy served the backend only for exact SNI plus exact Host; HTTP/2 negotiated `h2` and served only exact `:authority` `app.hexshield.test`; wrong SNI and missing SNI were rejected; wrong HTTP/1 Host, wrong HTTP/2 `:authority`, raw-IP Host/authority, and malicious suffix Host/authority returned 404; untrusted identity headers were stripped; direct host access to the backend port was blocked; the backend reported an authorized mTLS client subject of `gateway-a.hexshield.test`; the embedded-NUL DNS SAN original-path retest rejected a trusted backend certificate encoded as `backend.hexshield.test\0.attacker.test` with HTTP 503 and recovered to HTTP 200 after restoring original material; independent probe remained passing before the xDS/SDS outage. CP3-012/CP3-015/CP3-016/CP3-017/CP3-018/HXV1-M2-012 reran these behaviors through `npm run cp3:qa-public-interface-smoke` and produced a single redacted developer-run QA handoff summary with `qa_full_claimed: false`.
- Independent probe smoke passed: `hexshield-probe` posted safe probe evidence to the API, the API returned 202, the application status became `ACTIVE`, the activation timeline recorded `EXTERNAL_PROBE_PASSED` and `ACTIVE`, and the dashboard showed `External verification passed` plus `Active`.
- Evidence: `evidence/features/CP3-001.json`; `evidence/features/CP3-002.json`; `evidence/features/CP3-003.json`; `evidence/features/CP3-004.json`; `evidence/features/CP3-005.json`; `evidence/features/CP3-006.json`; `evidence/features/CP3-007.json`; `evidence/features/CP3-008.json`; `evidence/features/CP3-009.json`; `evidence/features/CP3-010.json`; `evidence/features/CP3-011.json`; `evidence/features/CP3-012.json`; `evidence/features/CP3-015.json`; `evidence/features/CP3-016.json`; `evidence/features/CP3-017.json`; `evidence/features/CP3-018.json`; `evidence/features/CP3-019.json`; `evidence/features/CP3-020.json`; `evidence/features/CP3-021.json`; `evidence/features/CP3-022.json`.
- Manual DNS evidence: `evidence/features/CP3-014.json` records that manual DNS request/observation state is Docker public-runtime verified through `npm run cp3:manual-dns-smoke` and that automated HexDNS application-record integration remains `BLOCKED_EXTERNAL`.
- Blocker evidence: `evidence/features/CP3-013.json` records that independent QA signoff remains `BLOCKED_EXTERNAL` even though the CP3 public-interface handoff harness passed again.
- Blocker evidence: `evidence/features/CP3-020.json` records that production key-custody approval remains `BLOCKED_EXTERNAL` because the dev-verified Docker reference path uses protected file artifacts, not a site-approved HSM/TPM/PKCS#11/CSI/SPIRE/KMS/secret-store custody path.
- Blocker evidence: `evidence/features/CP3-021.json` records that live HexDNS DNS-01 proof remains `BLOCKED_EXTERNAL` because current live handoff files, environment configuration, and a live proof command are absent from this execution.
- Historical blocker evidence: `evidence/features/CP3-022.json` records the previous automated HexDNS application-record blocker; `evidence/features/HS-M4-002.json` records the current local adapter and contract-compatibility implementation. Live HexDNS execution evidence remains `BLOCKED_EXTERNAL`.
- Security result: no default Envoy application filter chain, no catch-all backend, no wildcard virtual host, TLS 1.3 downstream and upstream, xDS HTTPS mTLS with xDS server DNS SAN validation and gateway client identity authentication, SDS mTLS with SDS server DNS SAN validation and gateway client identity authentication, backend trust-bundle validation context delivered through versioned SDS, backend DNS SAN validation, backend client certificate authorization, no backend host port, Envoy admin port not host-published, Envoy process is non-root in the Docker reference profile, Envoy-required private keys remain owner-only `0600`, no private key committed or stored in PostgreSQL, xDS/SDS/manual-DNS state emits no sensitive material, EDS endpoint state contains no secrets, CDS no longer embeds the backend endpoint assignment, manual DNS targets only the approved Envoy gateway and never the backend, invalid SDS is NACKed while last-known-good remains served, and probe evidence stores only safe status/identity/check fields.
- Not complete: live HexDNS proof, Agent DNS-01 publication proof, production SPIFFE/SPIRE issuance and runtime Envoy URI SAN smoke, final production HSM/secret-store custody approval where required, and QA.

## S0 Project-Scoped Development Cleanup

- Implemented: `npm run dev:clean` backed by `scripts/dev/cleanup.mjs`.
- Scope: known HexShield Compose project names matching `hexshield-*`, currently `hexshield-cp1`, `hexshield-cp2`, and `hexshield-cp3` by default.
- Docker action: project-scoped `docker compose ... down --remove-orphans -v` with known HexShield development profiles only.
- Temporary artifact cleanup: only explicitly allowed files under `/tmp` or `/private/tmp` whose basename starts with `hexshield-`.
- Safety result: non-HexShield Compose project names and non-HexShield temp paths are rejected; the implementation does not use `docker system prune` or `docker volume prune`; a non-secret Compose interpolation fallback lets cleanup run when `HEXSHIELD_DB_SECRET` is absent.
- Verification passed: `node --test test/dev-clean.test.js` returned 7 pass, 0 fail.
- User flow passed: `npm run dev:clean -- --dry-run --project hexshield-cp3` emitted a redacted project-scoped cleanup plan without invoking Docker; `npm run dev:clean` completed for `hexshield-cp1`, `hexshield-cp2`, and `hexshield-cp3`.
- Implementation commit: `d471ff1e459f8663cbe95819d7add3afb50383ce`.
- Evidence: `evidence/features/ORCH-007.json`.
- QA status: `QA_PENDING`; no independent QA/UAT cleanup acceptance artifact exists.

## Blockers

- S17D L3 handoff files exist and report secure network proof `PASS`, HTTPS/mTLS Manager API URL `https://hexdns-manager.lab.internal:8443`, trust bundle present, token file present, and mTLS client cert/key paths present.
- HexShield direct Manager API, adapter, and mixed HexShield-present plus HexDNS-direct-check flows reached the HexDNS Manager API over HTTPS/mTLS from Docker network `lab_lab`; DNS-01 present, check, and cleanup passed.
- The CP2 Docker development profile now has a pinned official `step-ca` image and real issuance evidence. Historical S17D combined live HexDNS plus step-ca E2E remains pending because this run used the Docker HexDNS DNS-01 fixture, not the live HexDNS endpoint.
- S17D network readiness now uses levels L0 localhost, L1 lab non-local, L2 airgap network, L3 production secure, and L4 full E2E. `127.0.0.1` cannot claim production readiness and `host.docker.internal` can count only as L1 if it passes.
- Required remaining S17D/CP2 live integration input: safe live HexDNS DNS-01 endpoint and credentials wired to the CP2 issuer path, then rerun live DNS-01 present/check/cleanup/issue/audit flow with certificate issuance. See `/tmp/hexshield-s17d/STEP_CA_PREREQUISITES_REQUIRED.md` for the historical handoff context.
- Existing XLSX tracker is present at `trackers/hexshield_dev_verification_tracker.xlsx`, but no safe XLSX update tooling has been verified. The Markdown tracker remains human-readable source and `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.csv` is the machine-readable source.
- S18A/S18B/S18C production readiness cannot be claimed from config alone. Required manual evidence includes QRNG card driver name, `/dev/hwrng` evidence, rngd evidence, vendor health evidence, OpenSSL runtime evidence, actual TLS negotiated-group evidence, and external key-generation evidence.
- S19A does not unblock S17D and does not add `fix`, `deploy`, live certificate issuance, live DNS mutation, or automatic security config rewriting.

## S18 QRNG/PQC Plan

- S18A adds QRNG OS-HWRNG entropy config, offline evidence inspection, CLI, audit integration, examples, docs, and tests. It intentionally excludes REST QRNG, raw seeds, raw entropy, and key generation.
- S18B expands PQC TLS policy and runtime capability reporting for OpenSSL 3.5-style evidence. It intentionally excludes PQC algorithm implementation and false runtime negotiation claims.
- S18C closes redaction, secret-scan, docs, tracker/status evidence, and production-readiness verdict.

## S18 Verification Summary

- S18A/S18B/S18C implementation status: `DONE_DEV_VERIFIED`.
- Verification level: `DEV_FULL`.
- QA status: `QA_PENDING`.
- Production readiness: `PARTIALLY READY` for local config/validation/audit support only; not ready for production QRNG/PQC claims without operator evidence.
- Implemented: `hex_shield.entropy` with `mode: os-hwrng`; raw seed/entropy field rejection; `hexshield entropy inspect`; audit entropy evidence; expanded `pq_tls` modes; OpenSSL-style PQC capability reporting; strict PQC negotiated-group evidence failure; NGINX PQC group hint when explicitly configured; redaction and secret scan coverage.
- Intentionally not implemented: REST QRNG; raw seed/random byte config; `/dev/hwrng` byte reads; QRNG byte logging/storage/mixing; production private/public key generation; ML-KEM/ML-DSA/SLH-DSA algorithms; live DNS/CA/Kubernetes mutation; production PQC negotiation claims without evidence.
- Tests run and passed: focused S18 suite, full `npm test` with 159 tests, `npm run lint`, `npm run fmt`, `npm run build`, `npm run secret-scan`, `npm run ga-readiness`, `git diff --check`, `hexshield entropy --help`, `hexshield validate --config examples/config/hexshield.qrng-os-hwrng.yaml`, PQC audit-only smoke, and strict PQC missing-negotiated-group failure smoke.
- XLSX tracker was not updated because safe XLSX tooling is still not verified. Markdown, CSV, and JSON tracker files are the updated sources.

## S19 Operator CLI Verification Summary

- S19A implementation status: `DONE_DEV_VERIFIED`.
- Verification level: `DEV_FULL`.
- QA status: `QA_PENDING`.
- Implementation commit: `0e86c7d3dcd99a97e13fd7cf0523c401d2544293`.
- Implemented: `hexshield setup`, `hexshield doctor`, `hexshield check` alias, root help start-here grouping, and `hexshield render --config <path>` target autodetection from `hex_shield.metadata.render_target`.
- Intentionally not implemented: `fix`, `deploy`, live issuance, live DNS mutation, live CA calls, Kubernetes mutation, and automatic rewriting of TLS/mTLS/security settings.
- Operator smoke passed: `node cmd/hexshield/hexshield.js setup --yes --output /tmp/hexshield.yaml`; `node cmd/hexshield/hexshield.js doctor --config /tmp/hexshield.yaml`; setup overwrite refusal; generated config permission check reported mode `600`.
- Verification commands passed in the implementation run: `npm run lint`, `node --test test/cli.test.js`, `npm test`, `npm run fmt`, `npm run secret-scan`, `git diff --check`, `npm run build`, and `npm run ga-readiness`.
- Security result: setup writes paths/config only, no raw secrets/seeds/private keys/tokens, doctor performs no live DNS/CA/Kubernetes/nonlocal network probing by default, and output remains redacted.
- XLSX tracker was not updated because safe XLSX tooling is still not verified. Markdown, CSV, and JSON tracker files are the updated sources.

## Last Test Commands

S0 evidence already recorded:

- `npm run lint` - passed.
- `npm test` - passed with 6 tests.
- `npm run secret-scan` - passed.
- `npm run fmt` - passed.
- `npm run build` - passed.
- `make test` - passed.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- `node cmd/hexshield/hexshield.js --help` - passed.
- `node cmd/hexshield/hexshield.js version` - passed.
- `node cmd/hexshield/hexshield.js validate --help` - passed.
- `node cmd/hexshield/hexshield.js dns --help` - passed.
- `node cmd/hexshield/hexshield.js cert --help` - passed.
- `node cmd/hexshield/hexshield.js audit --help` - passed.

S2 verification:

- `npm run lint` - passed.
- `npm test` - passed with 27 tests.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 27 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- `node --input-type=module -e "<safe logger smoke>"` - passed and produced redacted JSON output.
- `node cmd/hexshield/hexshield.js --help` - passed and reports S2 status.
- `node cmd/hexshield/hexshield.js version` - passed and reports `0.2.0-s2`.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S3 verification:

- `npm run lint` - passed.
- `npm test` - passed with 36 tests.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 36 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- `node --input-type=module -e "<S3 operator HTTPS mTLS transport smoke>"` - passed and produced redacted diagnostics.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S4 verification:

- `npm run lint` - passed.
- `npm test` - passed with 43 tests.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 43 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- `node --input-type=module -e "<S4 mock DNS provider smoke>"` - passed and produced redacted output.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S5 verification:

- `npm run lint` - passed.
- `npm test` - passed with 51 tests.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 51 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- `node --test test/hexdns.test.js` - passed with 8 tests.
- `node --input-type=module -e "<S5 mocked HexDNS operator smoke>"` - passed and produced redacted output.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S6 verification:

- `node --test test/contract/hexdns-contract.test.js` - passed with 7 tests.
- `npm run lint` - passed.
- `npm test` - passed with 59 tests.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 59 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- Tracker JSON validation - passed with 76 unique rows and 2 S6 rows.
- Security searches for direct PowerDNS/PostgreSQL/zone-file access and unsafe transport references - passed with only expected docs/test/validation hits.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S7 verification:

- `node --test test/dns-cli.test.js` - passed with 6 tests.
- `npm run lint` - passed.
- `npm test` - passed with 65 tests.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 65 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- Tracker JSON validation - passed with 76 unique rows and 5 S7 rows.
- Security searches for direct PowerDNS/PostgreSQL/zone-file access and unsafe transport references - passed with only expected docs/test/validation hits.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S8 verification:

- `node --test test/ca.test.js` - passed with 7 tests.
- `npm run lint` - passed.
- `npm test` - passed with 72 tests.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 72 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make build` - passed.
- `make secret-scan` - passed.
- Tracker JSON validation - passed with 76 unique rows and 2 S8 rows.
- Security searches for direct PowerDNS/PostgreSQL/zone-file access, unsafe transport references, and forbidden CA issuance/network paths - passed with only expected docs/test/validation hits.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S9 verification:

- `node --test test/cert-dry-run.test.js` - passed with 6 tests.
- `node --test test/redaction.test.js` - passed with 8 tests.
- `npm test` - passed with 79 tests.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 79 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node cmd/hexshield/hexshield.js cert dry-run --config examples/config/hexshield.prod-mtls.yaml --zone prod.infra.local --fqdn signage-api.prod.infra.local --json` - passed with redacted dry-run evidence.
- Security searches for direct PowerDNS/PostgreSQL/zone-file access, live network calls, unsafe CA issuance, and raw challenge/token output paths - passed with only expected docs/test/internal redaction hits.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S10 verification:

- `node --test test/cert-material.test.js` - passed with 6 tests.
- `npm test` - passed with 85 tests.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 85 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node --input-type=module -e "<S10 operator cert inspect smoke>"` - passed with redacted key-path output and healthy renewal status.
- Security searches for direct PowerDNS/PostgreSQL/zone-file access, unsafe TLS knobs, and raw sensitive material in S10 files passed with only expected documentation statements for "does not contact" and Manager API-only rules.
- Tracker JSON validation - passed with 76 unique rows and 5 S10 rows.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S11 verification:

- `node --test test/render.test.js` - passed with 7 tests.
- `npm test` - passed with 92 tests.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 92 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node cmd/hexshield/hexshield.js render envoy --config examples/config/hexshield.prod-mtls.yaml --listen-address 0.0.0.0 --listen-port 8443 --upstream-host signage-api.internal.prod.infra.local --upstream-port 9443` - passed and generated TLS 1.3 mTLS Envoy config.
- Optional syntax validator binaries were unavailable on PATH: `envoy`, `nginx`, `haproxy`, and `stunnel`.
- Security searches for direct PowerDNS/PostgreSQL/zone-file access, raw sensitive material, unsafe TLS knobs, and verification bypasses in S11 files passed with only expected negative test assertions and documentation statements for "does not contact".
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S12 verification:

- `node --test test/native.test.js` - passed with 8 tests.
- `npm test` - passed with 100 tests.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 100 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node cmd/hexshield/hexshield.js native postgres --config examples/config/hexshield.prod-mtls.yaml --host postgres.prod.infra.local --database signage --username signage_app --json` - passed and generated PostgreSQL `sslmode=verify-full` settings without a live connection.
- Security searches for direct PowerDNS/HexDNS PostgreSQL/zone-file access, raw sensitive material, unsafe TLS knobs, and plaintext native endpoint handling in S12 files passed with only expected documentation statements and negative test assertions.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S13 verification:

- `node --test test/kubernetes-render.test.js` - passed with 6 tests.
- `npm test` - passed with 106 tests.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 106 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node cmd/hexshield/hexshield.js render kubernetes --config examples/config/hexshield.prod-mtls.yaml --namespace hexshield-system --issuer-name hexshield-step-ca --certificate-name signage-api --fqdn signage-api.prod.infra.local --dns-zone prod.infra.local --json` - passed and generated a Manager API-only cert-manager/HexDNS DNS01 design bundle with Secret references only.
- Tracker JSON validation - passed with 76 unique rows and 5 S13 rows.
- Security searches for direct PowerDNS/HexDNS PostgreSQL/zone-file access, broad DNS permissions, raw sensitive material, unsafe TLS knobs, and plaintext Manager API paths in S13 files passed with only expected documentation statements and negative test assertions.
- `git diff --check` - passed.
- `helm` was unavailable on PATH, so live Helm template/lint was not run.
- `kubectl` was present, but live cluster/client apply validation was not run because S13 is a design/template slice and cluster discovery would be out of scope.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S14 verification:

- `node --test test/packaging.test.js` - passed with 4 tests.
- `npm test` - passed with 110 tests.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 110 tests.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node cmd/hexshield/hexshield.js package create --bundle-dir <tmp> --json` - passed and generated a local offline bundle with manifest, SHA-256 checksums, minimal SBOM, docs, tests, tracker evidence, and Prometheus text metrics.
- `node cmd/hexshield/hexshield.js package verify --bundle-dir <tmp> --json` - passed without external network access.
- `node cmd/hexshield/hexshield.js package metrics --bundle-dir <tmp> --format prometheus` - passed and emitted redacted package metrics.
- Tracker JSON validation - passed with 76 unique rows and 4 S14 rows.
- Security searches for external network requirements, direct PowerDNS/HexDNS PostgreSQL/zone-file access, broad DNS permissions, raw sensitive material, unsafe TLS knobs, and plaintext production paths in S14 files passed with only expected documentation statements and negative assertions.
- `git diff --check` - passed.
- Release signing, container image mirroring, and live isolated install QA were not run and remain QA/release-engineering work.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S15 verification:

- `node --test test/audit.test.js` - passed with 5 tests and 1 sandbox skip for loopback TLS listener binding.
- `npm test` - passed with 115 tests and 1 sandbox skip.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 115 tests and 1 sandbox skip.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node cmd/hexshield/hexshield.js audit --config examples/config/hexshield.prod-mtls.yaml --json` - passed with redacted PASS evidence.
- `node cmd/hexshield/hexshield.js audit --config examples/config/hexshield.prod-unsafe-http.yaml --json` - returned non-zero with redacted critical production HTTP findings as expected.
- Generated-file audit smoke with `sslmode=disable` returned non-zero and detected `generated_sslmode_disable` as expected.
- Offline bundle audit smoke passed after creating a temporary S14 bundle.
- Tracker JSON validation - passed with 76 unique rows and 5 S15 rows.
- Security searches for direct PowerDNS/HexDNS PostgreSQL/zone-file access, broad DNS permissions, raw sensitive material, unsafe TLS knobs, and plaintext production paths in S15 files passed with only expected documentation statements, detection patterns, and negative test assertions.
- `git diff --check` - passed.
- Non-loopback runtime probing, revocation/OCSP/CRL checks, and production audit corpus QA were not run and remain QA/later-slice work.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S16 verification:

- `node --test test/device.test.js` - passed with 6 tests.
- `npm test` - passed with 122 tests, 121 passed, and 1 sandbox skip.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 122 tests, 121 passed, and 1 sandbox skip.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- `node cmd/hexshield/hexshield.js device enroll --config examples/config/hexshield.prod-mtls.yaml --device-id player-001 --fleet lobby --site hq --dns-zone prod.infra.local --json` - passed and produced an offline enrollment plan with no live CA or DNS call.
- `node cmd/hexshield/hexshield.js device revoke --device-id player-001 --fleet lobby --site hq --dns-zone prod.infra.local --reason incident-response --denylist-file /tmp/hexshield-device-smoke-denylist-s16.json --json` - passed and wrote one targeted device denylist record.
- `node cmd/hexshield/hexshield.js device check --device-id player-001 --fleet lobby --site hq --dns-zone prod.infra.local --denylist-file /tmp/hexshield-device-smoke-denylist-s16.json --json` - returned non-zero as expected because the device is denylisted.
- `node cmd/hexshield/hexshield.js device check --device-id player-002 --fleet lobby --site hq --dns-zone prod.infra.local --denylist-file /tmp/hexshield-device-smoke-denylist-s16.json --json` - passed and allowed the non-denylisted device.
- Security searches for direct PowerDNS/HexDNS PostgreSQL/zone-file access, raw sensitive material, unsafe TLS knobs, and plaintext production paths in S16 files passed with only expected documentation statements for forbidden backend access.
- `git diff --check` - passed.
- Live device key generation, CSR submission, certificate issuance, device agent install, live step-ca, and live HexDNS QA were not run and remain QA/later-slice work.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S17A verification:

- `node --test test/ga-readiness.test.js` - passed with 3 tests.
- `node --test test/ga-readiness.test.js test/cli.test.js` - passed with 8 tests.
- `node scripts/ga-readiness-check.js evidence/ga-readiness/ga-readiness.template.json` - passed with 5 required gates and no issues.
- `npm test` - passed with 125 tests, 124 passed, and 1 sandbox skip.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 125 tests, 124 passed, and 1 sandbox skip.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- Security searches for raw sensitive material in S17A files passed with no hits.
- Security searches for direct PowerDNS/HexDNS PostgreSQL/zone-file access in S17A files returned only expected documentation statements describing forbidden behavior.
- `git diff --check` - passed.
- Live threat model signoff, PRR signoff, live HexDNS plus step-ca E2E, docs QA, and UI/product review were not run and remain S17B-S17F work.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.

Current S17B verification:

- `node --test test/ga-threat-model.test.js` - passed with 3 tests.
- `node scripts/ga-readiness-check.js evidence/ga-readiness/ga-readiness.template.json` - passed with 5 required gates and no issues.
- `node cmd/hexshield/hexshield.js version` - passed and reports `0.17.1-s17b`.
- `npm test` - passed with 128 tests, 127 passed, and 1 sandbox skip.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 128 tests, 127 passed, and 1 sandbox skip.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- Security search for raw sensitive material in S17B docs/evidence/tests passed with no hits.
- Security search for direct PowerDNS/HexDNS PostgreSQL/zone-file access returned only expected docs/test/detection statements that forbid those paths.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.
- Security owner threat model signoff, production readiness review, live HexDNS plus step-ca E2E, docs QA, and UI/product review were not run and remain S17B QA or S17C-S17F work.

Current S17C verification:

- `node --test test/ga-production-readiness.test.js` - passed with 3 tests.
- `node scripts/ga-readiness-check.js evidence/ga-readiness/ga-readiness.template.json` - passed with 5 required gates and no issues.
- `node cmd/hexshield/hexshield.js version` - passed and reports `0.17.2-s17c`.
- `npm test` - passed with 131 tests, 130 passed, and 1 sandbox skip.
- `npm run lint` - passed.
- `npm run fmt` - passed.
- `npm run secret-scan` - passed.
- `npm run build` - passed.
- `make test` - passed with 131 tests, 130 passed, and 1 sandbox skip.
- `make lint` - passed.
- `make fmt` - passed.
- `make secret-scan` - passed.
- `make build` - passed.
- Security search for raw sensitive material in S17C docs/evidence/tests passed with no hits.
- Security search for direct PowerDNS/HexDNS PostgreSQL/zone-file access returned only expected docs/test/detection statements that forbid those paths.
- `git diff --check` - passed.
- Markdown lint commands were unavailable on PATH: `markdownlint`, `markdownlint-cli2`, and `mdl`.
- Product/SRE/security/release/support owner signoff, live HexDNS plus step-ca E2E, release signing, isolated install, live rollback, renewal and alerting drill, docs QA, and UI/product review were not run and remain S17C QA or S17D-S17F work.

S17D blocker preflight:

- `rg --files -g '.env*' -g '!*node_modules*' -g '!*.pem' -g '!*.key'` - no `.env*` files found.
- `node -e "<print only HEX/STEP/ACME/HEXSHIELD/DNS01 environment variable names>"` - passed and printed `NO_MATCHING_ENV_NAMES`.
- HexDNS contract files inspected and confirmed Manager API-only, dns01-scope, HTTPS/mTLS, and redaction requirements.
- No live HexDNS Manager API, step-ca, DNS-01, certificate issuance, PowerDNS, HexDNS PostgreSQL, or zone-file calls were performed.

Current S17D live-attempt verification:

- Redacted handoff JSON validation - passed; handoff READY, network handoff READY, token file exists, token not printed.
- Redacted handoff Markdown validation - passed; step-ca marked `MISSING_IN_HEXDNS_REPO`.
- Temporary lab config and DNS-01 value file created under `/tmp/hexshield-s17d`; value contents were not printed.
- Fresh L2 handoff JSON and Markdown were read with redaction; handoff status was `READY`, L2 handoff status was `PASS`, token file existed, and token contents were not printed.
- Host resolution for `hexdns-manager.lab.internal` failed, so HexShield was run from a separate Docker client attached to Docker network `lab_lab`.
- Docker client on `lab_lab` resolved `hexdns-manager.lab.internal` to `172.28.53.40`.
- `hexshield dns capabilities` against `http://hexdns-manager.lab.internal:8080` passed once from Docker network `lab_lab`.
- `hexshield dns present` against the L2 Manager API URL passed once with the TXT value supplied by value file and not printed.
- `hexshield dns check` returned `hexdns_dns01_not_propagated`; the raw expected TXT value was not printed.
- `hexshield dns cleanup` ran after the failed propagation check; the raw TXT value was not printed.
- A later L2 reachability retry to the same Manager API endpoint failed with connection refused while the Manager API container was running.
- No localhost fallback was used in this run.
- Fresh L3 handoff JSON was read with redaction; L3 production secure status was `PASS`, trust bundle existed, token file existed, client cert/key paths existed, and no private key or token contents were printed.
- `hexshield dns capabilities` against `https://hexdns-manager.lab.internal:8443` passed over HTTPS/mTLS from Docker network `lab_lab`; Node TLS used the configured trust bundle, `rejectUnauthorized=true`, and SAN `hexdns-manager.lab.internal`.
- `hexshield dns present` against the L3 Manager API URL passed with the TXT value supplied by value file and not printed.
- S17D diagnostic direct Manager API flow against the L3 Manager API URL passed capabilities, present, check, and cleanup.
- S17D diagnostic HexShield adapter flow against the L3 Manager API URL passed capabilities, present, check, and cleanup.
- Direct Manager API control flow and HexShield adapter flow used equivalent non-secret payload fields for present, check, and cleanup.
- Raw DNS-01 TXT value, token, Authorization header, and private key material were not printed.

Current S17D readiness-level verification:

- L0 localhost - failed in this workspace; developer smoke only even if it later passes.
- L1 lab non-local - failed in this workspace; `host.docker.internal` can only count as lab proof if it later passes.
- L2 airgap network - passed by fresh handoff and superseded by L3 proof.
- L3 production secure - passed; HexShield reached HexDNS Manager API over HTTPS/mTLS with trust bundle and SAN verification.
- L4 full E2E - pending/blocked; requires actual step-ca DNS-01 certificate issuance.

## Last Commit Hash

`2e40afd`

## Next Action Codex Should Take When User Says `next`

Run `docs/codex/NEXT_ORCHESTRATOR_PROMPT.md`.

Expected next state-machine action:

```text
Stop on S17D until step-ca L4 prerequisites are supplied or the owner explicitly defers S17D
```

Stop instead of implementing if:

- required control files are missing or inconsistent
- working tree contains unknown/unrelated changes
- a slice is marked `FAILED_VERIFICATION`
- security requirements are unclear
- required S17D live lab services, credentials, zone/FQDN, trust bundle, propagated DNS-01 check, step-ca prerequisites, or operator approval are unavailable

## Human Notes

- S1 commit: `ead16ede6cef19b965259c716c8fb11758578e02`.
- S2 commit: `9286a9f68a31c2610e7b7eb71aa8d170f882313f`.
- S3 commit: `7b13ab13b3ebfeeabe14f0c9c48688c3f3453f24`.
- S4 commit: `af22fdbaaa8ec7dc3d1747f0e9a851c6adb01065`.
- S5 commit: `dcb6b9fad7efe4c21362795eebcbee4ad24d3f13`.
- S2 implemented only central redaction helpers, safe error serialization, safe JSON-line logging, redaction docs, tests, and secret-scan coverage.
- S3 implemented only shared transport planning helpers, HTTPS/mTLS policy enforcement, token-file and material loading, idempotency key generation, HexShield config conversion, docs, and tests.
- S3 did not implement HexDNS Manager API endpoint calls, DNS provider interfaces, CA/ACME issuance, renderers, SDK helpers, or audit engine.
- S4 implemented only a generic DNS provider contract, DNS-01 TXT-only request validation, dns01-only capability validation, typed provider errors, an in-memory mock provider, docs, and tests.
- S4 did not implement HexDNS Manager API endpoint calls, DNS CLI commands, CA/ACME issuance, renderers, SDK helpers, or audit engine.
- S5 implemented only the HexDNS Manager API DNS-01 adapter client, adapter config validation, safe typed errors, docs, and mock tests.
- S5 did not implement live HexDNS QA/e2e, PowerDNS access, HexDNS PostgreSQL access, zone-file writes, DNS CLI commands, CA/ACME issuance, renderers, SDK helpers, or audit engine.
- S6 implemented only HexShield-side HexDNS contract fixtures, Manager API route/payload drift tests, typed error mapping tests, broad-scope rejection tests, redaction assertions, docs, and test script coverage.
- S6 did not implement live HexDNS QA/e2e, PowerDNS access, HexDNS PostgreSQL access, zone-file writes, DNS CLI commands, CA/ACME issuance, renderers, SDK helpers, or audit engine.
- S6 commit: `fd8acd11a0930726fba891b23f682be880deeb1a`.
- S7 commit: `09a2d9ac0cedf43a7426557d0711e5067a4cf894`.
- S8 commit: `2ec3f10e8c8be944de30f3e9a1f4fbb9f9f50a24`.
- S9 commit: `1334107d83ade58438a59c69b27aaa9f35f7d2db`.
- S10 commit: `26680e2db30d741d0e2823a24e35207a2dd177d3`.
- S11 commit: `08443371df09f925d9b00b6a6960a5fcc2dea3b1`.
- S12 commit: `0163a022c33cf54ef2c19cdaaa14899a2c64b779`.
- S13 commit: `908f44de68681922a1a8b3c0d4aafe376ab1f298`.
- S14 commit: `7552ff511a500ad377a20542e4e6531bf70b96a2`.
- S15 commit: `fbb2802f9f8a58b2afc61ccec25cf294eaf47f91`.
- S16 commit: `ad81d67bb972867ceab486472019b4dfcdd7638b`.
- S16 implemented only device identity planning, offline enrollment plan CLI, targeted device denylist records, local denylist checks, docs, and tests.
- S16 did not implement live device private key generation, CSR submission, certificate issuance, device agent installation, live step-ca calls, live HexDNS calls, PowerDNS access, HexDNS PostgreSQL access, or zone-file writes.
- S16 is dev verified. QA/e2e/manual acceptance remains pending; do not claim `QA_FULL`.
- S17A commit: `93b81c0d4a3bc4ece5a2ddda7ab9ffe3c1b8f53b`.
- S17A split S17 into S17A-S17F and implemented only the GA readiness gate framework, redacted evidence template, local validator, docs, tests, and tracker/status updates.
- S17A did not perform live QA, issue certificates, call step-ca, call HexDNS, access PowerDNS, access HexDNS PostgreSQL, write zone files, close GA, or claim `QA_FULL`.
- S17B commit: `dfb3877c384546267ea8c5b3409ca86d91c7eca5`.
- S17B implemented only the threat model review packet, residual-risk register, GA-001 redacted evidence, docs, tests, and tracker/status updates.
- S17B did not provide security owner signoff, perform PRR, run live HexDNS plus step-ca E2E, perform docs QA, perform UI/product review, issue certificates, call step-ca, call HexDNS, access PowerDNS, access HexDNS PostgreSQL, write zone files, close GA, or claim `QA_FULL`.
- S17C commit: `474af3c229f25e3c760768b97a23344c53e0e24c`.
- S17C implemented only the production readiness review packet, go/no-go record, GA-002 redacted evidence, docs, tests, version marker, and tracker/status updates.
- S17C did not provide product, SRE, security, release, or support owner signoff; did not perform live HexDNS plus step-ca E2E, release signing, isolated install, live rollback, renewal or alerting drill, docs QA, UI/product review, call step-ca, call HexDNS, access PowerDNS, access HexDNS PostgreSQL, write zone files, close GA, or claim `QA_FULL`.
- S17D blocked-state commit: `6fe26f4be204fcc6695f716c42ac352d2a54abcf`.
- S17D live-attempt commit: `cd4729b05575dee93d2c1430c21a59f66561af4b`.
- S17D handoff validation passed, and HexShield now supports the explicit lab-only HexDNS DNS transport profile required for the handoff. Live Manager API capabilities still failed at both network URL and localhost fallback; no DNS-01 mutation or certificate issuance proof exists, and `QA_FULL` is not claimed.
- S17D readiness-level logic prevents L0 localhost and L1 `host.docker.internal` lab evidence from being promoted to production network readiness. L3 requires HTTPS/mTLS and L4 requires step-ca issuance.
- S17D readiness-level commit: `9573b623fa588450ce9d78f248a849b2e31f1eb3`.
- S17D fresh L2 handoff attempt: Docker client on `lab_lab` resolved the L2 hostname and HexShield capabilities/present reached the Manager API once, but DNS-01 check returned not propagated and later L2 reachability refused connections. No raw TXT value or token was printed, no localhost fallback was used, and no direct PowerDNS, HexDNS PostgreSQL, or zone-file access was used.
- S17D fresh L2 blocked-attempt commit: `b4947068c6f9f14c46ee228b199059a64b29ae13`.
- S17D L3 secure network proof: HexShield reached HexDNS Manager API over HTTPS/mTLS using the handoff trust bundle and client certificate/key. Node TLS verified the server certificate/SAN. Direct Manager API and adapter DNS-01 present/check/cleanup now pass, and L4 remains blocked on step-ca.
- S7 implemented only safe DNS CLI commands for HexDNS DNS-01 adapter operations, value-file handling, redacted JSON output, deterministic exit codes, lab/offline mock response support, docs, and tests.
- S7 did not implement ACME issuance, live HexDNS QA/e2e, step-ca, PowerDNS access, HexDNS PostgreSQL access, zone-file writes, renderers, SDK helpers, or audit engine.
- S8 implemented only a generic CA provider contract, step-ca private ACME config normalization/validation, transport safety checks, trust bundle path validation, safe config summaries, docs, tests, and `hexshield validate` integration.
- S8 did not implement ACME order creation, certificate issuance, DNS-01 orchestration, certificate material storage, renewal, revocation, live step-ca calls, renderers, SDK helpers, or audit engine.
- S8 is dev verified. QA/e2e/manual acceptance remains pending; do not claim `QA_FULL`.
- S9 implemented only DNS-01 dry-run orchestration, `hexshield cert dry-run`, redacted evidence, failure cleanup behavior, docs, and tests.
- S10 implemented only local certificate material inspection, `hexshield cert inspect`, private-key permission checks, trust bundle checks, expiry/renewal metadata, targeted denylist matching, docs, and tests.
- S10 did not implement live certificate issuance, key generation, OS trust-store installation, live step-ca calls, HexDNS calls, PowerDNS access, HexDNS PostgreSQL access, zone-file writes, renderers, SDK helpers, or audit engine.
- S11 implemented only deterministic Envoy, NGINX, HAProxy, and stunnel renderer foundations, `hexshield render`, docs, and golden tests.
- S11 did not implement proxy reloads, live syntax validation, containers, Kubernetes rendering, native protocol helpers, SDK helpers, or audit engine.
- S12 implemented only deterministic PostgreSQL, Valkey, MinIO/S3, NATS, and MQTT native TLS helper config generation, `hexshield native`, docs, and tests.
- S12 did not implement live PostgreSQL, Valkey, MinIO, NATS, MQTT, SDK wrapper, HexDNS, step-ca, PowerDNS, HexDNS PostgreSQL, zone-file, or audit integration.
- S13 implemented only deterministic Kubernetes cert-manager/HexDNS DNS01 design rendering, Helm skeleton files, trust-manager/cert-manager templates, NetworkPolicy examples, docs, and tests.
- S13 did not implement a live webhook binary, APIService registration, live Helm rendering, live Kubernetes cluster apply, live HexDNS, live step-ca, PowerDNS, HexDNS PostgreSQL, zone-file, packaging, or audit integration.
- S14 implemented only local offline bundle creation/verification, SHA-256 checksum manifests, a minimal SBOM, package docs, upgrade/rollback runbook, safe Prometheus package metrics, CLI package commands, and tests.
- S14 did not implement release signing, container image mirroring, live isolated install QA, live Helm validation, live HexDNS, live step-ca, PowerDNS, HexDNS PostgreSQL, zone-file, or audit integration.
- S15 implemented only local security audit checks, redacted JSON evidence, CI gate exits, generated-file scanning, runtime target policy checks, optional loopback TLS probing, supply-chain script checks, offline bundle verification hook, docs, and tests.
- S15 did not implement approved non-loopback runtime probing QA, revocation/OCSP/CRL checks, a production generated-config audit corpus, live HexDNS, live step-ca, PowerDNS, HexDNS PostgreSQL, zone-file, or GA audit evidence.
- S9 did not implement live step-ca issuance, real ACME account/order calls, certificate material storage, renewal, revocation, renderers, SDK helpers, or audit engine.
- S9 is dev verified. QA/e2e/manual acceptance remains pending; do not claim `QA_FULL`.
- S19A commit: `0e86c7d3dcd99a97e13fd7cf0523c401d2544293`.
- S19A implemented only the operator-friendly CLI wrapper workflow (`setup`, `doctor`, `check`, root help ordering, and render metadata target detection) plus tests and script coverage.
- S19A did not implement `fix`, `deploy`, live DNS mutation, live CA/certificate issuance, Kubernetes mutation, automatic TLS/mTLS rewriting, direct PowerDNS access, HexDNS PostgreSQL access, zone-file writes, or raw secret/seed/private-key handling.
- S19A is dev verified. QA/e2e/manual acceptance remains pending; do not claim `QA_FULL`.
