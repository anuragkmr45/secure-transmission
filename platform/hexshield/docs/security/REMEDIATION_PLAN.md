# HexShield Security Remediation Plan

Status: SEC-M1 backlog; no remediation is considered complete

Authority: `evidence/security/findings/HS-SEC-XXXX.json`

Current local maturity: `NOT_MATURE`

This plan orders technically independent work without changing a finding's
classification or lifecycle by prose. The finding JSON is authoritative for
severity, status, reproduction, fix commits, and independent retest. A candidate
does not enter SEC-M3 until its reachable path and prerequisites are established
or it is explicitly rejected as a false positive/not applicable.

## Triage and remediation rules

1. Reproduce or reject every P0/P1 candidate before lower-priority hardening.
2. Fix confirmed P0, then P1, then unaccepted P2 trust-boundary/data-integrity
   findings, then security-relevant reliability/detection issues and P3 gaps.
3. Fix the root cause at the owning boundary. Do not weaken TLS verification,
   authorization, auditing, durability, generation checks, custody, isolation,
   or restore anti-replay to make a test pass.
4. Add a positive test, a negative/adversarial test, and a crash/restart/failure
   test wherever state or side effects are involved.
5. Replay the minimized original attack after the change. A different role must
   perform the independent retest.
6. Scanner silence cannot close a finding. Documentation or a target design
   cannot prove implementation.
7. No risk is accepted without a named authorized role, rationale, compensating
   control, date, expiry/review date, and evidence. There are no accepted SEC-M1
   risks.

## Entry and exit criteria

An item may enter `FIX_PLANNED` only when its evidence records the reachable
call path or executed reproduction, attack preconditions, observed and expected
results, root cause, affected boundary, and safe retest. If evidence instead
shows no reachable path, move it through the allowed false-positive or
not-applicable lifecycle; do not implement a speculative fix.

An item is not closed until all of these are true:

- the root-cause change is committed in a focused commit;
- the original attack returns the secure expected result;
- positive, negative, and applicable failure/restart tests pass;
- broader security and product regression passes;
- a reviewer other than the implementing specialist records
  `RETEST_PASSED`;
- finding JSON, tracker, requirements, tests, runbook, and residual risk agree;
- evidence contains no sensitive values;
- any residual risk is fixed, explicitly accepted, or correctly external.

## Ordered backlog

The order below follows the current finding records. It is re-evaluated after
SEC-M2 reproduction and CVSS/business-impact review.

### P1 trust, release, and recovery boundary

| Finding | Current record | Complete root-cause outcome | Required regression and original-path retest |
| --- | --- | --- | --- |
| `HS-SEC-0008` | `SUPPLY_CHAIN_FINDING`; `P1_HIGH`; `CLOSED` | Local dev remediation authenticates the signed manifest/checksum hashes, an artifact-set digest, complete offline bundle verification, exact allowed membership, and link-safe rejection before rollback/install decisions. Production release-signing authority approval and external provenance remain separate gates. | `node --test test/cp6-release-integrity.test.js`, package `verify-signed`, and `npm run cp6:release-regression-smoke` passed negative regressions for manifest tamper, rollback denial, post-attestation extra member, symlink substitution without target follow, and no-change CLI failure. |
| `HS-SEC-0010` | `SUPPLY_CHAIN_FINDING`; `P1_HIGH`; `FIXING` | HXV1-M2-011 moved the active Compose gateway from Envoy 1.38.0 to the immutable patched Envoy 1.38.3 multi-arch digest, added a permanent advisory gate, and passed the CP3 runtime regression against the patched image. HXV1-M2-012 passed the local Docker original-path retest: a trusted backend certificate whose DNS SAN is DER-encoded as `backend.hexshield.test\0.attacker.test` is rejected with HTTP 503, original backend material is restored, and backend mTLS recovers to HTTP 200. | Perform independent retest before `FIXED_DEV` or closure; keep QA_FULL, UAT, and production approval as separate gates. |
| `HS-SEC-0012` | `CONFIRMED_SECURITY_WEAKNESS`; `P1_HIGH`; `CLOSED`; HXV1-M2-009 fresh Docker retest passed | Give each identity only its own private material. HXV1-M2-006 split the reference Compose PKI volumes and narrowed runtime mounts; HXV1-M2-009 verified the local Docker reference profile from a fresh pki plus gateway stack. Production may instead use an authorized secret-delivery boundary. Public trust may be shared, private keys may not. | `npm run cp3:nonroot-key-custody-smoke` proved own-key access and foreign private-key denial for Envoy, backend, xDS, SDS, and probe; `npm run cp3:qa-public-interface-smoke` passed rotation, gateway, backend mTLS, xDS/SDS, dashboard, manual DNS, probe, and outage regressions without printing key bytes or hashes. Production custody approval remains a separate external gate. |
| `HS-SEC-0013` | `CONFIRMED_SECURITY_WEAKNESS`; `P1_HIGH`; `CLOSED` | Local dev fix added ACK-gated LKG promotion for xDS/SDS: delivered candidates remain distinct from ACKed LKG, and NACK/restart keeps the last ACKed set. | `node --test test/xds-sds-security.test.js` and `node --test test/cp3-gateway.test.js` passed; live runtime Envoy QA remains a separate gate. |
| `HS-SEC-0014` | `CONFIRMED_SECURITY_WEAKNESS`; `P1_HIGH`; `CLOSED` | Local dev fix added an issued-response ledger bound to authenticated node, type URL, nonce, version, generation, resource names, and canonical content digest. | Focused negative regressions reject absent, invented, replayed, wrong-type, wrong-version, and digest-mismatched ACK/NACK metadata; live runtime Envoy QA remains a separate gate. |
| `HS-SEC-0015` | `MISCONFIGURATION`; `P1_HIGH`; `CLOSED` | Local dev remediation enforces production/stage PostgreSQL `sslmode=verify-full`, trusted root certificate, declared database purpose, purpose-specific DSN role, shared API/worker/xDS/SDS policy, explicit lab plaintext opt-out, and a production role contract template with safe `search_path`, migrator/runtime split, runtime DDL denial, and audit mutation revocation. Production DBA rollout remains a separate gate. | `node --test test/db-policy.test.js` passed production missing-TLS refusal, shared-role refusal, xDS/SDS wrong-role refusal, explicit lab opt-out, and role-contract checks; `npm test` passed 411/413 with two expected database-environment skips. |
| `HS-SEC-0016` | `CONFIRMED_RELIABILITY_DEFECT`; `P1_HIGH`; `FIXING` | Signed restore reconciliation now covers outbox, application generation, xDS/SDS watermarks, and generic certificate/trust-bundle/policy-bundle security-domain watermarks with digest-bound recovery. `restore_required` stays true until unresolved watermarks are terminal. Local Docker restore runtime retest passed through an air-gapped image-reference override. `HXV1-M2-021` adds restore checkpoint custody metadata enforcement: production checkpoint verification fails closed without approved `audit-checkpoint` custody metadata, while local protected-file checkpoint metadata remains lab evidence only. Remaining work is production DR/custody drills for certificate revocation/expiry, retired trust, and OPA policy restore handling. | Restore snapshots with each stale/unsafe state independently and combined; all service-changing paths remain blocked; security-domain recovery rejects mismatched digests; forward recovery creates a new auditable generation; prior generations remain queryable; restart cannot bypass the guard; Docker runtime proves stale outbox quarantine and generation-seven recovery locally; `npm run qa:restore:checkpoint-custody` proves production checkpoint custody fail-closed behavior without claiming production approval. |
| `HS-SEC-0017` | `CONFIRMED_RELIABILITY_DEFECT`; `P1_HIGH`; `CLOSED` | Local dev remediation added durable `worker_side_effects` state, `context.runSideEffectOnce`, stale-lease cancellation before external callbacks, replay skip for succeeded effects, side-effect-in-progress retry scheduling, certificate handler wrapping, and CP2 DNS-01 provider idempotency context propagation. Docker-backed worker runtime QA, live CA/HexDNS, independent QA, and UAT remain separate gates. | `node --test test/worker-control-plane.test.js` passed the stale-lease, lease-expiry, and crash-after-side-effect negative regressions; `node --test test/cp5-certificate-lifecycle.test.js test/cp2-pki.test.js` and `npm test` passed with two expected environment-gated skips. |
| `HS-SEC-0026` | `SUPPLY_CHAIN_FINDING`; `P1_HIGH`; `FIXING` | HXV1-M2-013 removes the reference step-ca host publication. HXV1-M2-017 adds the approved local `hexshield/step-ca:0.30.2-go1.26.2-s17c` rebuild, replaces both `step-ca` and `step` from pinned upstream modules using Go 1.26.2, and proves the built-image metadata plus CP2 issuance/restart replay. HXV1-M2-018 removes the unused affected `step-kms-plugin` binary and proves zero GO-2026-4870/CVE-2026-32283 scanner rematches. HXV1-M2-019 proves rebuilt-image renewal runtime behavior with renewed SDS served-serial rotation and invalid-renewed-material NACK retention. HXV1-M2-020 proves the bounded upstream Go multiple-KeyUpdate regression and final step-ca/step binary metadata. | `npm run qa:step-ca-advisory`, `npm run qa:step-ca-advisory:runtime`, `npm run qa:step-ca-image:rescan`, `npm run qa:step-ca-renewal:runtime`, and `npm run qa:step-ca-keyupdate` pass; focused negative tests reject restored host publication, digestless runtime base, missing patched Go builder pin, retained affected KMS plugin, scanner advisory rematch, failed renewed served-serial rotation, key-reference leakage, failed upstream multiple-KeyUpdate regression, and unpatched final binary metadata; CP2 issuance/restart and renewed SDS runtime rotation pass on the rebuilt image. Closure still requires independent QA/UAT and production approval. |

No P1 above may remain open when `LOCAL_SECURITY_MATURE` is claimed.

### P2 security, data-integrity, and availability boundary

| Finding | Current record | Complete root-cause outcome | Required regression and retest |
| --- | --- | --- | --- |
| `HS-SEC-0001` | `CONFIRMED_SECURITY_WEAKNESS`; `P2_MEDIUM`; `FIXED_DEV` | HXV1-M2-029 binds OIDC login transactions to the initiating browser through a short-lived Secure HttpOnly SameSite cookie, rejects token/JWKS redirects, and bounds identity fetch time and response bytes. | Two-cookie-jar callback swap, no-cookie callback, token redirect, JWKS timeout, oversized JWKS, and existing PKCE/nonce/issuer/audience/azp/signature cases pass locally; independent QA/UAT and production Keycloak evidence remain pending. |
| `HS-SEC-0002` | `MISCONFIGURATION`; `P2_MEDIUM`; `FIXED_DEV` | HXV1-M2-024 makes fixture authentication fail closed unless `HEXSHIELD_AUTH_FIXTURE_LAB=true`, an explicit local lab deployment profile, and a loopback `HEXSHIELD_API_BIND_HOST` are present; the official listener honors the configured bind host. | Focused negative regressions reject missing fixture-lab opt-in, production profile, and non-loopback bind; explicit lab loopback succeeds; CP4 dashboard fixture smoke passes. |
| `HS-SEC-0003` | `CONFIRMED_SECURITY_WEAKNESS`; `P2_MEDIUM`; `FIXING` | HXV1-M2-031 adds protected route/action/resource context, denies viewer mutation routes before persistence, passes action context into signed policy decisions, records authenticated actors for application/certificate/manual-DNS mutation audit, and scopes mutation idempotency storage by actor/action/resource. HXV1-M2-032 adds the executable public-operation inventory, application/domain/environment/site scope checks, and scoped approval/generation/content-digest binding for production-like mutations. | Keep the finding open for independent retest, QA/UAT, production identity/policy governance, and production Keycloak/OPA rollout evidence; add new route negatives when future operations are published. |
| `HS-SEC-0004` | `CONFIRMED_SECURITY_WEAKNESS`; `P2_MEDIUM`; `FIXED_DEV` | HXV1-M2-030 makes manual DNS observation consume authoritative evidence only from a trusted observer, bound to application, generation, name, resolver, timestamp, and digest; caller assertions alone cannot satisfy the gate. | Caller-asserted authoritative observation without a trusted observer fails closed; caller/trusted mismatch is denied; trusted fixture observation succeeds locally; live HexDNS authoritative proof remains `BLOCKED_EXTERNAL`. |
| `HS-SEC-0005` | `CONFIRMED_SECURITY_WEAKNESS`; `P2_MEDIUM`; `FIXED_DEV` | 7b88ab7 parses and normalizes backend URLs with the platform URL parser; requires exact HTTPS, DNS hostname, approved port/path policy, no userinfo/query/fragment, and exact binding between URL host and approved backend DNS identity. | Malformed `https://`, credentials, fragments, queries, IP-literal hosts, unapproved ports, non-root paths, and identity mismatch are rejected; a valid reserved-domain target succeeds. Independent retest, QA/UAT, and any future SPIFFE backend URL policy remain pending. |
| `HS-SEC-0006` | `DETECTION_GAP`; `P2_MEDIUM`; `FIXING` | HXV1-M2-033 makes BFF session create/revoke audit persistence fail closed, returns safe HTTP 503 without a session cookie on fixture-login audit-store failure, extends the production role contract for `bff_session_events`, and adds append-only update/delete/truncate guards for `audit_events` and `bff_session_events`. HXV1-M2-034 adds redacted tamper-evident checkpoint generation and stored-checkpoint verification through `hexshield audit`. HXV1-M2-036 adds protected bounded runtime audit export with retention checks, event-count checks, redacted details, viewer denial, auditor/security-reviewer/operator route authorization, and API contract coverage. Full closure still requires comprehensive security-event coverage, alert bounds, crash/restart proof, production checkpoint custody and DBA rollout, independent QA/UAT, and production approval. | BFF session create/revoke audit failure rejects with `session_audit_persistence_failed`; fixture login under audit-store failure returns 503 and no cookie; production role SQL denies audit mutation; migration 015 installs append-only guards; checkpoint tests detect mutation, truncation, reorder, mismatch, and event-limit overflow without raw event details; export tests enforce retention, limit, overflow, redaction, and viewer-denial behavior; remaining crash/restart, log-injection, secret-canary, and alert tests remain open. |
| `HS-SEC-0009` | `SUPPLY_CHAIN_FINDING`; `P2_MEDIUM`; `REPRODUCING` | Generate and validate a supported CycloneDX or SPDX SBOM covering transitive packages and immutable container artifacts; provenance binds source, builder, dependency inputs, images, Helm/Compose references, outputs, and signing identity. | Schema validation, completeness reconciliation, SBOM-to-image digest match, Helm image inclusion, altered/missing component and source-commit mismatch negatives. Production signing authority remains `BLOCKED_EXTERNAL`. |
| `HS-SEC-0011` | `SUPPLY_CHAIN_FINDING`; `P2_MEDIUM`; `REPRODUCING` | Upgrade the Keycloak smoke/runtime pin to a vendor-supported fixed release (at least 26.6.4 for the recorded advisories, preferably the reviewed current line), pin immutably, and document whether affected JWT grant/policy-enforcer features are reachable. | Re-run applicable advisory attack cases and the complete OIDC/session/role/logout/key-rollover smoke. If feature paths are absent, retain the version fix and document reachability honestly. |
| `HS-SEC-0018` | `CONFIRMED_SECURITY_WEAKNESS`; `P2_MEDIUM`; `FIXING` | HXV1-M2-038 partially remediates the local SDS/PKI path by validating issued ACME material before live artifact publication and validating SDS material path custody, symlink/type/mode, certificate/key match, DNS SAN, current validity, and trust-bundle parse before state promotion. HXV1-M2-041 adds validated SDS generation manifests and durable-state persistence-failure rollback before stream push. HXV1-M2-043 adds gateway serverAuth EKU validation and optional configured trust-chain validation before SDS promotion. HXV1-M2-044 adds optional required-owner UID validation and safe owner-policy digest manifest metadata before SDS promotion. HXV1-M2-045 adds PKI request/trust atomic file writes, live runtime artifact staging, and pre-promotion failure preservation proof. Full closure still requires production custody-provider validation, concurrent reader old-or-new set proof, crash proof after first final-path rename or a stronger generation-pointer design, independent QA/UAT, and production approval. | Local SDS regressions reject mismatched key, wrong SAN, client-only EKU, wrong-chain material, wrong owner UID policy, malformed owner UID policy, unsafe private-key mode, symlinked certificate, and outside-root material before promotion while preserving the prior generation; valid trusted serverAuth/current-owner material promotes one new generation and records a safe generation manifest; failed durable persistence restores the prior generation and sends no stream update; pre-promotion PKI publication failure preserves prior live key/certificate contents, inodes, modes, and cleans staging. Remaining tests: production custody-provider proof, broader KU policy if required, concurrent read old-or-new set proof and crash-after-first-rename cases, and production custody approval. |
| `HS-SEC-0019` | `CONFIRMED_SECURITY_WEAKNESS`; `P2_MEDIUM`; `FIXING` | HXV1-M2-027 splits the reference Compose topology into data, PKI, ingress, backend, control, and observability networks. HXV1-M2-028 adds `npm run qa:compose-networks:runtime` and proves the local PKI/gateway/control/backend runtime matrix with `--pull never` and project-scoped cleanup. | Required API/worker/xDS/SDS/probe flows pass; Envoy→backend mTLS passes; API/worker/probe/xDS/SDS→backend service name and backend IP fail; backend→DB/API/PKI services fails; observability-profile runtime, independent retest, QA/UAT, and production topology approval remain pending. |
| `HS-SEC-0020` | `CONFIRMED_AVAILABILITY_WEAKNESS`; `P2_MEDIUM`; `FIXING` | HXV1-M2-023 parameterizes every reference Compose host-published port with a loopback-bound environment variable, adds `npm run qa:compose-ports`, and proves default plus alternate all-profile Compose renderings. HXV1-M2-025 adds `npm run qa:compose-ports:runtime-preflight`, which blocks before service startup because exact pinned Grafana, OpenTelemetry Collector, Alertmanager, and Prometheus images are absent locally. | Import or build the missing exact pinned images, rerun the preflight, run the full HexShield project on alternate ports with no implicit pulls, verify the public workflow, clean only HexShield resources, prove the unrelated owner is unchanged, and obtain independent retest before closure. |
| `HS-SEC-0021` | `CONFIRMED_SECURITY_WEAKNESS`; `P2_MEDIUM`; `FIXING` | HXV1-M2-042 implements and attack-tests a bounded HTTPS/mTLS external OPA decision client locally: strict configuration, complete decision input, deadline and response limits, schema normalization, default deny, and audit/runtime evidence. Production endpoint/trust, signing custody, topology, HA, and owner evidence remain external qualification gates. | Synthetic project-local OPA allow/deny/undefined/malformed/oversize/slow/outage cases passed; missing or unsafe trust configuration is rejected; no stale allow or production-live OPA claim is made. Later execute the production integration runbook without inventing the external gate. |
| `HS-SEC-0027` | `SUPPLY_CHAIN_FINDING`; `P2_MEDIUM`; `REPRODUCING` | Replace the unsupported Grafana 11.3.1/Alpine 3.20.3 pin with an immutable vendor-supported release and supported base after advisory applicability and configuration compatibility review. | Rescan the exact replacement; run provisioning, datasource, dashboard, health, observability, restart, and secret-redaction smokes; document scanner alias and inactive-component rejections. |
| `HS-SEC-0028` | `SUPPLY_CHAIN_FINDING`; `P2_MEDIUM`; `REPRODUCING` | Move Prometheus 2.55.1, Alertmanager 0.27.0, and OTel Collector contrib 0.115.1 to reviewed current upstream immutable releases, record each project's actual support policy, and prefer minimal images and only required collector components. | Rescan each exact digest and run metrics, alert delivery, OTLP, bounded-failure, restart, dashboard, and no-secret telemetry regression; prove the configured path rather than treating compiled dormant modules as reachable. |
| `HS-SEC-0030` | `SUPPLY_CHAIN_FINDING`; `P2_MEDIUM`; `REPRODUCING` | Upgrade the exact OPA smoke/runtime image to a reviewed current upstream immutable release, record its support policy, reconcile Rego/bundle compatibility, and keep policy decisions fail closed. | Rescan the replacement and rerun all local policy, signed-bundle, rollback, undefined/deny, outage, restart, and decision-shape smokes. Production topology and signing custody remain external gates. |

Every technically unblocked P2 must be fixed or explicitly accepted by an
authorized role before local maturity. A developer-authored document is not
risk acceptance.

### P3 and informational coverage

| Finding | Current record | Planned disposition |
| --- | --- | --- |
| `HS-SEC-0007` | `CONFIRMED_AVAILABILITY_WEAKNESS`; `P3_LOW`; `FIXED_DEV` | HXV1-M2-037 remediates the alert webhook path with bounded JSON body and timeout handling, stable malformed JSON/media-type errors, alert batch and retained-history limits, bounded alert text fields, and optional env:/file: bearer-token reference authentication for mutating webhook delivery. HXV1-M2-039 adds probe run-once single-flight/deadline controls plus xDS JSON media, size, timeout, and malformed-input bounds. HXV1-M2-040 adds stable fail-closed BFF malformed cookie, role payload, stored role, and handler-side malformed route handling. Independent QA/UAT and production approval remain pending. |
| `HS-SEC-0023` | `TEST_COVERAGE_GAP`; `P3_LOW`; `SUSPECTED` | Add current-Envoy black-box SNI/authority/normalization/framing/transition cases. Fix product behavior only for a reproduced unsafe result. h2spec absence is not a pass. |
| `HS-SEC-0024` | `TEST_COVERAGE_GAP`; `P3_LOW`; `FIXING` | HXV1-M2-035 adds local idle-timeout enforcement, CSRF-before-refresh ordering, idle-aware identity summary counts, and audited OIDC subject/user revoke-all helper behavior. HXV1-M2-036 adds protected operator-only administrator/API revocation with CSRF, idempotency-header, role-denial, target-validation, and safe-response regressions. Full closure still requires live IdP logout/revocation or equivalent lifecycle integration, fixation/rotation, concurrent-session policy, disabled-user refresh/account-state checks, cache/history/storage and broader browser-direct-API tests, independent QA/UAT, and production approval. |
| `HS-SEC-0022` | `NOT_APPLICABLE`; `INFORMATIONAL`; `NOT_APPLICABLE` | Current code has no archive extraction/import capability. Add a repository gate or review trigger so introducing one requires safe extraction, atomic install, rollback, and Campaign N. Do not claim import integrity now. |
| `HS-SEC-0029` | `SUPPLY_CHAIN_FINDING`; `P3_LOW`; `FIXED_DEV` | HXV1-M2-014 keeps every rendered Node service on direct `node` entrypoints, hides `/usr/local/lib/node_modules/npm` with a noexec tmpfs, and adds `npm run qa:node-runtime-tooling`. HXV1-M2-015 moves every reference Node service to `hexshield/node-runtime:0.17.2-s17c`, built from the approved digest-pinned Node base with npm/npx/yarn/pnpm/corepack removed, and adds `npm run qa:node-runtime-tooling:runtime`; Docker-backed probes pass for all 11 rendered Node services, and CP2/CP3 runtime smokes pass on the custom image. HXV1-M2-016 adds `npm run qa:node-runtime-image:rescan`; pinned Syft reports zero package-manager components, Trivy reports zero vulnerabilities and zero secret candidates, and Grype reports zero package-manager-related matches. This fixes the finding-specific local package-manager surface without claiming independent retest, QA_FULL, UAT, production approval, or vulnerability-free base-image status. |
| `HS-SEC-0025` | `TEST_COVERAGE_GAP`; `INFORMATIONAL`; `REPRODUCING` | Pinned source, history, dependency, SBOM, and ten-image scans executed. Finish manual advisory/reachability triage, execute the bounded local dynamic suite, integrate sanitized reproducible gates, and keep production signing/independent evidence explicitly external. |

## Remediation sequence

1. **SEC-M2 confirmation:** reproduce P1 items first, then P2 and P3; minimize
   harnesses; update evidence without changing product behavior; reject false
   positives explicitly.
2. **Release and trust state:** remediate `0008`, `0010`, `0012` through
   `0018`, and `0026` in focused boundary-specific commits.
3. **Identity, authorization, API, and evidence:** remediate `0001` through
   `0006`, then supply-chain completeness and topology (`0009`, `0011`, `0019`,
   `0020`, `0027`, `0028`, and `0030`).
4. **Availability and coverage:** keep `0007` at local `FIXED_DEV` after HXV1-M2-040 and obtain independent retest, QA/UAT, and production approval; complete coverage under
   `0021`, `0023`, `0024`, and `0029`; preserve the production-only external
   gates for `0021`, the not-applicable truth for `0022`, and the remaining
   dynamic/release-trust coverage truth for `0025`.
5. **Independent SEC-M4 retest:** another role replays every original path, then
   runs the full test matrix, validates tracker/evidence/docs, cleans project
   resources, and records residual risk.

## Commit and evidence discipline

Use one to three coherent commits per macro-phase where practical and separate
unrelated trust boundaries. Every remediation commit body records the finding
IDs, files changed, exact tests, verification level, QA status, security result,
and user/operator flow. Never commit a failing mandatory gate, exploit tooling
usable outside the local harness, generated secrets, temporary credentials, or
unrelated worktree files. Do not push or rewrite history.
