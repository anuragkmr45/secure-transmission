# HexShield Security Test Matrix

Status: SEC-M1 baseline and SEC-M2-through-SEC-M4 execution contract

Assessment target: local repository and project-scoped local runtime only

This matrix states what has actually executed, what remains planned, and what
must be replayed after remediation. It does not convert source inspection,
fixtures, mocks, unavailable scanners, or historical evidence into current
runtime proof.

## Evidence modes

| Mode | Permitted claim |
| --- | --- |
| `IMPLEMENTED` | Source/configuration or a deterministic unit/contract test supports the control. |
| `RUNTIME_VERIFIED` | An executed local service/database/container path supports the exact claim. |
| `FIXTURE_ONLY` | Only a fixture, mock, fake pool, in-process server, or static renderer was exercised. |
| `BLOCKED_EXTERNAL` | The remaining case requires an approved external system or production-like custody/topology. |
| `HUMAN_SIGNOFF_PENDING` | Automated execution cannot supply the required independent human decision. |
| `NOT_APPLICABLE` | The current build has no reachable target path. |
| `NOT_YET_TESTED` | No sufficient test has run. |
| `TOOLING_UNAVAILABLE` | The tool was absent; no result is inferred. |
| `EXECUTED` | The exact pinned scanner invocation ran; the result remains bounded by its stated scope and review. |
| `EXECUTED_REQUIRES_OFFICIAL_ADVISORY_TRIAGE` | The pinned scan ran, but matches are not confirmed until official-advisory applicability and reachability review completes. |
| `PINNED_AVAILABLE_NOT_EXECUTED` | The immutable pin exists, but no target scan/result is claimed. |

All retained evidence must be sanitized. Store booleans, counts, status codes,
safe hashes, bounded timings, certificate public metadata, and redacted error
codes. Never store a raw secret, token, cookie, private key, Authorization
header, DNS-01 TXT value, or full credential-bearing request.

## Executed baseline

The canonical machine-readable records are
`evidence/security/baseline/SEC-M1-BASELINE.json` and
`evidence/security/baseline/SEC-M1-CONTAINER-RUNTIME.json`, plus the later
sanitized pinned-scanner aggregate
`evidence/security/scanners/SEC-M1-SCANNER-SUMMARY.json`.

| Test or inspection | 2026-08-03 result | Classification | Limitation |
| --- | --- | --- | --- |
| Repository/branch/HEAD/worktree inventory | Passed | `RUNTIME_VERIFIED` | Records two pre-existing modified files; does not authorize changing them. |
| Tool/version and Docker residue inventory | Passed | `RUNTIME_VERIFIED` | Host `psql` absent; no HexShield runtime was initially present. |
| `npm test` | 348 passed, 0 failed, 2 environment-gated skips | `IMPLEMENTED` | Broad suite, not complete attack coverage. |
| `npm run qa:sp:m1` | 87 passed | `IMPLEMENTED` | Local automated tests; no independent QA. |
| `npm run qa:sp:m2` | Worker 8 passed; restore 2 passed; focused 63 passed | `RUNTIME_VERIFIED` for disposable PostgreSQL cases | Does not yet prove every external side-effect or restored security state. |
| `npm run qa:sp:m3` | 21 passed | `IMPLEMENTED` | Performance objectives/topology remain provisional. |
| `npm run qa:sp:m4` | Aggregate passed | Mixed `IMPLEMENTED`/`FIXTURE_ONLY` | Static Docker/supply checks and two Playwright fixture workflows are narrower than SEC-M4. |
| `npm run lint`; `npm run fmt`; `npm run build` | Passed | `IMPLEMENTED` | Quality gates only. |
| `npm run secret-scan` | Passed | `IMPLEMENTED` | Pattern scan only; not exhaustive history/image/runtime proof. |
| `npm audit --omit=dev --json` | 0 critical/high/moderate/low advisories at execution time | `RUNTIME_VERIFIED` query | npm registry scope only; advisory freshness expires. |
| `npm run qa:supply-chain` | Local gate passed | `IMPLEMENTED` | Starting-state repository gate; later pinned scanner execution is recorded below. |
| `npm run qa:docker:hardening` | Static gate passed | `IMPLEMENTED` | This command is static; separate current-HEAD runtime evidence follows. |
| `npm run qa:browser:full` through SP-M4 | 2 Chromium workflows passed | `FIXTURE_ONLY` | No live OIDC, independent accessibility, or UAT. |
| `npm run tracker:validate` | 202 baseline rows passed; 207 rows passed after SEC macro and confirmed-finding reconciliation | `IMPLEMENTED` | Re-run after every finding/tracker lifecycle change. |
| `npm run evidence:findings:validate` | 20 legacy files passed | `IMPLEMENTED` | Legacy evidence only. |
| `npm run evidence:security-findings:validate` | 30 initial records passed; focused finding-validator suite passed 27 tests | `IMPLEMENTED` | Must be rerun after every finding lifecycle change. |
| `npm run ga-readiness`; `git diff --check` | Passed | `IMPLEMENTED` | Validation success does not close external GA gates. |
| Reference Compose start | Stopped safely when reference host port `15432` was already owned; partially created HexShield resources were removed; HXV1-M2-023 renders default and alternate all-profile port contracts with loopback-only bindings; HXV1-M2-025 preflights exact local image availability without starting services or pulling images | `RUNTIME_VERIFIED` reproduction of `HS-SEC-0020`; `BLOCKED_EXTERNAL` runtime preflight | Full alternate-port runtime retest remains pending because exact pinned Grafana, OpenTelemetry Collector, Alertmanager, and Prometheus images are not available locally and implicit pulls are not allowed. |
| Isolated current-HEAD Compose runtime | The reference definition plus an unretained port-only override started project `hexshield-sec-m1`: 18 containers were inspected, 17 running and one initializer exited zero; 11 declared health checks were healthy and six no-health-check services were running | `RUNTIME_VERIFIED` local dev/lab startup and configuration inspection | No application, image, network, mount, identity, capability, or security-option setting was overridden. This is not black-box or production qualification. |
| Current-HEAD container hardening inspection | All publications loopback-only; all root filesystems read-only; all containers no-new-privileges with nonzero memory limits; one shared bridge; all PID and CPU limits missing; bounded database and PKI-initializer capability/identity exceptions recorded | `RUNTIME_VERIFIED` inspection | Does not prove route behavior, network deny/allow policy, secret custody, host escape resistance, or production topology. |
| Isolated runtime cleanup | Zero project containers, networks, and volumes remained; temporary override removed | `RUNTIME_VERIFIED` | The unrelated sibling network remained present and untouched. |
| Semgrep CE 1.172.0 plus pinned rules | 492 tracked files, 319 rules, 98 results (36 informational and 62 warning), one syntax warning | `EXECUTED` | Review found 33 template-indicator false positives, 24 Node `replaceAll` compatibility warnings, 19 escaped/non-HTML template audits, nine bounded/linear ReDoS audits, seven stringify-key false positives, three escaped/constant dynamic-regexp false positives, and three `escapeHtml` sanitizer audits; no new confirmed weakness, but the syntax warning leaves coverage incomplete. |
| Gitleaks 8.30.1 full-history scan | 15 generic-API-key results: 13 historical test/fixture paths and two current intentional test inputs | `EXECUTED` | Output retained only after 100% redaction; no new confirmed secret exposure. |
| TruffleHog 3.96.0 offline history scan | Two unverified URI candidates, both in historical test files | `EXECUTED` | No provider verification or update; `Raw` and `RawV2` removed before persistence; no new confirmed secret exposure. |
| Trivy 0.73.0 offline source scan | Zero vulnerabilities, one low `DS-0026` Dockerfile-healthcheck result, zero secret candidates | `EXECUTED` | Review rejected `DS-0026` because `deploy/compose/docker-compose.yml:141-145` defines the step-ca health check. |
| Grype 0.116.1 offline source scan | Zero findings | `EXECUTED` | Exact DB snapshot is below; source-directory result is not runtime-image coverage. |
| OSV-Scanner 2.4.0 lockfile scan | 98 packages queried, zero results | `EXECUTED` | Used live `osv.dev` on 2026-08-03; source is mutable and not a frozen database. |
| Syft 1.50.0 source SBOM | CycloneDX 1.7: 96 components, 47 dependency relationships; output `sha256:98b2c5ada47bed56ffd956632b39bc3e759a236c05092f9ea8ae946140735678` | `EXECUTED` | Useful source inventory, but not proof of the release, images, Helm content, offline artifacts, provenance, or root-graph completeness. |
| Ten image Trivy/Grype scans | High-plus-critical matches, Trivy/Grype respectively: Node 5/5; PostgreSQL 15/0; Envoy 2/11; Prometheus 82/53; Alertmanager 76/51; Grafana 103/87; OpenTelemetry Collector 58/50; step-ca-derived local image 113/115. Keycloak smoke sanitized totals: Trivy 222, including 63 high-plus-critical; Grype 223, including 59 high-plus-critical. OPA smoke sanitized totals: Trivy 69, including 40 high-plus-critical; Grype 37, including 24 high-plus-critical. These are the eight Compose-runtime images plus the exact Keycloak and OPA smoke images. Trivy secret candidates: zero for every image. | `EXECUTED_REQUIRES_OFFICIAL_ADVISORY_TRIAGE` | Scanner matches are not confirmed vulnerabilities. Cross-tool divergence, fix/version/applicability, reachability, Grafana Alpine 3.20.3 EOL/incomplete coverage, and official Envoy advisories require independent triage. Sanitized precursor hashes: Trivy `sha256:f76dc87a756207309cf9c2e219c25b39fe08591d4ad42d67c035955b93ce9575`; Grype `sha256:c8e1b2504d22ad3eb7c5edd2765bfa6a1f9b2aaa22fafd0d10061c78ed50917b`. |
| Cosign 3.1.2 | Immutable image pin resolved | `PINNED_AVAILABLE_NOT_EXECUTED` | Production trust roots, identity policy, signing custody, and bundles are `BLOCKED_EXTERNAL`; no artifact verification result. |
| ZAP 2.17.0; testssl.sh 3.2.4; h2spec 2.6.0 | Immutable image pins resolved | `PINNED_AVAILABLE_NOT_EXECUTED` | No dynamic target scan ran; bounded project-owned endpoint testing remains SEC-M2 work. |

## Campaign coverage

The “existing command” column identifies reusable coverage, not a claim that it
tests every case in the campaign. SEC-M2 must add minimized adversarial tests for
each stated gap. SEC-M4 must replay those tests from a clean project-scoped
runtime after fixes.

| Campaign | Boundary and required attack cases | Existing command/evidence | Current coverage | SEC-M2/SEC-M4 acceptance |
| --- | --- | --- | --- | --- |
| A — Authentication, OIDC, BFF, sessions | PKCE/state/nonce, issuer/audience/azp/algorithm/key/time, browser transaction cookie binding, exact redirect, redirect credential forwarding, JWKS rollover, cookie/CSRF/fixation/replay/revocation/logout/MFA | `node --test test/oidc-flow.test.js test/cp4-auth.test.js`; `npm run cp4:keycloak-runtime-smoke` | HXV1-M2-029 locally verifies two-cookie-jar/no-cookie callback denial and token/JWKS redirect/timeout/size failures; HXV1-M2-035/HXV1-M2-036 verify idle timeout, CSRF-before-refresh, audited subject/user revoke-all, and protected operator session revoke API behavior; prior Keycloak runtime historical; broader Keycloak supply-chain, live IdP lifecycle, browser lifecycle, fixation/rotation, and disabled-user gaps remain pending | Keep `HS-SEC-0001` and `0002` at local `FIXED_DEV`; close or reject `0011` and `0024`; current-head Keycloak smoke and human session QA remain pending |
| B — Authorization and business logic | BOLA/BFLA, cross-app/site/environment, role escalation, maker/checker, stale/changed approval, generation activation/rotation/revocation/restore, direct-API bypass, races | `npm run qa:api-authz-surface`; `node --test test/api-authorization-surface.test.js test/control-plane.test.js test/api-contract-negative.test.js test/cp4-policy.test.js test/cp4-runtime-policy.test.js` | HXV1-M2-031 route/action/actor/idempotency checks `IMPLEMENTED`; HXV1-M2-032 published-operation inventory, application-scope denial, and production-like approval/generation/content-digest checks `IMPLEMENTED`; independent retest and production governance remain pending | Keep `HS-SEC-0003` at `FIXING` until independent QA/UAT and production identity/policy governance evidence exist; add more protected-mutation negatives if new routes are published |
| C — API, parser, input | Injection, SSRF/redirect, traversal, header/log injection, XSS, object merge, JSON limits, duplicate keys, content type, idempotency collision, CORS/security headers, error disclosure | `npm run api:contract:check`; `npm run api:negative`; `node --test test/control-plane.test.js test/api-contract-negative.test.js test/api-probe-security.test.js test/security-performance.test.js test/alert-webhook-security.test.js` | Public limits/idempotency partly `IMPLEMENTED`; backend URL parsing and backend identity binding are `FIXED_DEV`; HXV1-M2-037 implements alert webhook JSON body/timeout/media-type/malformed-input controls; HXV1-M2-039 implements probe run-once deadline/concurrency controls and xDS JSON media/size/timeout/malformed-input bounds; HXV1-M2-040 implements local BFF malformed cookie/role/route stable-error handling; other internal parser cases remain incomplete | Keep `HS-SEC-0005` independent retest/QA pending; keep `HS-SEC-0007` at local `FIXED_DEV` pending independent retest, bounded property corpus expansion, QA/UAT, and production approval; no external URL is contacted |
| D — Envoy HTTP boundary | TLS/SNI variants, no default route, exact Host/authority, duplicate/malformed authority, path normalization, bounded H1/H2 smuggling/desync, admin isolation, identity headers | `node --test test/cp3-gateway.test.js`; `npm run qa:envoy-advisory`; `npm run qa:envoy-advisory:retest`; `npm run cp3:h2-authority-smoke`; `npm run cp3:admin-smoke`; `npm run cp3:envoy-embedded-nul-san-smoke`; `npm run cp3:qa-public-interface-smoke` | Source/unit `IMPLEMENTED`; active Envoy image pin remediated to 1.38.3 with static gate, aggregate local advisory retest, binary-version evidence, CP3 runtime regression, and local embedded-NUL original-path runtime retest; full HTTP edge corpus `NOT_YET_TESTED` | Obtain independent retest for `HS-SEC-0010`; close/reject `0023`; h2spec is `PINNED_AVAILABLE_NOT_EXECUTED` until a bounded project-owned target run |
| E — xDS and SDS | mTLS/node/resource isolation, stale/replayed/out-of-order state, invented/stale nonce, changed content/reused version, ACK/NACK, restart/outage/LKG, secret enumeration/leakage | `node --test test/xds-sds-security.test.js test/cp3-gateway.test.js`; `npm run cp3:xds-smoke`; `npm run cp3:sds-smoke`; `npm run cp3:sds-rotation-smoke`; `npm run cp3:outage-smoke` | ACK/LKG binding `IMPLEMENTED` with local negative regressions passed for `HS-SEC-0013` and `HS-SEC-0014`; historical runtime partial remains separate from QA_FULL | Keep live runtime Envoy QA and human UAT pending; reopen if ADS, multi-node, or production topology changes the issued-response path |
| F — PKI, TLS, ACME, custody | Chain/SAN/KU/EKU/time/revocation/key match/algorithms/validity; standard-library CSPRNG inventory, entropy failure, and bounded serial/nonce uniqueness; trusted-time absence/skew/rollback; account/order/authorization/challenge/finalize binding, expiry, replay, duplicate and stale challenge; issuance crash windows; atomic publish; per-key/reference authorization; symlink/path/mode; custody-provider failure with no fallback; managed-memory zeroization limits; renewal storm | `node --test test/cert-material.test.js test/cp2-pki.test.js test/cp5-certificate-lifecycle.test.js test/xds-sds-security.test.js`; CP2/CP3 certificate runtime smokes; the exact failure-injection procedures in `PENETRATION_TEST_RUNBOOK.md` | Certificate validation `IMPLEMENTED`; worker side-effect replay protection `IMPLEMENTED`; HXV1-M2-009 local Docker key-custody cross-read `RUNTIME_VERIFIED`; HXV1-M2-038 implements SDS allowed-root, symlink/type/mode, key-match, DNS-SAN, validity, trust-bundle parse, and pre-promotion preservation regressions plus PKI validate-before-live-publication ordering; HXV1-M2-041 implements safe SDS generation manifests and durable-state persistence-failure rollback; HXV1-M2-043 implements gateway serverAuth EKU and configured trust-chain validation; HXV1-M2-044 implements optional required-owner UID validation before SDS promotion; HXV1-M2-045 implements PKI request/trust atomic file writes plus live runtime artifact staging and pre-promotion failure preservation; entropy-failure, clock-rollback, complete ACME state-machine, production custody-provider authorization/fallback, concurrent reader old-or-new and crash-after-first-rename atomicity, broader KU policy, and zeroization-limit evidence remain incomplete; live HexDNS `FIXTURE_ONLY`; production custody/trusted time `BLOCKED_EXTERNAL` | `HS-SEC-0012` and `HS-SEC-0017` closed local dev; continue `0018` for production custody-provider proof, concurrent reader old-or-new set proof, crash-after-first-rename proof or stronger generation-pointer design, broader KU policy if required, independent QA/UAT, and production approval; satisfy `HSR-PKI-004` through `HSR-PKI-007`; boolean cross-service/reference access only; no key bytes retained |
| G — OPA and policy | Unavailable/timeout/malformed/undefined/deny, signed bundle membership/signature/scope/rollback/key transition, input completeness, bypass route, stale cached allow, API exposure/logging | `node --test test/cp4-opa.test.js test/cp4-policy.test.js test/cp4-runtime-policy.test.js`; `npm run cp4:opa-runtime-smoke`; `npm run cp4:opa-bundle-rollout-smoke` | Default-deny source/fixture controls `IMPLEMENTED`; prior runtime partial; external client, deadline, response-bound/schema, readiness, and audit work is `NOT_YET_TESTED` but locally unblocked; production topology, trust, signing custody, and HA are `BLOCKED_EXTERNAL` | Use a project-scoped synthetic HTTPS/mTLS decision service for positive, timeout, outage, malformed, undefined, stale, bounded-response, complete-input, default-deny, readiness, and audit tests; close/reject `HS-SEC-0003` and `0021`; qualify production topology/custody/HA separately |
| H — Backend mTLS/network | Direct user/management access, wrong/no/expired client cert, wrong backend SAN/SPIFFE/trust, plaintext downgrade, health-check parity, header spoofing, lateral access | `npm run cp3:backend-identity-runtime-smoke`; `npm run cp3:backend-certificate-runtime-smoke`; `npm run cp3:backend-spiffe-runtime-smoke`; `npm run qa:compose-networks`; `npm run qa:compose-networks:runtime`; `node --test test/compose-network-segmentation.test.js test/compose-network-runtime-reachability.test.js`; `node --test test/cp3-gateway.test.js` | Historical Docker `RUNTIME_VERIFIED` for selected cert identities; current-head Compose static role-network matrix `IMPLEMENTED`; local PKI/gateway/control/backend reachability matrix `RUNTIME_VERIFIED` by HXV1-M2-028; observability-profile runtime remains pending behind exact-image availability | Continue `HS-SEC-0019` with observability-profile runtime after exact images plus independent retest, QA/UAT, and production topology approval |
| I — Worker/outbox/inbox | Duplicate/changed event, poison/unknown/oversize/order, crash before/after effect/commit, two workers, lease expiry/skew, retry storm, dead letter/requeue, restore replay | `npm run qa:worker:runtime`; `node --test test/worker-control-plane.test.js` | Disposable DB `RUNTIME_VERIFIED` historically for claim/fencing/dead-letter cases; local worker side-effect negative regressions now pass for stale lease cancellation, lease-expiry recovery, and crash-after-side-effect retry; Docker-backed worker runtime gate remains pending | `HS-SEC-0017` closed local dev; continue changed-payload, full bounded retry/heartbeat, and restore replay tests under remaining findings |
| J — PostgreSQL/data | Injection, roles/privileges, public exposure, verified TLS, credentials/search_path, constraints/ownership, audit mutation, exhaustion/pagination, backup confidentiality | `node --test test/db-policy.test.js`; `npm run qa:worker:runtime`; `npm run qa:restore:runtime`; `npm run qa:restore:checkpoint-custody`; migrations and control-plane tests | Production DB startup policy and role contract `IMPLEMENTED`; HXV1-M2-033 adds append-only trigger and role-contract coverage for `audit_events` plus `bff_session_events`; HXV1-M2-034 adds local tamper-evident checkpoint generation and verification; HXV1-M2-036 adds protected bounded runtime audit export with retention and count checks; disposable DB behavior and restore runtime gate `RUNTIME_VERIFIED`; restore checkpoint custody fail-closed gate `DEV_FULL`; production DBA/live rollout and production DR/PITR approval `BLOCKED_EXTERNAL` | `HS-SEC-0015` closed local dev; continue `HS-SEC-0006` for runtime crash/restart, independent QA/UAT, production rollout proof, and alert coverage; production HA/PITR remains `BLOCKED_EXTERNAL` |
| K — Dashboard/browser | Stored/reflected/DOM XSS, HTML/URL rendering, headers/CSP/framing/cache/CORS/CSRF, storage/history/source maps, destructive confirmation/step-up, logout/revocation | `npm run qa:browser:full`; `browser-tests/dashboard.spec.js`; `npm run cp3:dashboard-workflow-smoke`; `node --test test/cp4-auth.test.js` | Current browser workflows `FIXTURE_ONLY`; HXV1-M2-035 verifies local idle timeout, CSRF-before-refresh, and audited subject/user revoke-all helper behavior; HXV1-M2-036 verifies protected direct API revocation negatives and safe response shape; browser security/session matrix remains incomplete | Continue `HS-SEC-0024` for live IdP lifecycle propagation, fixation/rotation, disabled-user checks, browser lifecycle cases, and independent accessibility/UAT `HUMAN_SIGNOFF_PENDING` |
| L — Docker/host/networks | User/caps/no-new-privs/read-only/host namespace/socket/mounts/secrets/ports/resources/egress/networks/health/image layers/setuid | `npm run qa:docker:hardening`; `npm run qa:compose-networks`; `node --test test/compose-network-segmentation.test.js`; `npm run cp3:nonroot-key-custody-smoke`; `evidence/security/baseline/SEC-M1-CONTAINER-RUNTIME.json` | Static controls `IMPLEMENTED`; current-head startup/configuration inspection and HXV1-M2-009 runtime key-custody cross-read `RUNTIME_VERIFIED`; HXV1-M2-027 statically verifies role-based Compose networks; PID/CPU limits, runtime reachability, fixed-port runtime, and host-boundary attacks remain pending | `HS-SEC-0012` closed local dev; continue `0019` and `0020`; prove the intended runtime network deny/allow matrix; no host-escape attempts |
| M — Supply chain/dependencies | Lock/integrity/scripts, advisories/reachability, container packages, image/tag/digest, standard SBOM/provenance, reproducibility, signature/anti-rollback, Helm image coverage | `npm audit --omit=dev --json`; `npm run qa:supply-chain`; `npm run cp6:release-integrity-smoke`; exact scanner contracts below | npm audit plus pinned source/history/dependency/SBOM and ten exact image scans `EXECUTED`; source/history review found no new confirmed weakness; local signed directory-bundle artifact/member tamper tests are `IMPLEMENTED`; image matches remain `EXECUTED_REQUIRES_OFFICIAL_ADVISORY_TRIAGE`; Cosign/production trust remains `BLOCKED_EXTERNAL` | `HS-SEC-0008` is closed for local signed directory-bundle verification. Continue/reject `HS-SEC-0009`–`0011` and `0025`–`0030`; finish official-advisory applicability/reachability and cross-tool divergence triage; integrate standard release SBOM/provenance; no scanner-only closure |
| N — Air-gap/backup artifacts | Traversal/link/device/duplicate/collision/bomb, extra/omitted/changed file, signature/key/rollback/SBOM/image mismatch, partial import, backup tamper/site mismatch/stale state | `node --test test/packaging.test.js test/cp6-release-integrity.test.js test/restore-reconciliation.test.js`; `npm run qa:restore:checkpoint-custody`; CP6 release/restore smokes | Directory-bundle checks `IMPLEMENTED`; signed attestation membership/byte binding is `IMPLEMENTED` for the current directory-bundle format; restore runtime gate supports approved local image references and is `RUNTIME_VERIFIED`; restore checkpoint custody fails closed for production without approved audit-checkpoint metadata; archive import `NOT_APPLICABLE` | `HS-SEC-0008` is closed for local directory-bundle verification. Continue production DR/custody closure for `HS-SEC-0016`; keep `0022` not applicable unless an archive extractor is introduced; use small synthetic artifacts only; any future archive extractor reopens Campaign N |
| O — Logging/detection/audit | Auth/policy/xDS/SDS/cert/key/DNS/approval/restore/import events, injection/control chars, redaction, correlation/order/tamper, alert delivery/flood | `node --test test/audit.test.js test/logger.test.js test/redaction.test.js test/cp4-auth.test.js test/db-policy.test.js test/cp6-observability.test.js test/alert-webhook-security.test.js`; CP6 alert/telemetry smokes | HXV1-M2-033 makes BFF session create/revoke audit persistence fail closed, verifies fixture-login audit failure returns safe 503 without a cookie, and adds append-only audit-history guards; HXV1-M2-034 verifies redacted tamper-evident checkpoint creation and mismatch detection through `hexshield audit`; HXV1-M2-036 verifies protected runtime audit export authorization, retention bounds, count bounds, and redacted details; HXV1-M2-037 verifies bounded alert webhook ingestion, retained-history capping, stable malformed-input errors, and optional token-reference auth; prior telemetry runtime historical; broader alert abuse and event-coverage completeness remain incomplete | Continue `HS-SEC-0006` for comprehensive security-event coverage, crash/restart proof, production checkpoint custody, and independent QA/UAT; `0007` is local `FIXED_DEV`; continue independent QA/UAT and production approval only |
| P — Availability/bounded robustness | Bodies/headers/depth/filter/page, login/state, rotations/activations, queue/DB pool, xDS/SDS reconnect/NACK, dependency timeout, slow/malformed peers, alert/probe concurrency | `node --test test/security-performance.test.js test/alert-webhook-security.test.js`; `npm run qa:sp:m3`; `node --test test/oidc-flow.test.js test/cp4-auth.test.js`; benchmark scripts | Public API/state bounds `IMPLEMENTED`; HXV1-M2-029 implements OIDC fetch timeout and response-size bounds; worker side-effect lease/retry race protection `IMPLEMENTED`; HXV1-M2-037 implements alert webhook body/time/batch/retention bounds; HXV1-M2-039 implements probe run-once single-flight/deadline controls and xDS parser size/time bounds; HXV1-M2-040 implements local BFF malformed-input stable errors; other internal dependency cases remain incomplete | Keep `HS-SEC-0001` and `HS-SEC-0017` local fixed; keep `0007` at local `FIXED_DEV` pending recovery assertions, independent retest, QA/UAT, and production approval; no unbounded DoS |

## Finding-to-test obligations

| Finding group | Required original-path reproduction | Required negative regression and retest |
| --- | --- | --- |
| `HS-SEC-0001`–`0004` | Local OIDC redirect/slow peer; non-lab fixture auth; route/resource/approval bypass; caller-asserted DNS evidence | `HS-SEC-0001` local browser-binding and bounded-fetch regressions are implemented by HXV1-M2-029; `HS-SEC-0002` local lab guard is implemented; `HS-SEC-0003` route/action/actor/idempotency remediation is implemented by HXV1-M2-031 and local published-operation inventory/application-scope/approval-generation-digest checks are implemented by HXV1-M2-032; `HS-SEC-0004` local trusted DNS observer boundary is implemented by HXV1-M2-030. Remaining work: independent QA/UAT, production Keycloak/OPA governance evidence, and live HexDNS authoritative proof. |
| `HS-SEC-0005`–`0007` | Malformed/credentialed/mismatched backend URL; runtime-role audit mutation; oversized/slow/concurrent internal calls | `HS-SEC-0005` fixed in local developer evidence with strict parsed HTTPS URL and backend DNS identity binding. `HS-SEC-0007` is locally remediated by HXV1-M2-037 for alert webhook body/time/batch/retention/auth and stable malformed-input errors, by HXV1-M2-039 for probe run-once concurrency/deadline plus xDS JSON body/media/time bounds, and by HXV1-M2-040 for BFF malformed cookie/role/route stable errors. Remaining work: independent retest, QA/UAT, and production approval. |
| `HS-SEC-0008`–`0011` | Mutate a non-manifest release artifact; add unmanifested/link member; inspect SBOM/provenance/Helm coverage; match official advisories | `HS-SEC-0008` local directory-bundle verification now rejects byte/member/link changes through signed verification. Remaining work: standard schema validation, all images covered, patched Envoy/Keycloak runtime and applicable attack replay. |
| `HS-SEC-0012`–`0014` | Attempt boolean read across identities; NACK normal candidate then restart; invented/stale/cross-node nonce | Only owning service can read; rejected candidate never LKG; exact issued response binding survives restart |
| `HS-SEC-0015`–`0018` | DB transport/role inspection; restore omitted security state; lease-expiry external effect; invalid/mismatched publish | `HS-SEC-0015` and `HS-SEC-0017` closed local dev; continue complete restore block/new generation for `HS-SEC-0016`; `HS-SEC-0018` is partially remediated by HXV1-M2-038 with SDS pre-promotion material validation and PKI validate-before-publication ordering, by HXV1-M2-041 with SDS generation manifests plus persistence-failure rollback, by HXV1-M2-043 with gateway serverAuth EKU plus configured trust-chain validation, by HXV1-M2-044 with optional required-owner UID validation, and by HXV1-M2-045 with PKI runtime artifact staging plus pre-promotion failure preservation proof, but production custody-provider proof, concurrent reader old-or-new set proof, crash proof after first final-path rename or a stronger generation-pointer design, independent QA/UAT, and production approval remain pending |
| `HS-SEC-0019`–`0020` | Reachability matrix; Compose start while default ports are occupied by unrelated project | Network deny/allow matrix; safe environment-configured publications start without touching the owner project |
| `HS-SEC-0021` | Project-scoped synthetic external-OPA HTTPS/mTLS client, deadline, response-bound/schema, default-deny, and audit/runtime reproduction | HXV1-M2-042 local positive and negative regression passed through the public API; production topology, trust, signing custody, HA/failover, independent QA/UAT, and approval remain `BLOCKED_EXTERNAL` |
| `HS-SEC-0022` | Confirm no reachable archive extraction/import | `NOT_APPLICABLE`; add a release gate that forces reassessment if an importer appears |
| `HS-SEC-0023`–`0024` | HTTP edge corpus; session fixation/replay/revocation/logout/browser storage matrix | Permanent gateway/browser/API cases, current-head runtime replay, then independent review |
| `HS-SEC-0025` | Reproduce pinned source/history/dependency/SBOM and ten exact image scans; preserve redacted output, exact snapshot metadata, and cross-tool differences | Finish image advisory triage and release integration; execute bounded dynamic tools in their campaigns; scanner silence or unreviewed match counts alone can never close or open a vulnerability |
| `HS-SEC-0026` | Establish exact step-ca/Go build identity, keep the CA listener off host-published ports, and safely exercise the configured project-scoped TLS 1.3 KeyUpdate path under a strict connection/resource budget | HXV1-M2-013 containment gate passes. HXV1-M2-017 approved local rebuild metadata passes for `step-ca` and `step` built with Go 1.26.2, CP2 issuance/restart replay passes on the rebuilt image, HXV1-M2-018 removes the unused affected `step-kms-plugin` binary with zero GO-2026-4870/CVE-2026-32283 scanner rematches, HXV1-M2-019 proves rebuilt-image renewal runtime behavior with renewed SDS served-serial rotation plus invalid-renewed-material NACK retention, and HXV1-M2-020 proves the bounded upstream Go multiple-KeyUpdate regression plus final binary metadata. Final closure still requires independent QA/UAT and production approval. |
| `HS-SEC-0027`–`0028` | Confirm support status, exact installed packages, configured paths, and official-advisory applicability for Grafana/Alpine and each observability binary | Every replacement is a reviewed current upstream immutable pin with its actual support status recorded; rescans are manually dispositioned; dashboards, scrape, alert, OTLP, restart, and redaction flows pass |
| `HS-SEC-0029` | Prove reference service commands do not use package-manager tooling or affected global dependencies | HXV1-M2-014 rendered-Compose gate passes with direct `node` service commands and the global npm tree hidden by noexec tmpfs in every Node service. HXV1-M2-015 moves services to the approved pinned-base HexShield Node runtime image, removes npm/npx/yarn/pnpm/corepack, passes Docker-backed runtime unavailability probes for all 11 rendered Node services, and passes CP2/CP3 runtime smokes. HXV1-M2-016 adds `npm run qa:node-runtime-image:rescan`; Syft reports zero package-manager components, Trivy reports zero vulnerabilities and zero secret candidates, and Grype reports zero package-manager-related matches. |
| `HS-SEC-0030` | Confirm the exact OPA build, enabled components, input paths, and package-advisory applicability | Reviewed-current-upstream digest-pinned OPA passes rescan, policy, signed-bundle, rollback, undefined/deny, outage, and restart regression |

## Exact scanner pinset and reproduction contracts

The following contracts reproduce the executed source/history scans without
installing scanner binaries in HexShield images or dependencies. Run them only
from the repository root. Raw output may exist only beneath the mode-700
temporary directory; it must never be written to the repository or printed to
evidence. Only the stated allowlisted fields and aggregate counts may be copied
into `evidence/security/scanners/SEC-M1-SCANNER-SUMMARY.json`.

| Tool | Immutable execution/freshness pin | Status |
| --- | --- | --- |
| Semgrep CE 1.172.0 | `semgrep/semgrep@sha256:65dcd4408adda7c183a6b4550cb1e9b19f7f627a6fbb7e0559bd466bedc44d7b`; rules commit `40b8c63f75dc7c22c8a77482d73bfb864b146f7e` | `EXECUTED` |
| Gitleaks 8.30.1 | `zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` | `EXECUTED` |
| TruffleHog 3.96.0 | `trufflesecurity/trufflehog@sha256:aa821cf4ace8861c7d096d83818cdf7bb9719028a52d37a52eaad44086a52577` | `EXECUTED` offline with update and verification disabled |
| Trivy 0.73.0 | `aquasec/trivy@sha256:7cced7cae583819fc7806d4cbc0dbbc7cad18b99f7d3e235192e6da8c091045c`; DB OCI `sha256:3d9ac2dcf97e923fad3065ddb2262b0790426a7f87b3ec06b70462dc7b5ddc6a`; checks OCI `sha256:a55ef4122a1683407bb0f85cbfa95b5b4622376292463b908f71230ae1534b02`; Java DB OCI `sha256:8a8e6f28332f81c09f8cd575f8fda8b1c30fb5fe4c30f7f55ce06a01a6cc93c7`, updated `2026-08-03T01:24:02.348348214Z`, file `sha256:37d20897c8027d1831285676276e1142dd97446bd9d6989db532583b32dcf91c` | `EXECUTED` offline source and ten-image scans; image matches `EXECUTED_REQUIRES_OFFICIAL_ADVISORY_TRIAGE` |
| Grype 0.116.1 | `anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db`; DB schema 6.1.9 snapshot source `sha256:f262605b2343e2e6dd336f8def08eb60fc6f89932a14d3831c40e7b9ed7e9396` | `EXECUTED` offline source and ten-image scans; image matches `EXECUTED_REQUIRES_OFFICIAL_ADVISORY_TRIAGE` |
| OSV-Scanner 2.4.0 | `ghcr.io/google/osv-scanner@sha256:5116601dedc01c1c580eb92371883ec052fc4c13c3fbc109d621a63ac416d475`; live `osv.dev` retrieval | `EXECUTED`; mutable-live-source limitation |
| Syft 1.50.0 | `anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026` | `EXECUTED` source SBOM |
| Cosign 3.1.2 | `gcr.io/projectsigstore/cosign@sha256:d91bc4e7e95e8d2f549c747a72dc174f90579e410a1695f57f686674f84ce849` | `PINNED_AVAILABLE_NOT_EXECUTED`; production verification `BLOCKED_EXTERNAL` |
| ZAP 2.17.0 | `ghcr.io/zaproxy/zaproxy@sha256:8d387b1a63e3425beef4846e39719f5af2a787753af2d8b6558c6257d7a577a2` | `PINNED_AVAILABLE_NOT_EXECUTED` |
| testssl.sh 3.2.4 | `drwetter/testssl.sh@sha256:c1a54a31bb596e09f79f91823468512e9c0794eb522340ff228875971514695c` | `PINNED_AVAILABLE_NOT_EXECUTED` |
| h2spec 2.6.0 | `summerwind/h2spec@sha256:5f4a65c30cae8569558ced048b4bfe0dcf01a221e36767ae504ccd8348a7aeb0` | `PINNED_AVAILABLE_NOT_EXECUTED` |

### Common bounded setup and Semgrep rules

```sh
task_repo=$(git rev-parse --show-toplevel)
task_tools=$(mktemp -d /tmp/hexshield-sec-tools.XXXXXX)
chmod 700 "$task_tools"
mkdir -p "$task_tools/output" "$task_tools/cache/trivy/java-db" \
  "$task_tools/cache/grype"
chmod 700 "$task_tools/output" "$task_tools/cache" \
  "$task_tools/cache/trivy" "$task_tools/cache/trivy/java-db" \
  "$task_tools/cache/grype"

git clone --filter=blob:none --no-checkout \
  https://github.com/semgrep/semgrep-rules.git \
  "$task_tools/semgrep-rules"
git -C "$task_tools/semgrep-rules" checkout --detach \
  40b8c63f75dc7c22c8a77482d73bfb864b146f7e
test "$(git -C "$task_tools/semgrep-rules" rev-parse HEAD)" = \
  40b8c63f75dc7c22c8a77482d73bfb864b146f7e
```

### Semgrep CE

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 2g --cpus 2 \
  --pids-limit 512 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=512m \
  --mount type=bind,src="$task_repo",dst=/src,readonly \
  --mount type=bind,src="$task_tools/semgrep-rules",dst=/rules,readonly \
  --workdir /src \
  semgrep/semgrep@sha256:65dcd4408adda7c183a6b4550cb1e9b19f7f627a6fbb7e0559bd466bedc44d7b \
  semgrep scan --config /rules/javascript --config /rules/typescript \
  --config /rules/dockerfile --config /rules/yaml --metrics=off \
  --disable-version-check --json . >"$task_tools/output/semgrep.raw.json"

jq '{
  results: [(.results // [])[] | {
    check_id, path,
    start: {line: .start.line, column: .start.col},
    end: {line: .end.line, column: .end.col},
    severity: .extra.severity,
    confidence: .extra.metadata.confidence,
    impact: .extra.metadata.impact,
    likelihood: .extra.metadata.likelihood,
    cwe: .extra.metadata.cwe,
    owasp: .extra.metadata.owasp
  }],
  errors: [(.errors // [])[] | {code, level, type}],
  scanned_count: ((.paths.scanned // []) | length),
  skipped_count: ((.paths.skipped // []) | length)
}' "$task_tools/output/semgrep.raw.json" \
  >"$task_tools/output/semgrep.safe.json"
rm -f -- "$task_tools/output/semgrep.raw.json"
```

The sanitizer intentionally omits source excerpts and scanner messages. One
syntax warning means the scan is incomplete even though the other rules ran.

### Gitleaks

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 1g --cpus 2 \
  --pids-limit 256 \
  --mount type=bind,src="$task_repo",dst=/repo,readonly \
  --mount type=bind,src="$task_tools/output",dst=/output \
  --workdir /repo \
  zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  git --no-banner --redact=100 --report-format json \
  --report-path /output/gitleaks-redacted.json --exit-code 0

jq '[.[] | {
  RuleID, Description, File, StartLine, EndLine, StartColumn, EndColumn,
  Commit: ((.Commit // "")[0:12]), Tags, Fingerprint
}]' "$task_tools/output/gitleaks-redacted.json" \
  >"$task_tools/output/gitleaks.safe.json"
rm -f -- "$task_tools/output/gitleaks-redacted.json"
```

`Raw`, `Secret`, and `Match` are never retained, even though the scanner was
also configured for 100% redaction.

### TruffleHog

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 1g --cpus 2 \
  --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m \
  --mount type=bind,src="$task_repo",dst=/repo,readonly \
  trufflesecurity/trufflehog@sha256:aa821cf4ace8861c7d096d83818cdf7bb9719028a52d37a52eaad44086a52577 \
  git file:///repo --no-update --no-verification --json |
jq -c '{
  detector: .DetectorName,
  decoder: .DecoderName,
  verified: .Verified,
  verification_from_cache: .VerificationFromCache,
  file: .SourceMetadata.Data.Git.file,
  line: .SourceMetadata.Data.Git.line,
  commit: ((.SourceMetadata.Data.Git.commit // "")[0:12])
}' >"$task_tools/output/trufflehog.safe.jsonl"
```

The pipeline never persists `Raw` or `RawV2` and never contacts a real secret
provider.

### Trivy offline source scan

Before execution, populate `$task_tools/cache/trivy` from exactly
`ghcr.io/aquasecurity/trivy-db@sha256:3d9ac2dcf97e923fad3065ddb2262b0790426a7f87b3ec06b70462dc7b5ddc6a`
and
`ghcr.io/aquasecurity/trivy-checks@sha256:a55ef4122a1683407bb0f85cbfa95b5b4622376292463b908f71230ae1534b02`,
and populate its `java-db` cache directory from exactly
`ghcr.io/aquasecurity/trivy-java-db@sha256:8a8e6f28332f81c09f8cd575f8fda8b1c30fb5fe4c30f7f55ce06a01a6cc93c7`.
Verify DB update time `2026-08-03T14:43:04.772935128Z`, DB file
`sha256:5dce6a7b7d6596c8595a11f14a6f1ae6406bc4b1ed31dc6f6f3fe0494faa6ba7`,
and downloaded-policy metadata
`sha256:1583562f8b90ed2a071b99f0e5ffff6b57e4ceb6ca3e4796577b4e6a339eb74c`.
Verify Java DB update time `2026-08-03T01:24:02.348348214Z` and Java DB
file `sha256:37d20897c8027d1831285676276e1142dd97446bd9d6989db532583b32dcf91c`.
Acquire and unpack the Java DB OCI artifact only in the owner-only host-backed
`$task_tools/cache/trivy` tree, then remove its transport archive after the
file hash is verified. The bind-mounted `/cache/java-db` remains host-backed;
never place the Java DB archive in the scanner container's `/tmp` tmpfs, which
is transient scanner scratch only.

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 2g --cpus 2 \
  --pids-limit 512 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=1g \
  --mount type=bind,src="$task_repo",dst=/src,readonly \
  --mount type=bind,src="$task_tools/cache/trivy",dst=/cache \
  --workdir /src \
  aquasec/trivy@sha256:7cced7cae583819fc7806d4cbc0dbbc7cad18b99f7d3e235192e6da8c091045c \
  fs --cache-dir /cache --skip-db-update --skip-java-db-update \
  --skip-check-update --offline-scan \
  --disable-telemetry --skip-version-check --scanners vuln,misconfig,secret \
  --format json . >"$task_tools/output/trivy.raw.json"

jq '{results: [(.Results // [])[] | {
  target: .Target,
  vulnerabilities: [(.Vulnerabilities // [])[] | {
    id: .VulnerabilityID, title: .Title, severity: .Severity, status: .Status
  }],
  misconfigurations: [(.Misconfigurations // [])[] | {
    id: .ID, title: .Title, severity: .Severity, status: .Status,
    provider: .CauseMetadata.Provider,
    start_line: .CauseMetadata.StartLine,
    end_line: .CauseMetadata.EndLine
  }],
  secret_count: ((.Secrets // []) | length)
}]}' "$task_tools/output/trivy.raw.json" \
  >"$task_tools/output/trivy.safe.json"
rm -f -- "$task_tools/output/trivy.raw.json"
```

### Grype offline source scan

Before execution, populate `$task_tools/cache/grype` with DB schema 6.1.9 built
`2026-08-03T07:21:25Z`; verify snapshot source
`sha256:f262605b2343e2e6dd336f8def08eb60fc6f89932a14d3831c40e7b9ed7e9396`
and local DB
`sha256:5bb0025881e5b53ffefd74627399145b3a488febfd6f01ea067cfbcb891e7a79`.

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 3g --cpus 2 \
  --pids-limit 512 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=512m \
  --mount type=bind,src="$task_repo",dst=/src,readonly \
  --mount type=bind,src="$task_tools/cache/grype",dst=/root/.cache/grype \
  --workdir /src --env GRYPE_DB_AUTO_UPDATE=false \
  anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db \
  dir:/src --output json >"$task_tools/output/grype.raw.json"

jq '{matches: [(.matches // [])[] | {
  vulnerability_id: .vulnerability.id,
  severity: .vulnerability.severity,
  package: .artifact.name,
  version: .artifact.version,
  fix_state: .vulnerability.fix.state,
  fixed_versions: .vulnerability.fix.versions
}]}' "$task_tools/output/grype.raw.json" \
  >"$task_tools/output/grype.safe.json"
rm -f -- "$task_tools/output/grype.raw.json"
```

### Runtime-image archive cross-check

The eight-image Compose-runtime set is resolved from
`evidence/security/baseline/SEC-M1-CONTAINER-RUNTIME.json`, not from floating
tags. The scan expands those seven configured references and the local step-ca
effective image with the exact Keycloak and OPA images used by their
project-scoped runtime smokes:

| Scan name | Exact local image reference |
| --- | --- |
| `node-24-alpine` | `node:24-alpine@sha256:a0b9bf06e4e6193cf7a0f58816cc935ff8c2a908f81e6f1a95432d679c54fbfd` |
| `postgres-16-alpine` | `postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| `envoy-1.38.3` | `envoyproxy/envoy:v1.38.3@sha256:5f7c43e1147412fdb3af578c651c67478a3df818eae89d2261e707e06c209cdb` |
| `prometheus-2.55.1` | `prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3` |
| `alertmanager-0.27.0` | `prom/alertmanager:v0.27.0@sha256:e13b6ed5cb929eeaee733479dce55e10eb3bc2e9c4586c705a4e8da41e5eacf5` |
| `grafana-11.3.1` | `grafana/grafana:11.3.1@sha256:fa801ab6e1ae035135309580891e09f7eb94d1abdbd2106bdc288030b028158c` |
| `otel-collector-0.115.1` | `otel/opentelemetry-collector-contrib:0.115.1@sha256:d2da12c4336a79758826700be9e21ecf4a9f7d945b7f8a58ba55ee3fa45427c8` |
| `step-ca-0.30.2-derived` | Local effective image `sha256:1a7724ffd09790cd1b917174abe335a6b365ab9dc0a86e4ccf194124d0c84640`, built from the pinned step-ca base recorded in the runtime manifest |
| `keycloak-26.4.7-smoke` | `quay.io/keycloak/keycloak:26.4.7@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007`, used by the project-scoped Keycloak OIDC runtime smoke |
| `opa-1.11.1-static-smoke` | `openpolicyagent/opa:1.11.1-static@sha256:81f591a7d2173fd8db7bbdcc266f3410c725eb5e8954662dc07df7c6181d3df6`, used by the project-scoped OPA policy and signed-bundle runtime smokes |

The function below enumerates every literal table value. Do not substitute a
floating tag or a different local image.

```sh
mkdir -p "$task_tools/image-tars"
chmod 700 "$task_tools/image-tars"

scan_hexshield_image() {
  name=$1
  image=$2
  docker image save --output "$task_tools/image-tars/$name.tar" "$image"

  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --memory 3g --cpus 2 \
    --pids-limit 512 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=1g \
    --mount type=bind,src="$task_tools/image-tars/$name.tar",dst=/scan/image.tar,readonly \
    --mount type=bind,src="$task_tools/cache/trivy",dst=/cache \
    aquasec/trivy@sha256:7cced7cae583819fc7806d4cbc0dbbc7cad18b99f7d3e235192e6da8c091045c \
    image --input /scan/image.tar --cache-dir /cache --skip-db-update \
    --skip-java-db-update --offline-scan --disable-telemetry \
    --skip-version-check \
    --scanners vuln,secret --format json \
    >"$task_tools/output/trivy-$name.raw.json"

  jq '{results: [(.Results // [])[] | {
    target: .Target,
    vulnerabilities: [(.Vulnerabilities // [])[] | {
      id: .VulnerabilityID,
      package: .PkgName,
      installed: .InstalledVersion,
      fixed: .FixedVersion,
      severity: .Severity,
      status: .Status
    }],
    secrets: [(.Secrets // [])[] | {
      rule_id: .RuleID,
      category: .Category,
      severity: .Severity,
      title: .Title,
      start_line: .StartLine,
      end_line: .EndLine
    }]
  }]}' "$task_tools/output/trivy-$name.raw.json" \
    >"$task_tools/output/trivy-$name.safe.json"
  rm -f -- "$task_tools/output/trivy-$name.raw.json"

  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --memory 3g --cpus 2 \
    --pids-limit 512 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=512m \
    --mount type=bind,src="$task_tools/image-tars/$name.tar",dst=/scan/image.tar,readonly \
    --mount type=bind,src="$task_tools/cache/grype",dst=/cache,readonly \
    --env GRYPE_DB_AUTO_UPDATE=false --env GRYPE_CHECK_FOR_APP_UPDATE=false \
    --env GRYPE_DB_CACHE_DIR=/cache/db \
    anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db \
    docker-archive:/scan/image.tar --output json \
    >"$task_tools/output/grype-$name.raw.json"

  jq '{matches: [(.matches // [])[] | {
    vulnerability_id: .vulnerability.id,
    severity: .vulnerability.severity,
    namespace: .vulnerability.namespace,
    package: .artifact.name,
    installed: .artifact.version,
    package_type: .artifact.type,
    fix_state: .vulnerability.fix.state,
    fixed_versions: .vulnerability.fix.versions
  }]}' "$task_tools/output/grype-$name.raw.json" \
    >"$task_tools/output/grype-$name.safe.json"
  rm -f -- "$task_tools/output/grype-$name.raw.json"
  rm -f -- "$task_tools/image-tars/$name.tar"
}

scan_hexshield_image node-24-alpine \
  'node:24-alpine@sha256:a0b9bf06e4e6193cf7a0f58816cc935ff8c2a908f81e6f1a95432d679c54fbfd'
scan_hexshield_image postgres-16-alpine \
  'postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777'
scan_hexshield_image envoy-1.38.3 \
  'envoyproxy/envoy:v1.38.3@sha256:5f7c43e1147412fdb3af578c651c67478a3df818eae89d2261e707e06c209cdb'
scan_hexshield_image prometheus-2.55.1 \
  'prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3'
scan_hexshield_image alertmanager-0.27.0 \
  'prom/alertmanager:v0.27.0@sha256:e13b6ed5cb929eeaee733479dce55e10eb3bc2e9c4586c705a4e8da41e5eacf5'
scan_hexshield_image grafana-11.3.1 \
  'grafana/grafana:11.3.1@sha256:fa801ab6e1ae035135309580891e09f7eb94d1abdbd2106bdc288030b028158c'
scan_hexshield_image otel-collector-0.115.1 \
  'otel/opentelemetry-collector-contrib:0.115.1@sha256:d2da12c4336a79758826700be9e21ecf4a9f7d945b7f8a58ba55ee3fa45427c8'
scan_hexshield_image step-ca-0.30.2-derived \
  'sha256:1a7724ffd09790cd1b917174abe335a6b365ab9dc0a86e4ccf194124d0c84640'
scan_hexshield_image keycloak-26.4.7-smoke \
  'quay.io/keycloak/keycloak:26.4.7@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007'
scan_hexshield_image opa-1.11.1-static-smoke \
  'openpolicyagent/opa:1.11.1-static@sha256:81f591a7d2173fd8db7bbdcc266f3410c725eb5e8954662dc07df7c6181d3df6'
```

The executed aggregate sanitized-precursor hashes are Trivy
`f76dc87a756207309cf9c2e219c25b39fe08591d4ad42d67c035955b93ce9575`
and Grype
`c8e1b2504d22ad3eb7c5edd2765bfa6a1f9b2aaa22fafd0d10061c78ed50917b`.
The image matches require official-advisory applicability and reachability
triage; cross-tool counts are not interchangeable or self-confirming.

### OSV-Scanner live-source lockfile scan

```sh
docker run --rm --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 1g --cpus 2 \
  --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m \
  --mount type=bind,src="$task_repo",dst=/src,readonly \
  --workdir /src \
  ghcr.io/google/osv-scanner@sha256:5116601dedc01c1c580eb92371883ec052fc4c13c3fbc109d621a63ac416d475 \
  scan source --lockfile package-lock.json --format json \
  >"$task_tools/output/osv.raw.json"
```

This one command intentionally needs network access to `osv.dev`. Its result is
dated, mutable live-source evidence rather than a frozen-database reproduction.
Persist only package/result counts and vulnerability identifiers after review,
then delete `osv.raw.json`.

### Syft source SBOM

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 2g --cpus 2 \
  --pids-limit 512 --tmpfs /tmp:rw,nosuid,nodev,noexec,size=256m \
  --mount type=bind,src="$task_repo",dst=/src,readonly \
  anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026 \
  dir:/src --output cyclonedx-json >"$task_tools/output/syft.cdx.json"
shasum -a 256 "$task_tools/output/syft.cdx.json"
```

The executed output hash was
`98b2c5ada47bed56ffd956632b39bc3e759a236c05092f9ea8ae946140735678`.
Only component/dependency counts and this hash are retained in the SEC-M1
aggregate; the temporary SBOM is not represented as release-integrated proof.

### Temporary-output cleanup

After sanitized counts/hashes are reconciled with the aggregate, validate the
generated path before removing the exact temporary workspace:

```sh
test "$(dirname -- "$task_tools")" = /tmp
case "$(basename -- "$task_tools")" in
  hexshield-sec-tools.*) ;;
  *) exit 1 ;;
esac
rm -rf -- "$task_tools"
unset task_tools task_repo name image
```

This cleanup must not be generalized to another path or Docker project.

### Deferred trust and dynamic tools

Cosign is pinned but no artifact-verification invocation ran. Production
verification cannot be authored until exact artifact digests, offline
bundles/trust roots, identity/issuer policy, signing custody, and key-rotation
rules are approved; that work remains `BLOCKED_EXTERNAL`.

ZAP, testssl.sh, and h2spec are pinned and available, but no target command is
authorized until an exact project-owned local endpoint, ownership check,
bounded policy, and output-redaction contract are recorded. They remain
`PINNED_AVAILABLE_NOT_EXECUTED`; no dynamic scan result is claimed.

## SEC-M4 qualification gate

SEC-M4 is successful only when all applicable rows above have current-HEAD
evidence and the following execute without hiding skips:

```text
npm test
npm run qa:security:full
npm run qa:failure:full
npm run qa:worker:runtime
npm run qa:restore:runtime
npm run qa:restore:checkpoint-custody
npm run qa:browser:full
npm run qa:docker:hardening
npm run qa:supply-chain
npm run qa:sp:m1
npm run qa:sp:m2
npm run qa:sp:m3
npm run qa:sp:m4
npm run secret-scan
npm run tracker:validate
npm run evidence:findings:validate
npm run evidence:security-findings:validate
npm run lint
npm run fmt
npm run build
npm run ga-readiness
git diff --check
```

The dedicated `HS-SEC-*` evidence validator must also pass. Any pinned tool
without a completed target run remains `PINNED_AVAILABLE_NOT_EXECUTED`; any live
integration or human gate still absent remains `BLOCKED_EXTERNAL` or
`HUMAN_SIGNOFF_PENDING`. Those labels do not excuse an open technically
unblocked P0/P1 or an unaccepted P2.
