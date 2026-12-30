# HexShield Security Audit Report

Status: `SEC-M1_BASELINE`; adversarial confirmation and remediation are in
progress

Assessment date: 2026-08-03 (Asia/Kolkata)

Product version: `0.17.2-s17c`

Starting branch: `main`

Starting commit: `63cc2bd6de13a992ab2117f65a7d5d8d0a26f5e6`

Current maturity decision: `NOT_MATURE`

This is the canonical report for the SEC-M1 through SEC-M4 campaign. It is a
living assessment record, not a production approval and not a claim that no
vulnerabilities exist. Finding JSON files, executed command output, and runtime
inspection outrank this narrative when evidence conflicts.

## Authorization and scope

The assessment is authorized only for this repository and project-scoped local
resources created from it. Disposable local databases, local HexShield Docker
projects, test CAs, fixtures, synthetic identities, and reserved names such as
`app.hexshield.test` are in scope.

Production systems, public Internet targets, real customer systems or data,
real credentials, real private keys, unrelated host services, sibling Docker
projects, direct PowerDNS access, direct HexDNS PostgreSQL access, and zone-file
writes are out of scope. Testing is bounded and non-destructive. A test stops if
it could cross that boundary.

## Evidence labels

| Label | Meaning in this report |
| --- | --- |
| `IMPLEMENTED` | Reachable source or configuration implements the named control; this alone is not runtime proof. |
| `RUNTIME_VERIFIED` | The exact behavior was executed against the identified local runtime and produced sanitized evidence. Historical runtime evidence is identified as such and is not silently promoted to current-HEAD proof. |
| `FIXTURE_ONLY` | The behavior used a deterministic test double, in-process harness, or simulated integration. It is not live-service evidence. |
| `BLOCKED_EXTERNAL` | Completion requires infrastructure, credentials, custody, topology, or an authority outside the authorized local campaign. |
| `HUMAN_SIGNOFF_PENDING` | Automated evidence exists, but independent human QA, UAT, risk acceptance, or production approval does not. |
| `ACCEPTED_RISK` | A named authorized role accepted the risk with date and expiry. No SEC-M1 risk has this label. |
| `NOT_APPLICABLE` | The capability or reachable attack path does not exist in the assessed build; this is not a pass for a future capability. |
| `NOT_YET_TESTED` | The required attack or retest has not executed. |
| `TOOLING_UNAVAILABLE` | The named tool was absent; no pass is claimed. |
| `EXECUTED` | The pinned scanner invocation ran; its bounded result still requires the stated scope and disposition. |
| `EXECUTED_REQUIRES_OFFICIAL_ADVISORY_TRIAGE` | The pinned scanner ran, but its matches have not completed official-advisory applicability and reachability review and are not confirmed vulnerabilities. |
| `PINNED_AVAILABLE_NOT_EXECUTED` | An exact immutable tool pin exists, but no target invocation/result is claimed. |

## Starting-state verification

| Item | Observed baseline | Evidence class |
| --- | --- | --- |
| Repository | `/Users/anuragkumar/Desktop/HexTool/HexShield`; branch `main`; upstream `origin/main`; reference `a85db6d` is an ancestor, not HEAD | `RUNTIME_VERIFIED` command output, summarized in `evidence/security/baseline/SEC-M1-BASELINE.json` |
| Starting HEAD | `63cc2bd6de13a992ab2117f65a7d5d8d0a26f5e6` | `RUNTIME_VERIFIED` |
| Pre-existing worktree changes | `.DS_Store` and `evidence/execution/CURRENT_STATE.json` were modified before SEC-M1 and were not edited or reverted by the campaign | `RUNTIME_VERIFIED` |
| Runtime toolchain | Node `24.12.0`, npm `11.6.2`, Docker Engine `29.5.3`, Compose `5.1.4`, OpenSSL `3.6.1`, jq `1.7.1`; host `psql` unavailable | `RUNTIME_VERIFIED` |
| Initial Docker state | No HexShield containers, networks, or volumes were present | `RUNTIME_VERIFIED` |
| Reference Compose attempt | The reference topology previously hard-coded loopback publications including `15432` and `18080`. Startup stopped before application runtime when `15432` was confirmed to be owned by an unrelated sibling project. HXV1-M2-023 parameterizes every host-published port with loopback defaults and adds a default/alternate Compose render contract gate; HXV1-M2-025 adds an exact local-image preflight for the full alternate-port runtime retest. | `RUNTIME_VERIFIED` reproduction of `HS-SEC-0020`; HXV1-M2-025 is `BLOCKED_EXTERNAL` until exact pinned Grafana, OpenTelemetry Collector, Alertmanager, and Prometheus images are imported or built locally and full alternate-port runtime retest passes |
| Isolated current-HEAD Docker baseline | Project `hexshield-sec-m1` used the unmodified reference definition plus an unretained, port-only override because `15432` was occupied. No application, image, network, mount, identity, capability, or security-option setting was overridden. Across the `pki`, `gateway`, `observability`, and `ha` profiles, 18 containers were inspected: 17 were running and one initializer exited zero; all 11 declared health checks were healthy and six services without declared checks were running. | `RUNTIME_VERIFIED` local dev/lab startup and configuration inspection only |
| Runtime hardening observations | Every host publication was loopback-only; every root filesystem was read-only; every container set no-new-privileges and a nonzero memory limit. All services shared one bridge, and every container lacked PID and CPU limits. Recorded capability/identity exceptions were bounded to the database image entrypoint and the exited PKI initializer. | `RUNTIME_VERIFIED` inspection; behavior, reachability, key custody, and production suitability remain unproven |
| Isolated runtime cleanup | Zero project containers, networks, or volumes remained; the temporary override was removed; the unrelated sibling network remained present and untouched. | `RUNTIME_VERIFIED` project-scoped cleanup |
| Historical Docker evidence | Existing CP3/CP4/CP6 evidence records developer runtime behavior at ancestor commits | `RUNTIME_VERIFIED` historically; not current-HEAD independent retest |

The baseline manifests are
`evidence/security/baseline/SEC-M1-BASELINE.json` and
`evidence/security/baseline/SEC-M1-CONTAINER-RUNTIME.json`. They must remain
sanitized and must not contain raw credentials, private keys, session material,
DNS-01 TXT values, or Authorization headers.

## Starting-HEAD regression commands and results

These commands were executed before campaign-authored documentation, evidence,
schema, and tracker changes. They establish starting-HEAD regression health,
not full Campaign A-through-P coverage.

| Command | Result | Evidence interpretation |
| --- | --- | --- |
| `npm test` | 350 tests: 348 passed, 0 failed, 2 skipped because disposable PostgreSQL environment variables were absent | `IMPLEMENTED`; broad unit/contract baseline. The skipped worker/restore paths were subsequently exercised by their dedicated runtime gates. |
| `npm run lint` | Passed | `IMPLEMENTED` source check |
| `npm run fmt` | Passed | `IMPLEMENTED` formatting check |
| `npm run build` | Passed | `IMPLEMENTED` build/lint alias check |
| `npm run secret-scan` | Passed | `IMPLEMENTED`; repository pattern scan, not proof that no secret exists anywhere |
| `npm run tracker:validate` | Passed for 202 pre-campaign rows | `IMPLEMENTED`; starting-state Markdown/CSV/JSON tracker reconciliation |
| `npm run evidence:findings:validate` | Passed for 20 legacy finding files | `IMPLEMENTED`; legacy evidence only |
| `npm run ga-readiness` | Passed its validation logic; live HexDNS L4, custody, human, and production gates remained open | `IMPLEMENTED`; no readiness promotion |
| `git diff --check` | Passed | `IMPLEMENTED` whitespace check |
| `npm audit --omit=dev --json` | 0 known advisories across 93 production packages; 4 dev packages and 98 total packages reported | `RUNTIME_VERIFIED` advisory query at execution time; does not cover container OS packages or future advisories |
| `npm run qa:supply-chain` | Passed repository checks with external-tool gaps | `IMPLEMENTED`; this starting-state gate preceded the separately recorded pinned scanner execution |
| `npm run qa:docker:hardening` | Passed static Compose assertions | `IMPLEMENTED`; this gate itself is static, with separate current-HEAD inspection recorded below |
| `npm run qa:sp:m1` | 87 focused tests passed | `IMPLEMENTED` local automated evidence |
| `npm run qa:sp:m2` | Worker runtime 8 passed, restore runtime 2 passed, and 63 focused tests passed using disposable PostgreSQL | `RUNTIME_VERIFIED` for those local database cases |
| `npm run qa:sp:m3` | 21 focused tests passed | `IMPLEMENTED`; prior performance targets remain provisional |
| `npm run qa:sp:m4` | Aggregate passed: broad regression, lint, format, redaction, browser, Docker-static, supply-chain, and tracker gates; Playwright ran 2 passing Chromium workflows | Mixed `IMPLEMENTED` and `FIXTURE_ONLY`; it is not independent QA or production evidence |

## SEC-M1 control and runtime validation

The following validation ran after campaign-authored documentation, evidence,
schema, and tracker changes existed in the worktree. The product implementation
and checked-out commit remained the starting commit, but these are SEC-M1
control results rather than pristine starting-HEAD results.

| Validation | Result | Evidence interpretation |
| --- | --- | --- |
| `npm run evidence:security-findings:validate` | Passed for 30 `HS-SEC-*` records | `IMPLEMENTED`; JSON Schema lifecycle and evidence-safety validation |
| `node --test test/security-finding-evidence.test.js` | 27 passed, 0 failed | `IMPLEMENTED`; positive, negative, mapping, redaction, lifecycle, closure, and blocker validator coverage |
| `npm run tracker:validate` | Passed for 207 rows after SEC macro and confirmed-finding reconciliation | `IMPLEMENTED`; campaign-state Markdown/CSV/JSON tracker reconciliation |
| `npm run fmt`; `npm run secret-scan`; `git diff --check` | Passed after the focused SEC-M1 documentation correction | `IMPLEMENTED`; formatting, bounded repository pattern scan, and whitespace checks only |
| Project-scoped current-HEAD Compose inspection | 18 containers inspected; 17 running, one initializer exited zero, 11 declared health checks healthy, six no-health-check services running; configured and effective image identities, users, capabilities, security options, mounts, publications, resource limits, and network attachments recorded | `RUNTIME_VERIFIED` local dev/lab startup and configuration only; no black-box attack result is inferred |
| Project-scoped cleanup | No `hexshield-sec-m1` container, network, volume, or temporary override remained | `RUNTIME_VERIFIED`; unrelated sibling resources were not changed |
| Semgrep CE 1.172.0 with pinned rules | Immutable image plus `semgrep-rules` commit `40b8c63f75dc7c22c8a77482d73bfb864b146f7e` scanned 492 tracked files with 319 rules: 98 results (36 informational and 62 warning) and one syntax warning. Review categorized them as 33 template-indicator false positives, 24 Node `replaceAll` compatibility warnings, 19 escaped/non-HTML template audits, nine bounded/linear ReDoS audits, seven stringify-key false positives, three escaped/constant dynamic-regexp false positives, and three `escapeHtml` sanitizer audits. | `EXECUTED`; no new confirmed weakness from reviewed results, but the syntax warning leaves scan coverage incomplete |
| Pinned history secret scans | Gitleaks 8.30.1 reported 15 generic-API-key results—13 historical test/fixture paths and two current intentional test inputs; TruffleHog 3.96.0 reported two unverified URI candidates in historical test files | `EXECUTED`; Gitleaks output was 100% redacted, TruffleHog ran offline without provider verification, and `Raw`/`RawV2` were not persisted; no new confirmed secret exposure was established |
| Pinned dependency and source scans | Trivy 0.73.0 offline source scan reported zero vulnerabilities, one low `DS-0026` Dockerfile-healthcheck result, and zero secret candidates; Grype 0.116.1 offline source scan reported zero findings; OSV-Scanner 2.4.0 queried 98 lockfile packages and returned zero results | `EXECUTED`; review rejected `DS-0026` because the reference Compose file defines the step-ca health check; Trivy's Java DB came from OCI `sha256:8a8e6f28332f81c09f8cd575f8fda8b1c30fb5fe4c30f7f55ce06a01a6cc93c7`, updated `2026-08-03T01:24:02.348348214Z`, with database file `sha256:37d20897c8027d1831285676276e1142dd97446bd9d6989db532583b32dcf91c`; Trivy/Grype snapshots are time-bounded without a formal maximum-age policy or independent freshness attestation; OSV used a mutable live API |
| Pinned source SBOM | Syft 1.50.0 emitted CycloneDX 1.7 with 96 components and 47 dependency relationships; output hash `sha256:98b2c5ada47bed56ffd956632b39bc3e759a236c05092f9ea8ae946140735678` | `EXECUTED`; useful source inventory, but not proof of the release, images, Helm content, offline artifacts, provenance, or root-graph completeness |
| Ten pinned image scans | Offline Trivy/Grype high-plus-critical match counts respectively: Node 24 Alpine 5/5; PostgreSQL 16 Alpine 15/0; Envoy 1.38.0 2/11; Prometheus 2.55.1 82/53; Alertmanager 0.27.0 76/51; Grafana 11.3.1 103/87; OpenTelemetry Collector 0.115.1 58/50; step-ca 0.30.2-derived local image 113/115. The Keycloak 26.4.7 smoke image sanitized totals were 222 Trivy matches, including 63 high-plus-critical, and 223 Grype matches, including 59 high-plus-critical. The OPA 1.11.1-static smoke image totals were 69 Trivy matches, including 40 high-plus-critical, and 37 Grype matches, including 24 high-plus-critical. These are the eight Compose-runtime images plus the exact Keycloak and OPA smoke images. Every Trivy image secret-candidate count was zero. Sanitized precursors hash to Trivy `sha256:f76dc87a756207309cf9c2e219c25b39fe08591d4ad42d67c035955b93ce9575` and Grype `sha256:c8e1b2504d22ad3eb7c5edd2765bfa6a1f9b2aaa22fafd0d10061c78ed50917b`. | `EXECUTED_REQUIRES_OFFICIAL_ADVISORY_TRIAGE`; counts are scanner matches, not confirmed vulnerabilities. PostgreSQL differs sharply across tools, Envoy includes official fix-available matches, and Grafana reports Alpine 3.20.3 EOL/incomplete coverage; official-advisory applicability and reachability review is in progress. |
| Cosign and dynamic-tool readiness | Exact immutable images were resolved for Cosign 3.1.2, ZAP 2.17.0, testssl.sh 3.2.4, and h2spec 2.6.0 | All four are `PINNED_AVAILABLE_NOT_EXECUTED`; Cosign production trust additionally remains `BLOCKED_EXTERNAL` |

The original starting-state manifest records these tools as absent before their
pinned images were acquired. The later sanitized scanner aggregate at
`evidence/security/scanners/SEC-M1-SCANNER-SUMMARY.json` supersedes that
availability snapshot for SEC-M1 execution status and is classified
`LOCAL_AUTOMATED_PARTIAL`. `SECURITY_TEST_MATRIX.md` records exact reproduction
contracts. Raw potential-secret values and source snippets are not repository
evidence.

The completed source/history review opened no new confirmed vulnerability. The
sanitized aggregate maps reviewed results or remaining coverage to existing
`HS-SEC-0007`, `0009` through `0011`, `0019`, `0024`, and `0025` through
`0030`. `HS-SEC-0005` has local developer remediation evidence and remains
pending independent retest/QA rather than open reproduction.
Runtime-image matches remain under independent triage; they cannot create or
close a finding by count alone.

## Architecture and trust-boundary review

The asset inventory, flows, STRIDE analysis, and attack trees are in:

- `docs/security/THREAT_MODEL.md`
- `docs/security/ATTACK_SURFACE.md`
- `docs/security/TRUST_BOUNDARIES.md`
- `docs/security/SECURITY_INVARIANTS.md`
- `docs/security/SECURITY_REFERENCE_BASELINE.md`

Positive controls observed in source or existing tests include TLS 1.3 policy
defaults, rejection of unsafe TLS switches, exact gateway SNI/authority policy,
no default application filter chain, backend SAN verification, identity-header
stripping, parameterized SQL in reviewed paths, scoped HexDNS Manager API
adapters, exact DNS-01 cleanup contracts, signed restore checkpoints, outbox
claiming/finalization primitives, loopback host publications, non-root/capability
Compose declarations, and centralized redaction. Their evidence class varies by
row in `SECURITY_REQUIREMENTS_MATRIX.md`; none is a blanket production claim.

## Initial finding inventory

The authoritative record for each item is
`evidence/security/findings/HS-SEC-XXXX.json`. Classification describes the
current evidence assessment; lifecycle status separately records how far
reproduction and closure have progressed. `UNPROVEN_SECURITY_CLAIM` remains a
hypothesis until safe reproduction proves a reachable weakness or rejects it.

| Finding | Title | Classification | Severity | Lifecycle |
| --- | --- | --- | --- | --- |
| `HS-SEC-0001` | OIDC transactions were not browser-bound and outbound identity fetches were not fail-closed | `CONFIRMED_SECURITY_WEAKNESS` | `P2_MEDIUM` | `FIXED_DEV`; HXV1-M2-029 adds browser-bound OIDC transaction cookies plus redirect, timeout, and oversized-response fail-closed regressions; independent QA/UAT and production Keycloak evidence remain pending |
| `HS-SEC-0002` | Fixture authentication can be enabled outside an explicit loopback lab profile | `MISCONFIGURATION` | `P2_MEDIUM` | `FIXED_DEV` |
| `HS-SEC-0003` | Authorization and mutation accountability omit route, resource, and authenticated actor binding | `CONFIRMED_SECURITY_WEAKNESS` | `P2_MEDIUM` | `FIXING`; HXV1-M2-031/HXV1-M2-032 add route/action/resource context, mutation role denial, authenticated audit actors, actor/action/resource-scoped idempotency, published-operation inventory, application scope checks, and scoped approval/generation/content-digest binding; independent QA/UAT and production identity/policy governance remain pending |
| `HS-SEC-0004` | Application activation trusted caller-asserted authoritative DNS evidence | `CONFIRMED_SECURITY_WEAKNESS` | `P2_MEDIUM` | `FIXED_DEV`; HXV1-M2-030 requires trusted manual DNS observer evidence and blocks caller/trusted evidence mismatch; live HexDNS authoritative proof and independent QA/UAT remain pending |
| `HS-SEC-0005` | Backend URL validation is prefix-only and not bound to backend identity | `CONFIRMED_SECURITY_WEAKNESS` | `P2_MEDIUM` | `FIXED_DEV` |
| `HS-SEC-0006` | Security audit events are lossy and mutable | `DETECTION_GAP` | `P2_MEDIUM` | `FIXING`; HXV1-M2-033 makes BFF session create/revoke audit persistence fail closed, returns safe 503 without a session cookie on fixture-login audit-store failure, and adds append-only guards for `audit_events` and `bff_session_events`; HXV1-M2-034 adds redacted tamper-evident checkpoint generation and stored-checkpoint verification through `hexshield audit`; HXV1-M2-036 adds a BFF-protected bounded runtime audit export API with retention checks, viewer denial, privileged auditor/security-reviewer/operator access, redaction, and contract coverage; comprehensive event coverage, alert bounds, crash/restart proof, production checkpoint custody and DBA rollout, independent QA/UAT, and production approval remain pending |
| `HS-SEC-0007` | Internal HTTP surfaces and malformed-input paths are not consistently bounded | `CONFIRMED_AVAILABILITY_WEAKNESS` | `P3_LOW` | `FIXED_DEV`; HXV1-M2-037 adds bounded alert webhook JSON/body/time/batch/retention controls, stable 4xx parse/media errors, and optional env:/file: bearer-token reference authentication; HXV1-M2-039 adds probe run-once single-flight/deadline controls and xDS JSON media/size/timeout/malformed-input bounds; HXV1-M2-040 adds stable fail-closed BFF malformed cookie, role payload, stored role, and handler-side malformed route handling; independent QA/UAT and production approval remain pending |
| `HS-SEC-0008` | Offline release verification does not bind the signed attestation to every artifact and safe bundle member | `SUPPLY_CHAIN_FINDING` | `P1_HIGH` | `CLOSED` |
| `HS-SEC-0009` | Release SBOM/provenance and image coverage are non-standard and incomplete | `SUPPLY_CHAIN_FINDING` | `P2_MEDIUM` | `REPRODUCING` |
| `HS-SEC-0010` | Envoy gateway pin is being remediated for DNS SAN validation advisory GHSA-f8x4-rw5x-f3r7 | `SUPPLY_CHAIN_FINDING` | `P1_HIGH` | `FIXING` |
| `HS-SEC-0011` | Pinned Keycloak 26.4.7 smoke runtime falls within two high-severity advisory ranges | `SUPPLY_CHAIN_FINDING` | `P2_MEDIUM` | `REPRODUCING` |
| `HS-SEC-0012` | Compose shares private-key storage across unrelated service identities | `CONFIRMED_SECURITY_WEAKNESS` | `P1_HIGH` | `CLOSED` |
| `HS-SEC-0013` | xDS and SDS last-known-good state advances before exact Envoy ACK | `CONFIRMED_SECURITY_WEAKNESS` | `P1_HIGH` | `CLOSED` |
| `HS-SEC-0014` | xDS and SDS ACK/NACK handling is not bound to an issued nonce/version/resource digest | `CONFIRMED_SECURITY_WEAKNESS` | `P1_HIGH` | `CLOSED` |
| `HS-SEC-0015` | PostgreSQL transport and runtime role separation do not enforce the production security contract | `MISCONFIGURATION` | `P1_HIGH` | `CLOSED` |
| `HS-SEC-0016` | Restore readiness can clear before complete security-state forward recovery | `CONFIRMED_RELIABILITY_DEFECT` | `P1_HIGH` | `FIXING` |
| `HS-SEC-0017` | Worker lease fencing does not prevent duplicate external issuance/DNS side effects | `CONFIRMED_RELIABILITY_DEFECT` | `P1_HIGH` | `CLOSED` |
| `HS-SEC-0018` | PKI and SDS publish controller-supplied key/certificate paths before complete validation and atomic promotion | `CONFIRMED_SECURITY_WEAKNESS` | `P2_MEDIUM` | `FIXING`; HXV1-M2-038 validates SDS certificate/key/trust material under an allowed real root before state promotion, rejects symlinks/outside-root/unsafe mode/mismatched key/wrong DNS SAN/not-currently-valid material, and validates ACME issued material before live runtime artifact publication; HXV1-M2-041 adds SDS generation manifests and persistence-failure rollback evidence; HXV1-M2-043 adds SDS gateway serverAuth EKU validation and optional configured trust-chain validation; HXV1-M2-044 adds optional required-owner UID validation with safe owner-policy digest manifest metadata; HXV1-M2-045 adds PKI runtime artifact staging and pre-promotion failure preservation proof; concurrent reader old-or-new set proof and crash proof after first final-path rename or a stronger generation-pointer design, production custody-provider validation, independent QA/UAT, and production approval remain pending |
| `HS-SEC-0019` | Reference Compose topology lacks service-role network segmentation | `CONFIRMED_SECURITY_WEAKNESS` | `P2_MEDIUM` | `FIXING`; HXV1-M2-027 statically verifies role-based Compose networks; HXV1-M2-028 runtime-verifies the local PKI/gateway/control/backend matrix; observability runtime, independent retest, QA/UAT, and production topology approval remain pending |
| `HS-SEC-0020` | Reference Compose hard-codes host ports and collides with adjacent local platform stacks | `CONFIRMED_AVAILABILITY_WEAKNESS` | `P2_MEDIUM` | `CONFIRMED` |
| `HS-SEC-0021` | External OPA decision integration and bounded fail-closed behavior require production qualification | `CONFIRMED_SECURITY_WEAKNESS` | `P2_MEDIUM` | `FIXING`; HXV1-M2-042 adds local HTTPS/mTLS external OPA decisions with bounded timeout/response parsing and fail-closed deny, undefined, malformed, oversize, timeout, and outage regressions; production topology, trust, HA/failover, independent QA/UAT, and approval remain pending |
| `HS-SEC-0022` | Archive extraction and atomic air-gap import capability is absent | `NOT_APPLICABLE` | `INFORMATIONAL` | `NOT_APPLICABLE` |
| `HS-SEC-0023` | HTTP gateway normalization, transition, and desynchronization edge cases lack black-box coverage | `TEST_COVERAGE_GAP` | `P3_LOW` | `SUSPECTED` |
| `HS-SEC-0024` | Session lifecycle lacks idle expiry, IdP session binding, and administrator revocation controls | `TEST_COVERAGE_GAP` | `P3_LOW` | `FIXING`; HXV1-M2-035 adds local idle-timeout enforcement, CSRF-before-refresh ordering, safe idle-aware identity summary counts, and an audited OIDC subject/user revoke-all helper; HXV1-M2-036 adds a protected operator-only session revoke API with CSRF, Idempotency-Key, role denial, target validation, and redacted response coverage; live IdP back-channel/session binding, session fixation/rotation, disabled-user checks, broader browser/direct API lifecycle coverage, independent QA/UAT, and production approval remain pending |
| `HS-SEC-0025` | Independent scanner coverage is incomplete across source, images, release trust, and dynamic runtime | `TEST_COVERAGE_GAP` | `INFORMATIONAL` | `REPRODUCING` |
| `HS-SEC-0026` | Pinned step-ca 0.30.2 uses Go 1.26.1 affected by the TLS 1.3 KeyUpdate denial-of-service advisory | `SUPPLY_CHAIN_FINDING` | `P1_HIGH` | `FIXING` |
| `HS-SEC-0027` | Pinned Grafana 11.3.1 and Alpine 3.20.3 are outside supported maintenance | `SUPPLY_CHAIN_FINDING` | `P2_MEDIUM` | `REPRODUCING` |
| `HS-SEC-0028` | Prometheus 2.55.1, Alertmanager 0.27.0, and OpenTelemetry Collector Contrib 0.115.1 form a stale observability baseline | `SUPPLY_CHAIN_FINDING` | `P2_MEDIUM` | `REPRODUCING` |
| `HS-SEC-0029` | Reference Node runtime image retains an unused scanner-matched npm CLI dependency tree | `SUPPLY_CHAIN_FINDING` | `P3_LOW` | `FIXED_DEV` |
| `HS-SEC-0030` | OPA 1.11.1 static runtime uses a stale dependency baseline | `SUPPLY_CHAIN_FINDING` | `P2_MEDIUM` | `REPRODUCING` |

No item may move from `SUSPECTED` directly to `CLOSED`. Reproduction, root
cause, fix, negative regression, original-path retest, independent reviewer,
and regression evidence are required by the lifecycle in the engagement prompt.

## Advisory and supply-chain baseline

- Envoy's active Compose gateway pin is now `1.38.3` at the immutable
  multi-arch index digest recorded in `SECURITY_REFERENCE_BASELINE.md`.
  HXV1-M2-011 statically rejects the affected 1.38.0 through 1.38.2 line and
  verified the binary reports Envoy 1.38.3. The CP3 public-interface runtime
  smoke also passed against the patched image, including the HXV1-M2-012
  embedded-NUL original-path retest where a trusted backend DNS SAN encoded as
  `backend.hexshield.test\0.attacker.test` was rejected with HTTP 503 and then
  restored to a healthy backend mTLS path. `HS-SEC-0010` remains `FIXING`
  because independent retest, QA_FULL, UAT, and production approval are still
  required before fixed or closed status.
- The Keycloak smoke pin is `26.4.7`; upstream advisories identify fixes in
  26.6.4. `HS-SEC-0011` must distinguish an affected component pin from a
  reachable HexShield feature path.
- OPA `1.11.1-static` is behind the reviewed upstream release. Version drift by
  itself is not a vulnerability; scanner/package/configuration reachability is
  tracked separately in `HS-SEC-0030`.
- step-ca `0.30.2` matched the reviewed upstream release at retrieval time.
  HXV1-M2-017 builds the reference
  `hexshield/step-ca:0.30.2-go1.26.2-s17c` image by replacing both `step-ca`
  and `step` from pinned upstream modules with Go 1.26.2. HXV1-M2-018 removes
  the unused affected `step-kms-plugin` binary and adds `npm run qa:step-ca-image:rescan`;
  pinned Syft/Trivy/Grype now report zero GO-2026-4870/CVE-2026-32283 rematches.
  HXV1-M2-019 adds `npm run qa:step-ca-renewal:runtime` and proves rebuilt-image
  renewal with renewed SDS served-serial rotation plus invalid-renewed-material
  NACK retention. HXV1-M2-020 adds `npm run qa:step-ca-keyupdate` and proves the
  pinned local Go 1.26.2 upstream multiple-KeyUpdate regression plus final binary
  metadata. `HS-SEC-0026` remains `FIXING` until independent QA/UAT and
  production approval evidence exists.
- HXV1-M2-014 hides the global npm tree from every rendered Node service with a
  noexec tmpfs and rejects package-manager service commands through
  `npm run qa:node-runtime-tooling`. HXV1-M2-015 moves the reference Node
  services to `hexshield/node-runtime:0.17.2-s17c`, built from the approved
  digest-pinned Node base with npm/npx/yarn/pnpm/corepack removed, and adds
  `npm run qa:node-runtime-tooling:runtime`; Docker-backed probes pass for all
  11 rendered Node services and CP2/CP3 runtime smokes pass on the custom image.
  HXV1-M2-016 adds `npm run qa:node-runtime-image:rescan`; pinned Syft reports
  zero package-manager components, Trivy reports zero vulnerabilities and zero
  secret candidates, and Grype reports zero package-manager-related matches. The
  finding is `FIXED_DEV` for the package-manager surface without claiming
  independent retest, QA_FULL, UAT, production approval, or vulnerability-free
  base-image status.
- The digest-pinned PostgreSQL 16 Alpine image ran in the isolated local stack,
  and its configured digest matched the effective image ID. A separate
  no-network, read-only, capability-dropped, resource-bounded version invocation
  of that exact image reported PostgreSQL `16.14`.
- `npm audit` found no known production-package advisory at execution time.
  Pinned Trivy, Grype, and OSV source/dependency scans subsequently ran, and
  Trivy plus Grype scanned all eight current Compose-runtime images plus the
  exact Keycloak and OPA smoke images. Image results show substantial
  cross-tool divergence and remain under official-advisory
  applicability/reachability triage; no new confirmed vulnerability is claimed.
- The existing release inventory is bespoke and must not be called a conforming
  CycloneDX/SPDX SBOM or SLSA provenance statement.

## Maturity decision

The SEC-M1 decision is `NOT_MATURE`, not `LOCAL_SECURITY_MATURE`:

- SEC-M2 attack coverage and confirmation are incomplete.
- At least one local defect is confirmed and multiple high-impact trust-boundary
  candidates are still being reproduced.
- Current-HEAD local container startup and configuration inspection ran, but
  adversarial and black-box qualification across Campaigns A through P has not.
- No independent retest has passed for the new findings.
- No authorized role has accepted any P2 risk.
- Pinned source, history, dependency, SBOM, and ten exact image scans ran, but
  the Semgrep syntax warning, runtime-image advisory triage, release-trust
  verification, and bounded ZAP/testssl.sh/h2spec scans remain incomplete.
- Live HexDNS, production key custody, production OPA topology/trust/signing
  custody/HA, independent QA, UAT, security/SRE/release approvals, and
  production drills remain external or human gates. The local external-OPA
  client and bounded failure contract are technically unblocked.

The next decision point is after SEC-M2 confirms or rejects every candidate and
orders the remediation backlog. SEC-M3 then fixes every technically unblocked
confirmed item, and SEC-M4 independently replays the original attacks and the
full qualification matrix.

## Evidence index

| Purpose | Canonical path |
| --- | --- |
| Baseline environment and executed commands | `evidence/security/baseline/SEC-M1-BASELINE.json` |
| Current-HEAD isolated container runtime and cleanup | `evidence/security/baseline/SEC-M1-CONTAINER-RUNTIME.json` |
| Pinned scanner versions, freshness, sanitized counts, and limitations | `evidence/security/scanners/SEC-M1-SCANNER-SUMMARY.json` |
| Finding records | `evidence/security/findings/HS-SEC-XXXX.json` |
| Requirements | `docs/security/SECURITY_REQUIREMENTS_MATRIX.md` |
| Campaign coverage and exact gates | `docs/security/SECURITY_TEST_MATRIX.md` |
| Prioritized remediation | `docs/security/REMEDIATION_PLAN.md` |
| Safe attack and retest procedure | `docs/security/PENETRATION_TEST_RUNBOOK.md` |
| Current residual risk | `docs/security/RESIDUAL_RISK_REGISTER.md` |
| Legacy closed finding evidence | `evidence/security/SEC-001.json` through `SEC-010.json` |
| Prior security/reliability aggregates | `evidence/security-performance/` and `evidence/features/SP-M*-001.json` |
