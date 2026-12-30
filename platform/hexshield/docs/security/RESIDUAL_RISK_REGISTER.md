# HexShield Security Residual Risk Register

Status: SEC-M1 open-risk baseline; no risk accepted

As of: 2026-08-03

Current local maturity: `NOT_MATURE`

This is the canonical risk view for the SEC-M1 through SEC-M4 adversarial
campaign. The detailed technical record remains each
`evidence/security/findings/HS-SEC-XXXX.json`. The older GA register describes
historical release gates and must not be used to close or accept a new finding.

## Status rules

| Status | Meaning |
| --- | --- |
| `OPEN_REPRODUCTION` | The finding lifecycle is `SUSPECTED` or `REPRODUCING`; reachability, prerequisites, or final severity still requires evidence. |
| `OPEN_CONFIRMED` | A local finding is confirmed and has no independently retested fix. |
| `BLOCKED_EXTERNAL` | Final control proof requires an external authorized system/custody/topology/tool. Independent local work continues. |
| `HUMAN_SIGNOFF_PENDING` | Automated evidence cannot provide the required QA/UAT/owner/production decision. |
| `NOT_APPLICABLE` | No reachable capability exists in the assessed release; reassess if the capability is introduced. |
| `ACCEPTED_RISK` | A named authorized role accepted the risk with rationale, mitigation, date, and expiry. None is present. |
| `CLOSED` | Root cause fixed or claim rejected, original path independently retested, regression passed, and evidence/tracker reconciled. |

Unavailability is not acceptance. A developer, test author, or scanner cannot
authorize `ACCEPTED_RISK`. P2 findings must be fixed or explicitly accepted by
an authorized role before `LOCAL_SECURITY_MATURE`; P0/P1 cannot remain open.

## Finding accounting

| Measure | Current count |
| --- | ---: |
| Total records | 30 |
| P0 critical | 0 |
| P1 high open | 3 |
| P2 medium | 15 |
| P3 low | 4 |
| Informational | 2 |
| Lifecycle `REPRODUCING` | 10 |
| Lifecycle `SUSPECTED` | 6 |
| Lifecycle `CONFIRMED` | 0 |
| Lifecycle `FIXING` | 5 (`HS-SEC-0010`, `HS-SEC-0016`, `HS-SEC-0020`, `HS-SEC-0021`, `HS-SEC-0026`) |
| `BLOCKED_EXTERNAL` lifecycle | 0 |
| Lifecycle `FIXED_DEV` | 3 (`HS-SEC-0002`, `HS-SEC-0007`, `HS-SEC-0029`) |
| `NOT_APPLICABLE` | 1 (`HS-SEC-0022`) |
| `ACCEPTED_RISK` | 0 |
| `CLOSED` | 6 (`HS-SEC-0008`, `HS-SEC-0012`, `HS-SEC-0013`, `HS-SEC-0014`, `HS-SEC-0015`, `HS-SEC-0017`) |

Most open technical candidates are deliberately classified
`UNPROVEN_SECURITY_CLAIM` while their lifecycle is `SUSPECTED` or
`REPRODUCING`. Their table rows describe potential impact and the proof needed;
they are not vulnerability claims. `HS-SEC-0002`, `HS-SEC-0007`, and `HS-SEC-0029` are `FIXED_DEV`; `HS-SEC-0008`, `HS-SEC-0012`, `HS-SEC-0013`,
`HS-SEC-0014`, `HS-SEC-0015`, and `HS-SEC-0017` are closed for local dev evidence for local package-manager advisory rematch evidence; `HS-SEC-0020` is
`FIXING` with local render-level HXV1-M2-023 evidence plus HXV1-M2-025
alternate-port runtime preflight evidence. `HS-SEC-0021` is `FIXING` with local
HXV1-M2-042 HTTPS/mTLS external OPA decision evidence. Both remain open until the missing
exact pinned observability images are imported or built and full alternate-port
runtime plus independent retest evidence exist.

## Open local risks

| Risk | Highest severity | Finding(s) | Exposure and impact | Existing control/evidence limitation | Required disposition | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `HS-RR-001` Identity transaction and session boundary | P2 | `HS-SEC-0001`, `0002`, `0024` | A browser transaction, fixture session, or revocation/expiry boundary could be misapplied if not continuously tested through the BFF. | HXV1-M2-029 locally fixes `HS-SEC-0001` with browser-bound OIDC transaction cookies plus redirect/timeout/size failure tests; fixture auth lab guard is locally fixed by HXV1-M2-024; HXV1-M2-035 partially remediates `HS-SEC-0024` with local idle-timeout enforcement, CSRF-before-refresh ordering, and audited subject/user revoke-all helper behavior; HXV1-M2-036 adds protected operator-only session revoke API coverage. | Complete independent retest, human QA/UAT, production Keycloak evidence, live IdP or back-channel revocation propagation, session fixation/rotation, disabled-user refresh/account-state checks, and browser lifecycle retest; keep fixture auth restricted to explicit lab plus loopback. | `FIXED_DEV` for `0001` and `0002`; `FIXING` for `0024` |
| `HS-RR-002` Authorization and evidence provenance | P2 | `HS-SEC-0003`, `0004` | A globally authorized actor may reach the wrong route/resource/generation, mutation audit may lack the real actor, or evidence provenance may be misapplied without continuous trusted-observer testing. | HXV1-M2-030 locally fixes `HS-SEC-0004` by requiring trusted manual DNS observer evidence before DNS_OBSERVED advancement; HXV1-M2-031/HXV1-M2-032 partially remediate `HS-SEC-0003` with route/action/resource policy context, mutation role denial, actor audit, actor/action/resource idempotency scoping, public-operation inventory, application scope checks, and production-like approval/generation/content-digest binding. | Live HexDNS authoritative proof, independent retest, QA/UAT, production identity/policy governance, and production Keycloak/OPA rollout evidence. | `FIXED_DEV` for `0004`; `FIXING` for `0003` |
| `HS-RR-003` Target validation and internal resource exhaustion | P2 | `HS-SEC-0005`, `0007` | Before 7b88ab7, malformed or identity-mismatched backend targets could enter control state; unauthenticated/unbounded internal paths and dependencies can still consume memory/concurrency or hang workflows. | Public API size/time/page controls are `IMPLEMENTED`; backend URL parsing and DNS identity binding are `FIXED_DEV`; HXV1-M2-037 bounds the alert webhook body, JSON timeout, alert batch, retained history, malformed JSON/media-type failure, and optional mutating-source token-reference auth; HXV1-M2-039 bounds probe run-once concurrency/deadline and xDS JSON media/size/timeout/malformed-input behavior; HXV1-M2-040 adds stable fail-closed BFF malformed cookie, role payload, stored role, and handler-side malformed route handling. | Keep independent retest/QA for `HS-SEC-0005`; complete independent retest, QA/UAT, and production approval for `HS-SEC-0007`. | `FIXED_DEV` for `0005`; `FIXED_DEV` for `0007` |
| `HS-RR-004` Audit loss, mutation, and alert integrity | P2 | `HS-SEC-0006`, `0007` | Security events can be lost, modified, flooded, or lack durable actor/context, weakening investigation and detection. | HXV1-M2-033 makes BFF session create/revoke audit persistence fail closed and adds local append-only trigger/role-contract evidence for `audit_events` and `bff_session_events`; HXV1-M2-034 adds redacted tamper-evident audit checkpoint generation and stored-checkpoint verification through `hexshield audit`; HXV1-M2-036 adds protected bounded runtime audit export with retention checks, event-count checks, redaction, and viewer denial; HXV1-M2-037 bounds alert webhook ingestion and retained alert history; broader audit lifecycle, production checkpoint custody/retention approval, and broader alert abuse coverage are not proven. | Comprehensive security-event coverage, broader authenticated alert/source coverage, crash and injection tests, production checkpoint custody and DBA rollout, independent QA/UAT, and production approval. | `FIXING` for `0006`; `FIXED_DEV` for `0007` |
| `HS-RR-005` Release artifact authenticity and safe membership | P1 | `HS-SEC-0008` | Local dev finding is closed: signed verification binds the attestation to manifest/checksum hashes, an artifact-set digest, complete offline bundle verification, exact membership, and no symlinks. | `IMPLEMENTED`; local negative regressions passed for post-attestation extra member rejection, symlink substitution rejection without target follow, rollback denial, manifest tamper, and CLI failure no-change behavior. | Keep production release-signing authority approval, external provenance-service attestation, independent QA, and UAT as separate gates; reopen if archive import or a different package format is introduced. | `CLOSED_LOCAL_DEV`; production release trust and QA remain pending |
| `HS-RR-006` Dependency, image, SBOM, and provenance coverage | P1 | `HS-SEC-0009`, `0010`, `0011`, `0025` through `0030` | Known-affected or stale Envoy, Keycloak, step-ca, Grafana, observability, Node-toolchain, and OPA pins may expose reachable vulnerable code or create unsupported dependency debt; incomplete release/Helm inventory can also leave an artifact untraceable. | Digest-pinned source, history, dependency, SBOM, and ten-image scans executed with recorded database snapshots. Envoy `HS-SEC-0010` now has local patched-image, CP3 runtime, and embedded-NUL configured-path rejection evidence, but still lacks independent retest and production approval. Step-ca `HS-SEC-0026` now has local patched-Go rebuild, zero KeyUpdate scanner-rematch evidence, rebuilt-image renewal runtime proof, and bounded upstream Go multiple-KeyUpdate regression proof, but still lacks independent QA/UAT and production approval. Other scanner matches remain candidate evidence: reachability, aliases, dormant components, vendor fixes, rebuild availability, and release integration remain incomplete. | Complete independent retest for the Envoy advisory; finish official-advisory and configured-path reproduction for remaining applicable images; upgrade or rebuild only confirmed/applicable pins with immutable digests; adopt a complete standard SBOM/provenance; cover every release image; rerun independent scanners and product smokes. | `OPEN_REPRODUCTION`; production trust/independent evidence remains `BLOCKED_EXTERNAL` |
| `HS-RR-007` Cross-service key exposure and unsafe publication | P1 | `HS-SEC-0012`, `0018` | A compromised peer with shared UID/storage may read unrelated private keys; invalid or mixed key/certificate generations may be published before validation. | `HS-SEC-0012` is locally closed by HXV1-M2-009: fresh Docker runtime key-custody smoke proved own-key access and foreign private-key denial for Envoy, backend, xDS, SDS, and probe. HXV1-M2-038 adds local SDS pre-promotion validation for allowed-root realpath custody, symlink/type/mode checks, certificate/key match, DNS SAN, current validity, trust-bundle parse, and PKI issued-material validation before live artifact publication. HXV1-M2-041 adds validated SDS generation manifests and persistence-failure rollback. HXV1-M2-043 adds gateway serverAuth EKU and optional configured trust-chain validation before SDS promotion. HXV1-M2-044 adds optional required-owner UID validation and safe owner-policy digest manifest metadata before SDS promotion. HXV1-M2-045 adds PKI request/trust atomic file writes plus live runtime artifact staging and pre-promotion failure preservation proof. Concurrent reader old-or-new set proof, crash proof after first final-path rename or a stronger generation-pointer design, production custody-provider validation, and production custody remain external or pending. | Keep per-identity storage/authorization; complete production custody-provider validation, concurrent reader old-or-new set proof, crash-after-first-rename proof or stronger generation-pointer design, independent retest, QA/UAT, and approved production custody evidence. | `CLOSED_LOCAL_DEV` for `0012`; `FIXING` for `0018`; production custody `BLOCKED_EXTERNAL` |
| `HS-RR-008` xDS/SDS acknowledgement and LKG integrity | P1 | `HS-SEC-0013`, `0014` | Local dev finding is closed: issued-response binding and ACK-gated LKG prevent rejected, invented, stale, replayed, or cross-node state from becoming acknowledged/LKG in the tested xDS/SDS paths. | `IMPLEMENTED`; local negative regressions passed for never-issued NACK rejection, issued-candidate NACK fallback, ACK promotion, and restart recovery. | Keep live runtime Envoy QA and human UAT as separate gates; reopen if ADS, multi-node, or production topology changes the ACK/NACK path. | `CLOSED_LOCAL_DEV`; production/runtime QA remains pending |
| `HS-RR-009` PostgreSQL transport and privilege boundary | P1 | `HS-SEC-0015` | Local dev finding is closed: production/stage startup rejects unverified PostgreSQL URLs and shared roles, API/worker/xDS/SDS share the same policy path, and the role contract denies runtime DDL/audit mutation. | `IMPLEMENTED`; focused negative regressions passed for missing verify-full, shared production role, xDS/SDS wrong-role DSNs, implicit lab plaintext, and static role-contract checks. | Keep production DBA role application, live production DB TLS/runtime evidence, database HA/PITR, independent QA, and UAT as separate gates; reopen if a new DB client bypasses `internal/control-plane/db.js`. | `CLOSED_LOCAL_DEV`; production DB rollout and QA remain pending |
| `HS-RR-010` Restore and external-side-effect replay | P1 | `HS-SEC-0016`, `0017` | Restore may clear its guard while revoked/expired/retired/stale security state remains; worker lease expiry could previously duplicate certificate/DNS side effects. | Worker external side-effect fencing is `IMPLEMENTED` with local negative regressions for stale lease cancellation, lease-expiry recovery, and crash-after-side-effect retry. Restore security-domain watermarks for certificate, trust-bundle, and policy-bundle state are now `IMPLEMENTED` with local digest-bound negative regressions, local Docker restore runtime QA passed against a disposable PostgreSQL container, and `npm run qa:restore:checkpoint-custody` proves production restore checkpoint verification fails closed without approved audit-checkpoint custody metadata. Production DR/PITR, production checkpoint custody approval, live CA/HexDNS, independent QA, and UAT remain separate gates. | Run production DR/custody drills for `HS-SEC-0016`; keep production/runtime worker side-effect proof as a later QA gate; reopen `HS-SEC-0017` if a new external-effect handler bypasses `context.runSideEffectOnce`. | `FIXING` for `0016`; `CLOSED_LOCAL_DEV` for `0017` |
| `HS-RR-011` Flat network and fixed-port topology | P2 | `HS-SEC-0019`, `0020` | Broad same-network access increases lateral blast radius; fixed host ports prevent coexistence and can lead operators to disturb unrelated services. | Host publications are loopback in lab; HXV1-M2-023 parameterizes every reference Compose host publication and proves default plus alternate all-profile renderings are loopback-only. HXV1-M2-025 proves the exact-image preflight blocks before runtime because pinned Grafana, OpenTelemetry Collector, Alertmanager, and Prometheus images are missing locally. HXV1-M2-027 splits the reference Compose topology into data, PKI, ingress, backend, control, and observability networks and statically verifies the role matrix. HXV1-M2-028 runtime-verifies the local PKI/gateway/control/backend reachability matrix, including required flows, Envoy-to-backend mTLS, direct host backend denial, backend service-name denial, and backend-IP denial. | Observability-profile runtime reachability after exact pinned observability images are available; full alternate-port runtime and cleanup retest; independent retest before closure. | `FIXING` for `0019` and `0020` |
| `HS-RR-012` External OPA decision integration | P2 | `HS-SEC-0021` | The API now has a bounded authenticated external decision client, but production OPA topology, trust material, HA/failover, owner approval, and independent QA/UAT are not proven. Local tests still cannot prove production bundle distribution, signing custody, or HA. | HXV1-M2-042 implements local HTTPS/mTLS external OPA allow and fail-closed regressions for deny, undefined, malformed, oversized, timed-out, and unavailable decisions; local Rego and signed-bundle logic remain `IMPLEMENTED`; production topology is absent. | Obtain approved production integration/failure evidence, HA/failover proof, policy-service ownership, signing custody, independent QA/UAT, and production approval. | `FIXING`; local client/failure contract implemented; production topology/custody/HA remain `BLOCKED_EXTERNAL` |
| `HS-RR-013` HTTP normalization/transition coverage | P3 | `HS-SEC-0023` | An untested authority/path/framing/HTTP transition difference may bypass route or identity controls. | Exact SNI/authority controls are `IMPLEMENTED`; broad black-box corpus and h2spec are missing. | Run bounded current-Envoy H1/H2 edge corpus; fix only reproduced unsafe behavior; retain tool gap honestly. | `OPEN_REPRODUCTION` |
| `HS-RR-014` No atomic archive importer | Informational | `HS-SEC-0022` | Operators cannot claim a safe archive import/install workflow; future extraction could introduce traversal/link/bomb/partial-install risk. | No reachable extractor exists, so archive attacks cannot currently reach HexShield. Directory bundle verification is separate. | Keep `NOT_APPLICABLE`; trigger mandatory Campaign N and atomic installer review before introducing extraction/import. | `NOT_APPLICABLE` |

## External and human residual gates

These gates remain after local fixes unless their exact evidence is obtained.
They do not justify pausing unrelated SEC-M2/SEC-M3 work.

| Gate | Risk if absent | Required closure evidence | Status |
| --- | --- | --- | --- |
| Live HexDNS plus step-ca DNS-01 | Scope, authoritative observation, issuance, and exact cleanup may differ from fixtures. | Approved HTTPS/mTLS Manager API; dns01-only credentials/zone; safe-domain issue/check/cleanup; certificate and redacted audit evidence. | `BLOCKED_EXTERNAL` |
| Production key custody | Local files/volumes do not prove HSM/TPM/PKCS#11/secret-store authorization, rotation, retirement, destruction, or recovery. | Approved provider, per-identity authorization, fail-closed absence, lifecycle and recovery drill. | `BLOCKED_EXTERNAL` |
| Production OPA/bundle service | Local OPA does not prove signing custody, HA, staleness, rollback, or production decision logging. | Approved signed distribution and failure/transition drill. | `BLOCKED_EXTERNAL` |
| Production database, HA/PITR, and network | Local disposable DB/Compose cannot prove production TLS, least privilege, failover, segmentation, or PITR. | Production-like isolated qualification and owner approval. | `BLOCKED_EXTERNAL` |
| Production/independent scanner and release-trust evidence | Local time-bounded scans do not prove production CI enforcement, assessor independence, approved signing custody, or future database freshness. | Approved production/independent pipeline, immutable tool and database inputs, sanitized reviewed results, and release-signature policy evidence. | `BLOCKED_EXTERNAL` |
| Independent penetration test, QA, UAT | Developer-run tests are not independent acceptance. | Named independent reviewers, executed result/retest package, signoff. | `HUMAN_SIGNOFF_PENDING` |
| Product/SRE/security/release/support approval | Performance, incident response, rollback, signing custody, and operational ownership are not approved. | Named owners, dated decisions, runbooks/drills, accepted residual risks with expiry. | `HUMAN_SIGNOFF_PENDING` |

## Risk acceptance record requirements

If an authorized role chooses to accept a remaining P2/P3 risk, create a
sanitized record containing:

- risk and finding IDs;
- named role and accountable organization;
- business rationale and affected deployment scope;
- technical preconditions and maximum blast radius;
- compensating preventive/detective/recovery controls;
- monitoring and incident owner;
- acceptance date, expiry, and mandatory review trigger;
- exact evidence and commit references;
- explicit statement that no secret or customer data is embedded.

An acceptance expires automatically on material architecture, dependency,
topology, threat, or ownership change. No current row has such a record, so none
is `ACCEPTED_RISK`.

## Maturity implication

`LOCAL_SECURITY_MATURE` is prohibited while any P1 is open, any P2 lacks a fix
or authorized acceptance, original-path independent retests are missing, or the
local qualification matrix has not passed. Even after local maturity, the
external and human gates above prevent a broad `PRODUCTION_READY` statement.
