---
title: HexDNS V1 QA, Regression, and UAT Plan
status: proposed-human-acceptance-pending
scope: Independent quality assurance, regression, user acceptance, security, failure, and recovery validation for HexDNS Version 1
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD, FRD, NFR, TRD, GA, RTM]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS V1 QA, Regression, and UAT Plan

## 1. Purpose and current status

This plan defines how a bounded HexDNS V1 slice is independently validated after developer verification. It is not a product QA or UAT pass record. The bounded default `make ci` passed its included static, Dockerized unit, integration, regression, HA and security-smoke aggregates with clean scoped teardown; browser UAT was explicitly skipped.

`ENV-DOCKER-001` is resolved for the bounded CI lifecycle. Independent QA also reproduced fixed-port partial-start failure and first-smoke failure under inherited parallel Make flags, verified exact nonzero results and zero generated resources, and proved unrelated canaries remained unchanged. This evidence closes the CI-quality defects; it does not sign off product/browser UAT, recovery/PITR, strict RC or GA.

## 2. Roles and independence

| Role | Responsibility | Independence rule |
|---|---|---|
| Developer | Focused tests, implementation evidence, known risks, handoff | Cannot self-certify independent QA |
| QA Lead | Scenario design, clean-environment execution, defect classification, gate decision | Executes without relying on private implementation assumptions |
| Regression owner | Stable suite selection and cross-cutting regression | Confirms impacted and mandatory baseline suites |
| Product Manager | UAT journey and expected business outcome | Does not waive technical or security failures |
| DNS Engineer | DNS semantics, authoritative/recursive behavior, transfer, DNSSEC review | Reviews exact DNS answers and failure behavior |
| Security Engineer | Trust-boundary, authorization, replay, secret, session, and abuse tests | Security failures cannot be reclassified as UX-only defects |
| Platform Engineer | Docker, database, backup/restore, HA, air-gap environment | Provides isolated environment and recovery evidence |
| Release owner | Evidence completeness and supported-release decision | Cannot claim GA from incomplete or historical evidence |

Independent QA must use only documented interfaces, approved test credentials, expected state transitions, DNS queries, and observable evidence. It must not seed success rows directly in PostgreSQL or modify PowerDNS behind the application unless the scenario is explicitly a drift/failure test.

## 3. Entry criteria

A task is ready for independent QA only when:

- its stable tracker ID, parent, requirements, ADRs, owner, dependencies, risk, and priority are complete;
- development acceptance criteria pass at the current SHA;
- schema migrations and compatibility expectations are documented;
- the exact Docker images, Compose profiles, fixtures, feature flags, and test data are identified;
- QA, regression, UAT, security, and recovery criteria are explicit;
- known limitations and expected non-success states are documented;
- logs, metrics, audit events, and evidence identifiers needed for diagnosis exist;
- no unresolved P0 architecture contradiction applies;
- a clean-environment setup and teardown procedure exists;
- Docker access is available for every required Docker-dependent layer.

If an entry criterion is missing, QA returns the task to `In Progress` or `Blocked`; it does not invent behavior or approve by inspection.

## 4. Clean Docker environment

Each independent run uses:

1. A unique Compose project name derived from task ID and run ID.
2. Fresh databases, Agent state, networks, certificates, and test outputs.
3. Pinned images from the approved local/offline source.
4. A recorded repository SHA and clean-tree check.
5. Test-only credentials created for the run and redacted from evidence.
6. No public Internet dependency.
7. Bounded timeouts and captured health/readiness before scenarios begin.
8. Explicit cleanup followed by fail-closed verification that no project-labeled containers (including stopped entries), volumes, or networks remain; an inventory query error is a failed cleanup proof.

Upgrade tests are the exception to fresh state: they begin from an immutable, identified old-version fixture and record both source and target artifact identities.

## 5. Independent QA workflow

1. **Re-verify scope:** read the tracker row, requirement, ADR, migration, API and user journey at the current SHA.
2. **Prepare:** allocate a unique environment and verify prerequisites without changing shared developer state.
3. **Baseline:** prove the starting state, relevant DNS answer, database migration level, feature flag, and service health.
4. **Exercise success:** perform the documented action through the supported interface.
5. **Exercise denial:** attempt unauthorized, stale, malformed, duplicate, and out-of-scope variants.
6. **Exercise failure:** interrupt or degrade the dependency identified by the task’s failure model.
7. **Verify independently:** compare desired state, primary read-back, secondaries, resolver path, audit, and deployment evidence as applicable.
8. **Recover:** prove the documented forward-recovery or safe-stop behavior.
9. **Regress:** run the impacted stable suites plus mandatory cross-cutting suites.
10. **Capture:** write a concise evidence summary and defect references.
11. **Teardown:** remove only the unique test project and confirm cleanup.
12. **Decide:** Pass, Fail, or Blocked. Partial success is not a pass.

## 6. QA scenario matrix

| Area | Positive scenario | Required negative/failure scenario | Independent observable result |
|---|---|---|---|
| RRset correctness | Add/edit/remove a sibling in a complete RRset | Stale generation, duplicate value, CNAME conflict, invalid apex/delegation | Desired hash and every served sibling are correct; rejected case changes nothing |
| Human workflow | Request, separate approval, queue, deploy, verify | Self-approval, insufficient quorum, stale approved diff, direct-write attempt | Durable states/audit agree; no false Active or bypass |
| Scheduling/manual run | Strictly schedule, unschedule, list and explicitly execute due work | Malformed/duplicate/oversized body, supplied bytes on bodyless endpoints, invalid/repeated query, forbidden actor, stale-state race, timeout, database loss, concurrent start, reused global execution key and mixed batch | State/audit/provider counts are exact; stale or duplicate work cannot overwrite current state; browser never retries an uncertain mutation and reports success only after exact GET-observed state |
| Machine lane | ACME present/check/exact cleanup in scoped zone | Wrong zone/name/type/TTL, foreign value cleanup, broad permission attempt | Only allowed TXT value changes; all denials audited |
| Delivery | Agent claims and applies one ordered generation and renews long work from a Manager-authored window and local monotonic deadline | Unleased GET tombstone, missing delivery identity/token, duplicate, out-of-order, missing/malformed Manager time, non-positive/excessive/transit-expired window, deliberately skewed host clocks, wrong/cross-node/non-advancing renewal, Manager outage through expiry, Manager wall-versus-monotonic jump above five seconds, poison task, Manager restart | One semantic mutation; legacy route always audited no-store `410`, tokenless result always audited no-store `409`, no inter-host wall-clock dependency, durable renewal/retry/dead-letter evidence with no token disclosure, and a detected Manager jump denies claim/renewal before queue mutation while readiness, metric, critical alert and redacted audit agree. Restart-persistent/external trusted-time and multi-Manager behavior remain separate production tests |
| Fencing | Current assigned Agent writes | Old epoch, stale fence, restored Agent replay, two-writer partition | Only current fence commits |
| Observation | Primary and required paths converge | Agent false success, secondary lag, resolver disagreement, manual drift | Lifecycle reflects evidence and never falsely reports Active |
| Forward recovery | Recover LKG content after failed generation | Attempt to reactivate an older generation or serial | New generation/serial and recovery lineage are visible |

B0010 currently provides developer regression only: immutable-baseline expected-red, eight current SeedStore/mock-provider sibling cases, six top-level Manager canonical-hash tests with thirteen named subtests, and the full Manager suite. Independent QA must still reproduce the same golden vectors in Agent and observer code, run the RRset row against fresh PostgreSQL and PowerDNS, cover A/AAAA/TXT/MX/SRV edit/remove, submit stale expected generations after that API exists, query authoritative and resolver paths, and verify zero mutation on rejection.
| Agent runtime | Continuous polling and safe restart | Manager outage, Agent crash during claim/apply, invalid bundle | DNS keeps serving; task resumes or fails safely |
| BFF/session and Manager access token | Login, signed authentication assurance, rotate, authorize, OIDC and local-browser action reauthentication, cross-replica refresh/revocation, direct Manager authentication and action freshness, key rotation, independent peer/account/API rate limits, direct-peer default and exact trusted-proxy identity, logout | CSRF, fixation, expired/revoked session, OIDC replay, missing/malformed/unapproved ACR/AMR, missing/stale/future authentication time, stale mutation forwarding, unsafe return path, callback session/subject substitution, browser-selected local username, local actor/user identity substitution, wrong password retry, automatic mutation replay, provider-grant invalidation, direct signed token without required assurance, direct stale human mutation or password change, client freshness spoofing, machine-token/human confusion, refresh assurance-extension attempt, encrypted-row tamper, wrong/missing key, database outage/timeout, excessive database privilege, unlisted CORS, spoofed/malformed trusted identity, account spray, limiter exhaustion/capacity, CSP violation | Browser has no bearer token; tokens remain encrypted server-side; exact configured provider assurance is required independently at BFF session establishment and Manager principal creation; stale OIDC and local browser writes stop before Manager and require same-identity deliberate retry; direct Manager human mutations use only server-verified freshness after authentication/RBAC, while safe reads and logout remain available and API tokens stay scoped machine principals; denied mutations are never replayed; one-time/revocation semantics survive replica/restart use; trusted identity and rate limits fail closed. Provider ceremony, high-risk API-token policy, and production trusted-time acceptance remain separate. |
| Database/DR | Backup, PITR, isolated restore, reconcile | Corrupt archive/WAL, wrong key, stale primary, old Agent after restore | Restore is isolated, fenced, and verified before promotion |
| HA DNS | Hidden-primary update reaches secondaries | Primary/Agent outage, stale secondary, transfer auth failure | Client-serving secondaries continue according to quorum/SLO |

B0012 currently provides bounded developer-owned Agent evidence: deterministic loop/recovery tests, atomic persistence, signed leased delivery and a fresh service-health lab. Commits `747e3a3`/`00901ab` add expected-red/green coverage showing real apply rejects missing, invalid and optional-only Manager-issued probes after staged rendering but before active-file promotion/service action; the probes are persisted and signature-bound; post-promotion failure cannot report success/LKG; restart and active-version no-op paths require a fresh observation; and safe dry-run remains probe-free. Commits `4767cbe`/`11297e7` add exact provider read-back coverage: compatibility direct, workflow, and rollback record paths require complete RRset or exact-absence equality, while extra/duplicate/different/invalid/unavailable state is ambiguous without blind replay; dry-run is read-free and rollback ambiguity is not completed state. Commit `142f0f3` adds opt-in signed per-zone delivery metadata and Agent high-water; focused and PostgreSQL race tests prove stale/reused/downgraded generation/hash/epoch/token rejection before mutation and final-commit revalidation. The service-health lab embeds required UDP/TCP/refusal probes in desired state; the workflow-actions v3 lab retains equal PowerDNS expected/observed hashes and a direct UDP/TCP answer; the basic enrollment and signed transport/render labs explicitly opt out and are not activation evidence. Independent QA must still run the continuous binary in a qualified non-root container, interrupt it before promotion/after promotion/before LKG/after LKG, partition Manager, corrupt or roll back state and staged/active manifests, prove DNS continues serving, verify no repeated service activation, inspect permissions/secrets/logs/metrics, and independently compare desired content with PowerDNS primary, secondary, dnsdist and Unbound/resolver observations. API-supplied signed Agent probes remain subset-matched and provider read-back remains same-Manager/same-provider rather than an independent observer. PowerDNS-enforced renewable writer fencing, cross-node promotion, common Agent-only mutation routing, production activation gateways, rollback-resistant state and newer-generation forward recovery remain open.
| DNSSEC/time | Planned signing/rollover with healthy time | Excess skew, backward jump, interrupted rollover, expiring signature | New mutation stops safely; valid prior DNS continues |
| Frontend quality runner | Frozen-lock Docker build, lint, maintained API/mock contract execution, and Chromium readiness | Stale lock, image/package/browser mismatch, host-tool fallback, source mutation, timeout, secret artifact, cleanup error | Exact image/tool identities and test totals are recorded; source is unchanged; no host dependency or owned residue remains |
| Air-gap release | Offline install/upgrade from verified bundle | Tampered, mixed, unsigned, or older rollback bundle | Unsafe artifact rejected before mutation |

## 7. Regression model

### 7.1 Tiers

| Tier | Trigger | Required scope |
|---|---|---|
| `R0 Focused` | Every implementation change | Changed package/component tests plus static contract checks |
| `R1 Impacted` | Before independent QA | R0 plus directly connected database/API/Agent/DNS/browser smokes |
| `R2 Cross-cutting` | Before merge/review completion | Authentication, RBAC, audit, migrations, OpenAPI/routes, DNS correctness, backup metadata, secret exposure, and affected failure tests |
| `R3 Full` | Sprint exit, release candidate, migration/cutover gate | Full Docker-first unit/integration/browser/security/recovery/HA/UAT baseline |

Every defect fix receives a focused regression test that fails on the defective behavior and passes only after correction. The test is then assigned to an appropriate stable tier.

### 7.2 Current suites available for future execution

Current repository entry points include:

```text
make test
make lint
make api-contract-smoke
make lab-dns-smoke
make lab-workflow-smoke
make lab-workflow-schedule-ops
make lab-workflow-schedule-qa
make lab-workflow-scheduler-uat
make lab-workflow-actions-uat
make lab-zone-change-set-qa
make lab-agent-smoke
make lab-agent-secure-smoke
make lab-service-health-smoke
make lab-ha-smoke
make lab-zone-replication-smoke
make lab-tsig-transfer-smoke
make lab-failover-smoke
make lab-dnssec-smoke
make backup-smoke
make restore-plan-smoke
make fullstack-smoke
make e2e-full-contract
make e2e-all
make rc-validate
```

This list is an inventory, not a passing baseline. `make rc-validate` does not currently invoke the full Playwright suite, so browser regression must remain an explicit gate. The supported exact-contract path is Dockerized through T0395, while legacy direct E2E diagnostics can still require host npm/Chromium. Exact source `142f0f39a302b972084d08390a9567af6f38b607` passed the local `linux/arm64` aggregate with all 37 migrations and 142/142 exact API/mock tests with zero skipped/flaky/unexpected results, but it is not broad browser UAT or production acceptance. T0398's 27/27 focused checks and five-image source export/self-verification do not add a clean-target runtime pass.

For scheduling, `make lab-workflow-schedule-ops` retains only its accepted T0373 manual-dispatch scope. `make lab-workflow-schedule-qa` is the T0370/B0015 endpoint, concurrency, failure and durable-worker harness. The current exact-source run used all 37 migrations and distinct requester/operator credentials and passed 61 strict request/query, denial immutability, row-lock, dependency-loss, execution-start CAS, global-key, migration-backfill, automatic dispatch, valid/expired lease, startup-recovery, audit/log-scan and cleanup scenarios. The process-local mock provider proves no DNS serving or publication. `make lab-workflow-scheduler-uat` owns T0372's fresh Manager/PostgreSQL/PowerDNS schedule/unschedule, compatibility-dispatch and restart/automatic-worker browser journey. `make lab-workflow-actions-uat` owns T0366/T0378's distinct-role approval, schedule, unschedule, explicit execution and rejection journey.

`make lab-zone-change-set-qa` owns the bounded B0010/B0011 Manager/PostgreSQL concurrency qualification. It starts an isolated exact PostgreSQL fixture, seeds a populated migration-031 schema, applies migrations through 037, and exercises deterministic generation-zero backfill, one-winner/one-stale change-set and provider reservations, no-op/exact replay, changed-key conflict, immutable ledgers, audit redaction, projection tamper/drift rejection, post-opt-in legacy Manager-write fencing, provider/DNSSEC reconciliation and the delivery-fence allocation-to-final-persistence race. The stale zone projection is rejected with no desired-state/delivery side effect. The harness compiles the test binary before entering the isolated network and verifies zero owned containers, volumes and networks afterward. It intentionally has no Agent process, serial, reload or DNS-client assertion, so it is not publication, convergence, UAT or recovery evidence.

The maintained browser contract proves that ordinary 200, status 0, 408, 5xx and contradictory 2xx schedule/unschedule/execute outcomes are reconciled through GET only; exact state/time is required before success, only the affected request remains locked, no mutation retry occurs, and backend text/mismatched request IDs do not render. T0370 and T0371 are Done at bounded QA/regression scope. T0372, T0366 and T0378 are Done at bounded real-role UAT scope. T0378's v3 harness requires the successful execution result to retain exact equal structured PowerDNS RRset hashes and a positive observed serial, then independently queries the exact workflow-applied A record directly from disposable PowerDNS over UDP and TCP; both return `10.20.30.60`. The structured read-back is same-Manager/same-provider, while the direct query is direct-authoritative only; neither proves dnsdist, Unbound, cache, fleet or external-client convergence. Because the browser lock is in-memory, reload/restart outcome durability remains T0446. B0015 still lacks claim heartbeat/long-operation policy and production acceptance.

The architecture-maturity worktree contains aggregate `make test-unit`, `make test-integration`, `make test-regression`, `make test-uat`, `make test-security`, and `make ci` interfaces. Current evidence is exact: at source `142f0f39`, `make test-regression` passed complete Manager/Agent tests, 18 API fixtures, live PowerDNS/Unbound/dnsdist paths, Manager provider mutation, governed workflow publication, signed leased Agent apply, service health/Manager restart, two-site HA and scheduler QA `61/61` across 37 migrations. The scheduler retained SHA-256 `2f2833551b84707950cb1ee0d1336136bd36ce01c827c0104c8ddfe1a86d6ca0`; all run-owned and base-lab resources were removed. T0392 passed its bounded applicable API/mock browser subset through host tooling. `test-uat` intentionally exits blocked, and the Dockerized broad browser-UAT, recovery/PITR, strict RC, and production gates remain unfinished. No historical or narrow result substitutes for those gates.

### 7.3 Frontend Docker-runner qualification

Latest local-action candidate source `01d6a78211c4227e5d44da662a5c4ddad9f49a39` extends the BFF boundary with bounded local-browser action reauthentication while retaining the accepted OIDC action path. Exact run `t0395-01d6a782-57339` passed all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/SSR builds, zero-error lint, client/error 16/16 plus CSP/SSR 6/6, scans, and 144/144 browser/API/mock contracts with zero skipped/flaky/unexpected results and exact cleanup. Retained JSON SHA-256 is `49ce5288f3a95dcdabb7dc61db616b66cbd22a30f4045c11bde7e8105258027f`; source fingerprint is `ea0b33be5a1098b8e61109845b8e97e12fe0a465d25d0b3ce029a1f3586f7dd7`. Complete security and full lab-backed stable regression pass; scheduler run `t0370-01d6a782-1784341563-59237` remains 61/61 across all 41 migrations with retained SHA-256 `2535a4afcb120d8b9c9c070d27d6da93d0ef2c4a5c803fc9287006f7c77d0558`. QA must still exercise accepted production client-secret provisioning/rotation; complete local certificate-chain and revocation policy; production certificate issuance, delivery, renewal, revocation and CA rollover; rolling restart/rollback; provider failure and signing-key rotation; external log operations; mixed-version/cross-replica behavior; database failover/load/key rotation; protected proxy/link/HA; accepted provider MFA ceremony; direct-Manager action assurance; and production operator recovery. This is bounded implementation/regression and relevant component UAT evidence, not broad independent UAT or production acceptance.

Latest direct-Manager action candidate source `e9b77fdb4fbe8f668cda55c7fe7a6925a3073fc9` passed aggregate `t0395-e9b77fdb-80816` with all 41 migrations and 144/144 browser/API/mock contracts. Focused run `b0035-e9b77fdb-1784346297-81524` passed the direct local operator UAT journey: fresh mutation, stale mutation and password-change denial, safe read, new full login, deliberate retry, old-session denial, redacted audits, no replay, no sensitive output, and clean teardown. Complete security and stable regression pass; scheduler run `t0370-e9b77fdb-1784346806-85676` remains 61/61. QA must still exercise accepted production trusted time, provider MFA ceremony, high-risk API-token policy, identity/database/proxy HA/failover/load/key rotation, production secret/certificate lifecycle, broad independent UAT, and clean-target `HDNS-T0398`. This is bounded relevant component UAT, not production acceptance.

T0399 is the documentation prerequisite for T0395–T0398. T0395 provides and has executed the frozen-lock Docker runner with a dedicated internal, no-pull Manager/PostgreSQL fixture. Exact implementation source `5f8d0bed672bad4e366d5e855e55ac5a60f5ff11` passed explicit acquisition, all 40 migrations, PostgreSQL BFF integration 11/11, focused BFF/OIDC 47/47, client/SSR build, zero-error lint over 188 files, browser preparation, 142/142 exact contract execution without host Node/npm/Bun/npx fallback, artifact scans, unchanged source, and exact cleanup as `t0395-5f8d0bed-48773`. Retained JSON SHA-256 is `bd9a567c6526c6360a84f612411c454d13765be9d4b7a7284d60ebe9d6c5308c`; source fingerprint is `4351a0e607cf719f530577dae71efb87f63484d0a1e3a31d30ffad5563cb4f14`. The browser-bearer/localStorage-free boundary, encrypted PostgreSQL custody, cross-replica session/revocation/one-time-transaction behavior, shared cross-pool peer/account/API budgets, active/retained HMAC rotation bridge, default-off exact-address trusted-proxy enforcement, per-response CSP nonce, and fail-closed storage behavior passed. Committed-source unit, security and stable regression gates also passed, including scheduler QA 61/61 across all 40 migrations. This remains same-daemon implementation/regression evidence, not independent QA/UAT, live Keycloak, database failover/load/live HMAC-key rotation, cross-replica bridge-set attestation, live protected proxy/link/overwrite/HA, adaptive-control or versioned Unicode-canonicalization qualification. T0398 implements the exact five-image prebuilt-artifact export/verify/import and one-shot qualification boundary in source, with focused positive and fail-closed tests. It remains Blocked before independent execution on an initially empty daemon or VM using externally issued, independently hashed public-egress-denial evidence. T0396 QA and T0397 stable regression therefore remain Backlog.

The clean-environment matrix requires:

1. Exact Docker engine and daemon identity, source and target local image IDs, portable platform-manifest/config/rootfs/label identities, archive hashes, quality image platform, Bun version, frozen lock hash, resolved Playwright version, bundled Chromium revision, source SHA/fingerprint/context, operation, duration, and output root.
2. Successful build and lint, an actually executed maintained API/mock contract selection, test discovery with nonzero expected cases, and a credential-free browser launch check before any authenticated journey.
3. Exact product-version projection in the build and zero candidate content/index mutation. `node_modules`, dependency caches, browser caches, reports, traces, screenshots, and videos must be container/run-owned rather than trusted host inputs.
4. Isolated negatives for missing/malformed/stale lock, package/browser skew, absent browser, floating/substituted image, missing/extra/duplicate/tampered/linked/traversal/unreferenced archives, wrong platform, manifest or attestation digest mismatch, ambient or changed daemon selection, non-clean target, verification-after-load, unknown/conflicting operation, attempted host fallback, public download during run, read-only source violation, output/symlink escape, bounded timeout/interrupt, secret scan failure, approval/evidence collision, and cleanup residue/query failure. T0398's current source/static checkpoint covers only the subset named in its focused-test evidence; the remaining cases stay acceptance requirements until independently executed.
5. Unrelated file, process, container, image, volume, network, and cache canaries remain unchanged. Cleanup is exact-run only; no global Docker prune or broad host deletion is permitted.

A clean T0398 prebuilt-artifact import/execution pass on an initially empty local-Unix-socket target using externally issued, independently hashed public-egress-denial evidence would permit dependent frontend QA work to proceed. A source export, same-daemon preloaded pass, and focused tests do not. Even the bounded clean-target result would not prove dependency-mirror/no-network rebuild completeness, signed supply-chain provenance, multi-architecture or multi-browser support, broad role UAT, strict RC, production, or GA. No Manager API, OpenAPI schema, database, certificate, provider, or DNS serving recovery exercise is applicable to this tooling boundary.

T0395 validates hydrated role behavior, exact-origin token initialization, and quality-profile artifact scanning. Commit `ad51785` adds bounded T0473 evidence: raw API-mode SSR is neutral before actor resolution, delayed resolution stays neutral, malformed actor data never transiently mounts the application shell, and unknown roles receive no privileged shell/content. Source-bound run `t0395-32db81ad-77049` passed 6/6 CSP/SSR and 143/143 API/mock browser contracts. Independent every-role no-JavaScript/failed-bundle QA and live lifecycle/UAT remain open under T0473/R032. Secret safety of ordinary `on-first-retry` traces remains T0470/R030. Manager RBAC remains the authoritative enforcement boundary.

T0443 adds a separate authentication-mode matrix. QA must start both projects, deep-link and refresh them, verify mock role controls never appear in API mode, verify mock login creates no Manager bearer token or `/api/v1/` traffic, and inspect the default production bundle. Build negatives must cover explicit mock, conflicting mode/boolean, invalid mode and invalid boolean configuration without echoing rejected values. The matrix now passes inside the current 142/142 exact same-daemon Docker aggregate with zero skips, flaky, or unexpected results. Independent QA/UAT and clean offline-import qualification remain pending.

T0445 adds source/freshness review on every certified route. QA must inspect the visible origin and evidence labels separately, reject historical-as-current and capability-as-active claims, drive missing/invalid/future/threshold/stale observations, and prove source metadata neither authorizes a mutation nor hides an API error. The current local candidate passes 4/4 focused checks, 53/53 impacted regression and all 17 mock routes without Manager traffic. Exact Manager-backed route crawl, partial-response/error snapshots, per-value observation metadata and independent UAT remain pending.

### 7.4 Agent inbox capacity-recovery regression

The bounded `0c7a428` regression must remain in the complete Agent suite. QA fills the inbox with 1,024 acknowledged terminal entries, accepts a newer generation, and verifies exactly 768 older entries plus the new receipt remain, the high-water advances, and count/time/digest diagnostics persist after reload. A second fill/compaction must increase the cumulative count and change the chained digest; replay of a pruned old generation must still fail stale.

Negative cases fill capacity with unresolved or unacknowledged entries, inject claim material into acknowledged evidence, corrupt the count/digest/time summary, and approach counter overflow. Every case must fail closed without deleting an entry or advancing the new delivery. This is code-level capacity recovery, not independent repair or UAT: QA must not infer corruption repair, rollback resistance, activation proof, per-zone fencing or DNS convergence from it.

### 7.5 Manager compatibility provider-fence regression

The bounded `bb9a576` regression must preserve one shared PostgreSQL zone-row serialization boundary between first change-set opt-in and every covered Manager provider reservation. QA migrates a populated database through migration 033, starts one provider mutation, and verifies a concurrent covered mutation plus first opt-in are rejected before another remote call. Exact provider read-back may close success; provider error, read-back mismatch or finalization uncertainty must leave an ambiguous row, and the next mutation must return the sanitized unresolved conflict without retrying the provider. The `c68820b` extension migrates through 035, including the historical migration-033 metadata-hash repair, and permits only a fresh exact same-provider observation to transition that ambiguous row to succeeded and release the reservation in the same transaction as its immutable decision/audit evidence. The `7bfe00b` extension migrates through 036 and requires DNSSEC enable/disable to reserve first, bind canonical DNSSEC plus Manager zone metadata, read both provider status and zone metadata, and retain exact successful response data for a read-only idempotent replay.

Negative cases alter the Manager record projection or zone kind after planning, race two reservations, race the same DNSSEC idempotency key, reuse a DNSSEC key for changed input, recover a stale dispatch, attempt replay after ambiguity, race two reconcilers, change a retained reconciliation decision, return mismatched/duplicate/invalid/unavailable/wrong-provider read-back, fail Manager DNSSEC projection persistence, and inspect audit/error evidence for record values, ACME challenge material, private key material, idempotency keys or provider bodies. Presence and absence must be tested independently for RRsets and zones; exact replay must not perform another provider read or mutation. The provider-attempt state machine, unresolved partial unique index, per-zone idempotency index and append-only reconciliation ledger must remain valid, and cleanup must find zero run-owned resources. This is same-Manager/PostgreSQL compatibility evidence, not Agent-enforced zone fencing, independent observation, workflow-create coverage, DNSSEC custody/rollover/validation, DNS-client UAT or forward recovery.

### 7.6 Agent per-zone delivery-fence regression

The bounded `142f0f3` regression must preserve the migration-037 contract. QA selects only already-managed zones, supplies their IDs and canonical names in signed/expiring `auth-primary` desired state, and verifies that the Manager—not the caller—allocates an increasing token for one permanently assigned primary node. The immutable issuance/task payload and Agent receipt must retain exact zone generation/hash, initial epochs, token and envelope window. The Agent must save the normal receipt and every per-zone high-water before render or mutation.

Negative cases omit signing or expiry enforcement, use an unmanaged/duplicate/out-of-scope zone, target a non-primary node, tamper the signed token, mismatch the envelope window, reuse/lower a token or generation/epoch/recovery epoch, change the hash at one generation, corrupt retained high-water, assign another node, and advance the zone between allocation and final persistence. Every case fails before desired-state side effects or Agent mutation as applicable; the final race returns `NODE_ZONE_DELIVERY_FENCE_STALE`. Config-only delivery must not clear retained zone high-water. This is control-channel anti-replay evidence, not PowerDNS gateway enforcement, renewable writer lease, cross-node promotion, independent observation, rollback resistance or forward recovery.

## 8. UAT journeys

UAT validates supported outcomes through real interfaces; it does not certify internal implementation details.

### UAT-01: Governed DNS record change

- DNS Operator proposes a complete RRset change.
- A distinct authorized approver reviews diff, risk, expected generation, and recovery content.
- The request is queued and applied by the assigned Agent.
- UI shows Applying/Verifying/Converging until independent evidence satisfies Active.
- `dig` against required authoritative and resolver paths returns the intended full RRset.
- Auditor can trace actor, approvals, generation, hash, node, serial, observations, and final status.

### UAT-02: Conflict and denial

- A user submits a stale-generation edit and receives a clear conflict without mutation.
- Requester self-approval and unauthorized zone access are denied.
- A normal Manager direct-write attempt is denied after cutover.
- UI does not claim propagation or Active from Manager-DB or provider success alone.

### UAT-03: Scoped ACME DNS-01 automation

- Approved machine principal presents, verifies, and cleans an `_acme-challenge` TXT value in an allowed zone.
- Existing sibling TXT values are preserved.
- The same principal is denied for another name, record type, or zone.
- Certificate-client behavior outside the HexDNS DNS-01 contract is out of scope.

### UAT-04: Control-plane outage

- Disable Manager/control communication in an isolated environment.
- Confirm no new governed mutation proceeds.
- Confirm dnsdist/Unbound/client-serving authoritative secondaries continue returning the last independently verified answers.
- Restore control communication and confirm queued work resumes in order without replay.

### UAT-05: Drift and forward recovery

- Introduce an authorized test-only manual drift directly in the isolated PowerDNS canary.
- Observer reports Drifted and identifies affected path without exposing secrets.
- High-risk drift is not automatically overwritten.
- Approved recovery publishes LKG content as a newer generation and serial, then reaches Active through normal verification.

### UAT-06: Backup, PITR, and restore

- Select an identified restore point.
- Restore into isolation, validate integrity and application compatibility, assign a new recovery epoch, and reconcile.
- Demonstrate that a stale pre-restore Agent/task cannot write.
- Promote only after product and DNS evidence passes.

### UAT-07: Offline install and upgrade

- From a clean offline environment, verify artifact signature/digest/SBOM/provenance.
- Install the supported topology, complete acceptance, upgrade from the declared prior version, and exercise release rollback within the approved version floor.
- Reject tampered or unauthorized older artifacts.

## 9. Security and abuse regression

Security regression is required for any change to authentication, authorization, workflow, Agent protocol, DNS write path, secrets, database, backup, installer, or release artifacts. It includes:

- session fixation/rotation, expiry, revocation, CSRF, CSP, CORS, and rate-limit cases;
- OIDC `acr_values`/`max_age`, exact signed ACR/AMR/authentication-age selection, missing/malformed/unapproved/stale/future claims, cookie/server-row cap, and refresh non-extension cases;
- exact HTTP 400 OIDC `invalid_grant` same-identity containment, unrelated-subject preservation, legacy-row compatibility, identity-projection tamper rejection, ordinary-outage per-session behavior, database-commit-before-event/cleanup ordering, allowlisted event redaction, sink-failure continuation, and bounded cleanup; provider reuse/replay must not be claimed without independent provider evidence;
- server-side role and zone authorization with UI bypass attempts;
- neutral raw SSR plus no-JavaScript, failed/delayed hydration, missing-role, and unknown-role cases;
- API-token and ACME scope escalation attempts;
- invalid/expired/wrong-scope bundle and certificate cases;
- generation, epoch, recovery-epoch, and fencing replay/downgrade cases;
- command/path traversal and malformed archive/config cases;
- log, metric, audit, browser, retry-trace, fixture, support-bundle, and release-bundle secret scans;
- PowerDNS/database/metrics/management-interface exposure checks;
- database role-denial and TLS certificate validation;
- release tamper and rollback-protection checks.

A security failure blocks the slice. It cannot be accepted solely as a documented limitation when it violates a target invariant or exposes a secret/mutation path.

## 10. Failure and recovery regression

Required controlled failures include:

- Manager crash before and after outbox commit;
- Agent crash before inbox persistence, after persistence, after PowerDNS mutation, and before acknowledgement;
- Manager-to-Agent partition and two-writer partition;
- hidden-primary outage, required-secondary lag/outage, resolver disagreement, and TSIG transfer failure;
- observer outage and false Agent success;
- database primary failure and stale-primary fencing;
- WAL/archive corruption or missing segment;
- restore with an old Agent highest-seen state;
- signing service or trusted-time outage;
- interrupted DNSSEC rollover;
- disk-full/read-only state, malformed config, failed validation/reload, and failed health gate.

Every case must state expected serving behavior, mutation behavior, durable state, retry/dead-letter result, alert/audit evidence, and recovery action. “Service restarted” is not sufficient recovery evidence.

## 11. Defect policy

| Severity | Examples | Gate effect |
|---|---|---|
| `P0 Critical` | Unauthorized DNS mutation, two valid writers, data/zone loss, private-key or credential disclosure, serving outage contrary to availability invariant, unrecoverable restore corruption | Stop test/cutover/release immediately |
| `P1 High` | RRset sibling loss, false Active, replay acceptance, approval bypass, broken rollback/forward recovery, stale primary write, incorrect DNSSEC state | Blocks slice and release |
| `P2 Medium` | Bounded degraded behavior, incomplete diagnostics, recoverable UI/API inconsistency without unsafe mutation | Must be triaged; release requires explicit approved disposition |
| `P3 Low` | Cosmetic/documentation issue without misleading operational status | May be scheduled with evidence |

Failures create tracker defect rows with reproduction, requirement/ADR links, environment, evidence, owner, and regression-test requirement. A rerun closes the defect only when the original scenario and affected regression tier pass at the fix SHA.

## 12. Evidence and sign-off

Each QA/UAT run writes a concise summary under `docs/release/evidence/<sha>/<gate>/<run-id>/` or records an external sanitized artifact plus SHA-256. Required fields are defined in `docs/quality/TEST_STRATEGY.md`.

Sign-off records:

- exact scenario and acceptance criteria;
- actor/role and environment identity;
- exact commands/API/DNS queries;
- expected and actual outcome;
- audit/request/deployment IDs without secret values;
- test totals and defects;
- evidence paths/checksums;
- teardown status;
- QA, product/UAT, DNS, security, and platform approvals as applicable.

Videos, screenshots, and raw logs may support diagnosis but cannot replace machine-readable state, DNS answers, audit events, or recovery evidence.

## 13. Exit criteria

### Current BFF custody checkpoint

The `f5d3595` BFF client-key custody change began with a 1/4 expected-red result and passes 4/4 after correction; the corrected full-layout BFF/OIDC unit set is 67/67. Exact reviewed source `8ebca251` then passed the 41-migration frontend aggregate (PostgreSQL BFF 14/14, focused BFF/OIDC 67/67, browser contracts 143/143), live confidential Keycloak/Manager/PostgreSQL mTLS lifecycle, complete security, and lab-backed stable regression including scheduler 61/61. UAT is reasoned N/A for the internal startup-only guard, so `HDNS-B0028` is Done at bounded scope. Network-capable same-daemon execution, mutable lab DNS tags, AMD64-emulated Unbound, broader independent identity QA/UAT, clean-target offline qualification, and production certificate lifecycle remain explicitly outside that closure.

The `fac09fa` client-credential validation change began with 0/2 expected-red cases and passes focused 6/6 plus complete BFF/OIDC 69/69 after correction. Exact current source passed aggregate `t0395-fac09fa9-25170` (41 migrations, PostgreSQL BFF 14/14, browser contracts 143/143), live run `b0008-live-oidc-fac09fa9-26148`, complete security, and stable regression with scheduler `t0370-fac09fa9-1784316983-30404` at 61/61. UAT is reasoned N/A for this internal startup guard, so `HDNS-B0029` is Done at local current-pair scope. Chain/EKU policy, revocation, hot reload, trusted time, production lifecycle, broader independent identity QA/UAT, and clean-target qualification remain outside the closure.

The `6814b92`/`f8df639` OIDC assurance change began with 0/12 expected-red cases and passes final targeted 13/13 plus complete BFF/OIDC 82/82 after correction and senior review. Exact current source passed aggregate `t0395-f8df6393-55100` (41 migrations, PostgreSQL BFF 14/14, browser contracts 143/143), live run `b0008-live-oidc-f8df6393-55733`, complete security, and stable regression with scheduler `t0370-f8df6393-1784321539-59794` at 61/61. Bounded UAT is the live login, refresh inside the original assurance window, Manager-authorized overview, logout, and deterministic reauthentication requirement after expiry. `HDNS-B0030` is Done only for provider-signed BFF session-establishment assurance. At that checkpoint, direct Manager assurance remained separately tracked by `HDNS-B0031`; provider MFA ceremony, action-specific step-up, production identity/HA qualification, broader independent UAT, and clean-target ARM64 qualification remain outside the closure.

The `05b005e` Manager assurance change began with a 0/4 configuration/constructor checkpoint and a 4/21 signed-claim checkpoint in which all 17 denial cases exposed the old direct-call bypass. Final new focused coverage is 39/39, with the complete Manager suite and vet passing. Exact source `a2818ef235573bc021e65278c448beb1e414b896` passed aggregate `t0395-a2818ef2-81368` (41 migrations, PostgreSQL BFF 14/14, BFF/OIDC 82/82, browser contracts 143/143), live run `b0008-live-oidc-a2818ef2-81993` with separate provider/Manager assurance markers, complete security, and stable regression with scheduler `t0370-a2818ef2-1784325657-86057` at 61/61. Bounded UAT combines the live BFF journey with deterministic denial of a correctly signed direct access token lacking the configured assurance before binding/RBAC. `HDNS-B0031` is Done only at that access-token assurance scope. Provider MFA ceremony, action-specific step-up, production identity/HA qualification, broader independent UAT, and clean-target ARM64 qualification remain outside the closure.

The `d7d0be6` Manager client-certificate purpose change began with 0/3 expected-red wrong-purpose cases. Final focused Manager mTLS coverage is 9/9 and complete BFF/OIDC coverage is 85/85. Exact source `d7d0be605b27c4b06e49da9839d7db37c35777bb` passed aggregate `t0395-d7d0be60-97603` (41 migrations, PostgreSQL BFF 14/14, browser contracts 143/143), live run `b0008-live-oidc-d7d0be60-98281`, complete security, and stable regression with scheduler `t0370-d7d0be60-1784328271-3052` at 61/61. UAT is reasoned N/A for the internal startup guard; the live browser journey proves the accepted non-CA explicit-`clientAuth` path. `HDNS-B0032` is Done only at leaf-purpose scope. Complete local chain/revocation policy, exclusive-EKU minimization, hot reload, trusted-time qualification, production issuance/rolling rotation/CA rollover, broader independent identity QA/UAT, and clean-target ARM64 qualification remain outside the closure.

The `b1574a9` through `ed86e21` action-step-up change began with 0/5 focused cases, added separate 0/1 Strict-cookie and contradictory-present-cookie reviews, and exposed a 91/92 provider-grant expected-red checkpoint after live Keycloak revocation invalidated the replacement refresh token. Final BFF/OIDC coverage is 92/92. Exact source passed aggregate `t0395-ed86e215-25252`, live run `b0008-live-oidc-ed86e215-25941`, complete security, and stable regression with scheduler `t0370-ed86e215-1784335357-30000` at 61/61. Bounded UAT is the live stale mutation, same-identity provider reauthentication, return to the same-origin page, deliberate retry, replacement refresh and logout journey. `HDNS-B0033` is Done only for OIDC browser action freshness. Provider MFA ceremony, direct-Manager action assurance, production identity/HA qualification, broader independent UAT, and clean-target ARM64 qualification remain outside the closure.

The `01d6a78` local action change began at 92/96 server and 7/13 focused client cases. Exact source passed aggregate `t0395-01d6a782-57339`, complete security, and stable regression with scheduler `t0370-01d6a782-1784341563-59237` at 61/61. Bounded component UAT combines the Dockerized browser journey and independent-pool PostgreSQL proof: stale mutation denial, password-only same-user reauthentication, wrong-password retry with renewed CSRF, validated return, deliberate retry, encrypted token replacement, and no bearer or mutation replay. `HDNS-B0034` is Done only for local-browser action freshness. Direct-Manager action assurance, production identity/HA qualification, broader independent UAT, and clean-target ARM64 qualification remain outside the closure.

The `e9b77fd` direct-Manager action change began with a six-minute-old local session reaching a protected handler. Exact source passed aggregate `t0395-e9b77fdb-80816`, focused fresh-PostgreSQL run `b0035-e9b77fdb-1784346297-81524`, complete security, and stable regression with scheduler `t0370-e9b77fdb-1784346806-85676` at 61/61. Bounded component UAT proves full-login/fresh-mutation, stale mutation and password-change denial, safe read, second full login, deliberate retry, old-session denial, redacted audit, and no replay or sensitive output. `HDNS-B0035` is Done only for direct-Manager human-action freshness. Provider MFA ceremony, API-token high-risk policy, production trusted-time/identity HA qualification, broader independent UAT, and clean-target ARM64 qualification remain outside the closure.

A slice passes QA only when:

- all stated acceptance and denial scenarios pass;
- applicable security and failure scenarios pass;
- impacted and cross-cutting regression pass;
- UAT passes for user-visible or operational changes;
- migration and forward-recovery evidence exists;
- independent observer evidence agrees where DNS serving state is involved;
- no slice-caused P0/P1 remains open;
- all results are current-SHA and environment-clean;
- tracker, RTM, OpenAPI, schema, frontend, canonical docs, known limitations, and evidence are synchronized.

A release candidate additionally requires the full `R3` suite, isolated restore/PITR, HA/fencing, air-gap install/upgrade, security, failure, and signed UAT evidence. Production/GA remains `No-Go` unless every applicable GA requirement is backed by current executable evidence.

## 14. Resolved environment incident and remaining QA boundary

An authorized Docker Desktop restart restored containerd storage, project-only cleanup removed the stale CI resources, and the current-baseline default CI completed. The successful project and both controlled failure projects ended with zero labeled containers, volumes and networks; each unrelated canary retained the same identity and running state until its intentional removal.

The following remain outside that pass:

- browser UAT and authenticated browser role journeys;
- restore/PITR, forward-recovery and production failure drills;
- broader schema/frontend parity and the current 362-finding runtime-hardening closure; fixed route/method parity is 190/190, T0390 source parity is strict-green, T0391 has bounded public/fleet/browser proof, and T0392 has a fresh local current-worktree `linux/arm64` artifact/API/Agent/browser regression (its pre-frontend-quality-fixture inventory was 341);
- complete strict release-candidate, air-gap and GA execution.

No old report or narrow default-CI smoke may be promoted into those broader results.

## B0036 bounded operator/security UAT

Run `make lab-api-token-credential-policy-qa`: create a security-scoped machine credential and three target credentials with a fresh human session; require generic `403` for machine create, rotate, POST revoke, and DELETE revoke; prove all targets remain usable and inventory remains prefix-only; then deliberately rotate and revoke as the human. Acceptance requires all 41 migrations, exact persisted token/audit counts, no raw/hash/log/evidence exposure, unchanged source, retained sanitized evidence, and exact cleanup. It is not broad identity UAT or acceptance of unrelated machine mutations.

Run `make lab-oidc-binding-administration-qa`: on fresh PostgreSQL with the Manager's bounded OIDC configuration enabled, create a `security:read`/`security:write` machine token with a fresh human session; require generic non-cacheable `403` for machine binding create and verify zero rows; create one binding as the fresh human; require generic `403` for machine revoke and verify the same row remains active; then revoke deliberately as the human. Acceptance requires all 41 migrations, exact persisted binding/audit state `1|1|2|2`, metadata-only machine reads, no credential/subject denial-audit or Manager-log exposure, unchanged source, retained sanitized evidence, and exact cleanup. Run the pinned live Keycloak lifecycle separately for provider-token authentication through a human-created durable binding. This bounded combined evidence is not the still-unaccepted subject-verification/recovery ceremony or broad production identity UAT.

Accepted B0037 evidence is fresh-PostgreSQL `b0037-247e0acd-1784354817-50273`, aggregate `t0395-247e0acd-50516` at 144/144, live Keycloak `b0008-live-oidc-247e0acd-51389`, complete security, and scheduler `t0370-247e0acd-1784356479-58004` at 61/61. Each source-bound run records unchanged source and exact cleanup. The first regression attempt is rejected environment evidence because Docker evicted approved fixture images after HA; the unchanged rerun passed only after the exact fingerprint and pinned toolchain digests were restored.
