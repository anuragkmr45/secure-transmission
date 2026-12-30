---
title: HexDNS V1 Architecture-Maturity Sprint Plan
status: draft
scope: HexDNS Version 1 architecture-maturity and delivery program
owner_role: Product Manager and Scrum Master
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD, PRD, FRD, NFR, TRD, GA, RTM]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS V1 Architecture-Maturity Sprint Plan

## Purpose and planning rules

This plan orders outcomes by dependency; it is not a calendar promise. The canonical row-level source of delivery status is `docs/planning/HEXDNS_DELIVERY_TRACKER.csv`. A sprint outcome is complete only when its tracker tasks satisfy the repository Definition of Done at the same Git SHA.

No production implementation may begin until `DOC-1`, `DOC-2`, `PLAN-1`, and `PLAN-2` pass. A document, test definition, historical release result, lab result, or dry-run does not by itself prove current runtime or production readiness.

The `ENV-DOCKER-001` incident and isolated-CI lifecycle defects are resolved for the bounded default gate. Current-baseline `make ci`, exact-project cleanup, fixed-port partial-start failure, first-smoke failure and unrelated-canary preservation passed their recorded criteria. Browser UAT, strict RC, recovery/PITR and production/GA remain separate unpassed gates.

## Dependency spine

```mermaid
flowchart LR
  D0["D0: DOC-1"] --> D1["D1: DOC-2"] --> D2["D2: PLAN-1/PLAN-2"]
  D2 --> S01["01: Contract parity"]
  S01 --> S02["02: Complete RRsets"]
  S02 --> S03["03: Governed lanes"]
  S03 --> S04["04: Outbox/ledger"]
  S04 --> S05["05: Agent runtime/fencing"]
  S05 --> S06["06: Agent-only writer"]
  S06 --> S07["07: Independent observation"]
  S07 --> S08["08: Forward recovery"]
  S08 --> S09["09: Security hardening"]
  S09 --> S10["10: Time/DNSSEC/DR/HA"]
  S10 --> S11["11: Air-gap RC evidence"]
```

The architecture decision dependency within this sequence is `ADR-0022 -> ADR-0023 -> ADR-0024 -> ADR-0027 -> ADR-0020/ADR-0021 -> ADR-0025 -> ADR-0026`. Security, automation-lane, BFF, DR, and key-custody decisions constrain every affected slice even where they are delivered later.

## Planning maturity sprints

| Sprint | Outcome | Entry | Exit evidence | Current state |
|---|---|---|---|---|
| `HDNS-SPRINT-D0` | Canonical current-SHA requirements, as-built architecture, supersession, corrected paths/commands/versions | Verified repository baseline | Technical-writer and architect contradiction scan passes; formal requirement/status rows agree with executable evidence | **Passed:** DOC-1 review, static validation and tracker evidence are synchronized |
| `HDNS-SPRINT-D1` | Target architecture, ADRs 0020–0031, lifecycle, trust boundaries, migration/cutover, Docker and quality topology | D0 evidence is available for review | Architect, DNS, security, and platform reviews record no unresolved P0 contradiction; ADRs remain Proposed until human acceptance | **Passed as planning baseline:** cross-role review is complete; ADRs remain Proposed and runtime-unproven |
| `HDNS-SPRINT-D2` | Canonical tracker/schema, RTM, sprint plan, risk register, QA plan, validators and implementation order | D0/D1 facts and decisions represented | PLAN-1/PLAN-2 pass; every requirement and legacy item is mapped; validators pass; Ready rows meet Definition of Ready | **Passed:** 386/386 bounded acceptance coverage, 205/205 checklist and 33/33 backlog disposition; fixed-route tasks `HDNS-T0359`–`HDNS-T0362`, version-contract task `HDNS-T0394`, source task `HDNS-T0390`, corrected bounded artifact task `HDNS-T0393`, scan-corrected public/fleet/browser QA task `HDNS-T0391`, current-worktree stable regression task `HDNS-T0392`, Dockerized-frontend documentation/implementation tasks `HDNS-T0399`/`HDNS-T0395`, workflow decision-body/security/QA/regression/UAT tasks `HDNS-T0363`/`HDNS-T0367`/`HDNS-T0364`/`HDNS-T0365`/`HDNS-T0366`, truthful action contract/implementation/QA/regression/UAT tasks `HDNS-T0379`/`HDNS-T0375`/`HDNS-T0376`/`HDNS-T0377`/`HDNS-T0378`, scheduling contract/implementation/Ops/QA/regression/UAT tasks `HDNS-T0374`/`HDNS-T0369`/`HDNS-T0373`/`HDNS-T0370`/`HDNS-T0371`/`HDNS-T0372`, record-publication contract/Dev/QA/regression/UAT tasks `HDNS-T0384`/`HDNS-T0380`/`HDNS-T0381`/`HDNS-T0382`/`HDNS-T0383`, defects `HDNS-B0001`/`HDNS-B0002`/`HDNS-B0003`/`HDNS-B0023`, and CI defects `HDNS-B0025`/`HDNS-B0026` are Done. T0366/T0378 passed a distinct-role browser approval/schedule/unschedule/execute/reject journey through the BFF cookie session without claiming an independent DNS answer. B0024 and B0011 remain In Progress. B0011 now has bounded workflow outbox/attempt ledgers, outbound Agent result retry, append-only Manager-issued delivery history with node/config/generation binding, a bounded Agent-local receipt/result inbox, node-wide generation/high-water, an oldest-generation leased task with hashed tokens/expiry/backoff/late-worker denial/poison quarantine, authorized secret-free Manager retry/supersede with immutable reason/audit history, and exact shared read-back for Manager direct/workflow/rollback record mutations. Claim renewal is implemented; Agent-inbox repair, proof of prior non-activation, per-zone generation/epoch/writer fencing, rollback-resistant Agent state, Agent-only/ACME/zone-mutation unification, independent read-back and newer-generation recovery remain open. T0398 remains the sole tracker row marked Blocked/deferred for suitable clean ARM64 hardware; T0396/T0397 remain dependency-ordered Backlog. Product, release and GA remain NO-GO / UNVERIFIED. |

## Baseline maturity score

This score is a planning instrument, not a GA percentage. It is intentionally conservative and may increase only with the evidence level below.

| Score | Evidence level |
|---:|---|
| 0 | Missing, contradicted, or required executable evidence unavailable |
| 1 | Inventoried/documented foundation with material implementation or evidence gaps |
| 2 | Coherent design/mapping or partial implementation with static validation; independent runtime/acceptance proof absent |
| 3 | Current-source-baseline executable evidence plus independent QA for the stated scope |
| 4 | Definition of Done, recovery/security evidence, required human acceptance, and release synchronization all pass |

| Dimension | Baseline /4 | Evidence and reason |
|---|---:|---|
| Canonical requirements and truthfulness | 2 | DOC-1 contradiction review and canonical static validation pass; product/runtime proof and human product acceptance remain outside this evidence |
| Target architecture and migration safety | 2 | ADRs 0020–0031 and state/cutover/trust/recovery models passed static cross-role review; ADRs remain Proposed and runtime proof is absent |
| Tracker and traceability | 2 | Formal inventory, RTM and bounded acceptance coverage are each 386/386; 205 checklist and 33 backlog mappings are preserved; implementation evidence is absent |
| Static quality automation | 2 | Canonical checks pass and 31/31 isolated positive/negative validator cases cover evidence, dependency, traceability, canonical version-contract inclusion, route discovery, deterministic Compose, lifecycle failure and mutation guards |
| Docker/runtime quality evidence | 1 | Current-baseline default CI and exact-project cleanup passed; controlled startup/smoke failures preserved unrelated state, but browser UAT, recovery/PITR, strict RC and production evidence remain absent |
| Product/API contract parity | 1 | Fixed route/method parity is now 179/179, but body/field/UI/version contradictions remain for Sprint 01 |
| DNS state/deployment architecture in runtime | 0 | Bounded outbox/attempt/result/issuance/inbox ledgers and a per-node generation/high-water exist, but complete per-zone RRset generations, leased delivery, writer fencing, Agent-only writer and observer are not implemented |
| Security target controls | 1 | RBAC/audit/PKI foundations exist; BFF, mandatory mTLS/anti-replay, trusted time and production custody remain incomplete |
| Backup, restore, HA and forward recovery | 0 | Portable export/plan/lab foundations do not prove PITR, executable restore, HA fencing or forward recovery |
| Air-gap release/GA evidence | 0 | Historical RC evidence exists, but current-baseline release gates are unrun and GA remains NO-GO |
| **Total** | **11/40 (27.5%)** | Planning/static baseline plus bounded local CI lifecycle evidence; not product completion or production readiness |

The 11/40 score records the independently reviewed planning checkpoint and one bounded runtime-quality increment. A later score may increase only from current-source executable product evidence and the complete per-task quality loop. Implementation order remains the dependency graph above and the sprint/task dependencies in the canonical tracker.

## Implementation sprints

| Sprint | Bounded outcome | Primary ADRs | Required evidence before exit |
|---|---|---|---|
| `HDNS-SPRINT-01` | OpenAPI/route/frontend contract parity; truthful UI messages; one version source; Dockerized frontend quality path and repository CI command | 0029 | Complete route/method parity; request-field tests; record UI does not claim publication after Manager-only persistence; version validator; Docker build/lint/tests |
| `HDNS-SPRINT-02` | Canonical complete RRsets, immutable zone change sets where needed, generations, hashes, and optimistic concurrency | 0022 | Multi-value sibling-preservation; canonicalization; stale-write/no-op; migration/backfill; P0 `HDNS-T0426` proves supported-profile all-or-none serving publication under failure or disables consistency-required multi-RRset changes |
| `HDNS-SPRINT-03` | One governed human workflow, expiring audited break-glass, and policy-scoped ACME DNS-01 lane | 0020, 0028 | Requester/approver separation; quorum; immutable evidence; break-glass expiry; ACME name/type/zone denial tests |
| `HDNS-SPRINT-04` | Transactional desired state, deployment ledger, outbox, retry/dead-letter, and non-mutating shadow dispatch | 0023 | Atomicity; duplicate/out-of-order delivery; claim expiry; poison task; restart with pending work; migration recovery proof |
| `HDNS-SPRINT-05` | Containerized continuous Agent, durable inbox/highest-seen state, mTLS, bundle authorization/signature/expiry, jitter and health; minimum trusted-time source/skew/backward-movement and lease-quiescence gate required for fencing | 0024, 0027, 0031 | Invalid signature/expiry/scope/replay tests; clock-skew/backward/unavailable-time mutation denial; non-overlapping lease/request margin; crash/restart; safe shutdown; Manager outage while last verified DNS serves |
| `HDNS-SPRINT-06` | Exclusive low-risk per-zone canary to Agent-only hidden-primary writer; local PowerDNS API; read-only secondaries; serial observation; pre-canary independently verified snapshot and minimal newer-generation forward-recovery drill | 0020, 0021, 0024, 0026 | `HDNS-T0425` default-denies catalog zones and `HDNS-T0426` resolves/blocks consistency-required atomicity before canary; then single-writer/fencing, transfer, stale-writer, Manager-denial, out-of-process verification, snapshot/recovery and outage evidence pass. No global cutover yet |
| `HDNS-SPRINT-07` | Separate observed state, independent read-only observer, quorum, lifecycle, drift and governed reconciliation | 0025 | False-success disagreement; manual drift; secondary/site lag; negative-cache convergence; high-risk records never automatically repaired |
| `HDNS-SPRINT-08` | Expand forward recovery, recovery epochs, mixed-version protocol gates and partial-failure safety; authorize expansion from bounded canaries to normal writer only after Sprint 07 observation and this gate pass | 0024, 0026 | Crash-after-provider-success; two-writer partition; restored stale Agent; old/new protocol rejection; LKG content as newer generation; governed global-cutover decision and non-canary Manager mutation denial |
| `HDNS-SPRINT-09` | BFF sessions, CSRF/CSP/exact CORS, rotation/step-up, DB role/TLS hardening, dnsdist and management-interface controls | 0029, 0031 | Session-fixation/CSRF/CSP tests; zone authorization; DB denial; management exposure; DNS abuse/rate-control tests |
| `HDNS-SPRINT-10` | Expand Sprint-05 trusted-time foundation for production operations and DNSSEC; DNSSEC lifecycle/custody, pgBackRest/WAL/PITR, isolated restore, recovery epoch and Manager DB HA/fencing | 0030, 0031 | Long-duration/source-failover clock behavior; interrupted rollover; PITR; post-restore reconciliation; stale DB primary fencing; documented custody ceremony |
| `HDNS-SPRINT-11` | Reproducible air-gap supply chain, scale/soak/failure suites, full regression, role UAT and honest release evidence | all accepted V1 ADRs | Tampered/mixed/old release denial; clean offline install/upgrade; capacity-target evidence; restore/failover/security regression; signed UAT; GA checklist reconciliation |

## Gate applied to every implementation task

1. Select the highest-priority unblocked `Ready` task whose dependencies are `Done`.
2. Re-verify current code, configuration, schema, docs, and target behavior.
3. Define migration, compatibility, and rollback or forward recovery before coding.
4. Add focused tests, make the smallest cohesive change, and conduct senior review.
5. Run Dockerized developer verification, independent clean-environment QA, impacted regression, applicable UAT, and security/failure tests.
6. Synchronize code, OpenAPI, migrations, RTM, tracker, risks, known limitations, and evidence at one SHA.
7. Mark `Done` only when every applicable Definition-of-Done criterion passes. Create a defect row on failure.

## Stop/go policy

- Stop a cutover if writer identity is ambiguous, an Agent accepts stale state, desired and observed state cannot be distinguished, recovery would lower generation/serial, required secondaries are outside the stated quorum, or independent verification is unavailable.
- Stop release promotion for any open P0/P1 defect, untested migration/recovery path, readiness claim without current evidence, secret exposure, or unsigned/unverified air-gap artifact.
- A Manager, signer, or Agent outage may stop new mutations; it must not remove the last independently verified serving state.
- Legacy mutation paths remain only for an explicit, expiring, audited migration or break-glass gate and must never create two concurrent normal writers.

## Re-estimation and status control

Story points are estimates, not evidence. Re-estimate after D2 validation and whenever a dependency or acceptance boundary changes. Only the canonical tracker changes row status; this plan summarizes outcomes and must not be used to bypass task-level gates.
