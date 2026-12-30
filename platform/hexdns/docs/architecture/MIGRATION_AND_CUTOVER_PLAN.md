---
title: HexDNS V1 Migration and Cutover Plan
status: proposed-human-acceptance-pending
scope: Reversible migration from Manager-direct PowerDNS writes to fenced Agent-only normal writes
owner_role: Principal Architect and Platform Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [FRD, NFR, TRD, GA]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027]
---

# Migration and Cutover Plan

## 1. Purpose

This document defines migration safety and evidence boundaries. It does not authorize production cutover. Each stage requires its own tracker tasks, tests, review, canary evidence and explicit gate.

## 2. Current starting point

- Manager direct apply and workflow execution can call PowerDNS.
- ACME DNS-01 also synchronizes TXT RRsets through the Manager provider.
- Generic deployment can send one value rather than the full RRset.
- B0012 adds a source-tested continuous Agent process, version-based local restart guard and a single-result outbound retry record while retaining `poll-once`. B0011 migration 027 retains newly issued Manager desired-state envelopes append-only and binds identified Agent results to the authenticated node and issued config version. Commit `da94092` adds a bounded Agent-local inbox; migration 028 adds a positive per-node generation/high-water; migration 029 adds oldest-generation claim/expiry/backoff/dead-letter; migration 030 adds authorized audited retry/supersede; commit `7a6a469` adds exact live-claim renewal plus lease-aware cancellation; and migration 037/commit `142f0f3` add an opt-in signed per-zone generation/hash/initial-epoch/token projection with Agent-local high-water and final-persistence revalidation. The transport lease remains node-wide, the new zone token is not a renewable PowerDNS writer lease, PowerDNS does not enforce either value, cross-node promotion is absent, and Agent state has no supported repair or rollback-resistant storage.
- No canonical observed-state reconciliation exists.
- Backup is supplemental JSON and restore is rehearsal-only until isolated PITR recovery is implemented.

## 3. Migration principles

1. Expand before contract; no same-stage destructive removal.
2. Deterministic backfills are repeatable and measured.
3. New paths begin in observe/shadow mode without mutation.
4. Canary the lowest-risk zones and one node/site.
5. Compare legacy and target observed answers, not only API responses.
6. Cut normal writes behind feature flags and a recorded gate.
7. Keep legacy mutation only while rollback/cutover requires it.
8. After writer cutover, emergency access is expiring, audited break glass.
9. Recovery after cutover is forward-only.
10. Mixed Manager/Agent versions reject unsupported critical semantics safely.

## 4. Stages and exit evidence

| Stage | Change boundary | Exit evidence | Safe fallback |
|---|---|---|---|
| 0. Documentation baseline | Canonical docs, ADRs, tracker, validators | DOC-1/2 and PLAN-1/2 pass | No runtime change |
| 1. Contract truth | OpenAPI/frontend/version/UI corrections | Contract and regression tests | Existing runtime retained |
| 2. RRset expansion | Add canonical RRset, generations/hashes and stale-write API | Backfill parity; sibling tests | Legacy schema remains readable |
| 3. Governed workflow | Human edits become drafts; automation lane explicit | Role/approval/break-glass tests | Feature-flagged legacy flow |
| 4. Delivery expansion | Add desired/outbox/deployment/dead-letter schema | Restart, duplicate and order tests | Dispatcher disabled/shadow only |
| 5. Agent expansion | Container, continuous loop, inbox, mTLS, anti-replay, and minimum trusted-time/lease-quiescence gate | Crash/replay/outage plus skew/backward/unavailable-time tests | Existing Agent commands remain; mutation gate stays off |
| 6. Shadow | Agent computes and verifies intended writes without mutation | Legacy-versus-shadow hash/query parity | Disable shadow consumers |
| 6A. Canary safety kernel | Persist independently verified content snapshot and prove minimal newer-generation/effective-serial forward recovery | Snapshot integrity, recovery authorization, primary/secondary/resolver re-verification | Remain shadow-only; no mutating canary without this pass |
| 7. Canary writer | Fenced Agent writes selected low-risk zones exclusively; Manager is denied for those zones only | Non-overlapping lease/quiescence, local writer lock/API isolation, old-primary transfer denial, and out-of-process non-writer QA verifier evidence from primary/secondaries/resolver plus forward-recovery drill | Stop canary assignment; issue governed forward recovery if mutation occurred |
| 8. Reconciliation | Independent observer/drift/convergence active for canary and candidate zones | Manual-drift, false-success and quorum tests | Observe/alert-only mode; no global cutover |
| 9. Recovery and compatibility expansion | Full failure matrix, recovery epochs and mixed-version gates | Crash/partition/restore/version evidence | Keep deployment bounded to existing canaries |
| 10. Normal cutover | Agent-only normal writer expands to approved scope after stages 8 and 9 | Per-zone Manager direct-write denial and full regression/UAT/security/recovery evidence | Bounded audited break glass only; recover forward |
| 11. Contract legacy | Remove normal legacy path after compatibility window | Mixed-version/upgrade/release-rollback evidence | Release rollback within approved version floor |

## 5. Feature-flag boundaries

Flags must distinguish at least canonical read/write, outbox production, Agent shadow, Agent canary zones, Agent normal writer, node-local break glass, observer mode and repair mode. Defaults remain non-mutating until the associated gate passes. A flag does not replace authorization, fencing or durable evidence.

## 6. Backfill rules

- Read every Manager RRset with all active sibling values.
- Canonicalize using an explicit version and compute desired hash.
- Compare with live PowerDNS read-only export before assigning baseline state.
- Record conflicts rather than overwriting.
- Assign initial generation deterministically inside each zone.
- Make scripts restartable with checkpoints and summary counts.
- Never print TXT challenge values, credentials, keys or protected data.

## 7. Canary selection

Canaries exclude production apex/delegation, DNSSEC rollover, infrastructure names, reverse-zone bulk changes, wildcards, catalog zones and zones without independent verification. Catalog zones remain disabled and outside V1 cutover until a separate accepted safeguard ADR and mass-deletion/propagation/recovery tests pass. Canary prerequisites include current backup, restore rehearsal, node identity, valid trusted time with enforced skew/request margin, secondary health, an independently verified content snapshot, and a tested newer-generation/effective-serial recovery path.

The Stage-7 verifier is an out-of-process QA container/harness with a separate non-writer identity, no PowerDNS API key and no writer-gateway route. It uses authoritative DNS/read-only projection evidence from the primary, required secondaries and resolver/edge paths. The canary may become `Active` only when this verifier satisfies the configured canary policy; otherwise it remains `Verifying`/`Converging` and the stage fails. The permanent observer delivered in Stage 8 is mandatory before any scope expansion.

## 8. Cutover gate

Normal Manager writes are disabled per canary zone only after the canary safety prerequisites pass. Broad/non-canary Manager writes are disabled only after:

- complete-RRset parity passes;
- outbox/inbox retry, duplicate and crash tests pass;
- fencing rejects stale writers;
- successor leases cannot overlap the previous expiry plus provider-request/clock-skew margin unless independent hard-fence evidence exists;
- only the exclusive local writer can reach the primary API, and secondary transfer authorization rejects the previous primary after reassignment;
- continuous Agent runtime is supervised and hardened;
- hidden-primary transfer and secondary quorum are proven;
- independent observer agrees;
- forward recovery drill passes;
- the recovery/compatibility expansion gate passes after observation;
- security, regression, UAT and rollback evidence is current at one SHA.

## 9. Break glass

Break glass is not a second writer and never restores central Manager/provider access. A separate Manager or offline recovery authority issues a signed, expiring envelope after step-up/dual control; the existing node-local writer gateway executes only its bounded zone operation after normal claims quiesce under the current epoch/fence. It records actor, authority, reason, TTL, before/after hashes and mandatory post-action reconciliation. If the gateway, current fence or independent authorization is unavailable, mutation is denied while existing DNS keeps serving.

## 10. Restore interaction

Restore occurs into isolation, validates PITR target and consistency, assigns a new recovery epoch, revokes old claims/fences, updates Agent trust state, and verifies primary/secondary/resolver evidence before traffic cutover. Old Agents cannot replay pre-restore tasks.

## 11. Legacy removal

Legacy tables/endpoints/flags are removed only in a later contract migration after telemetry shows no supported clients use them, current and previous supported Manager/Agent versions pass mixed-version testing, release rollback remains possible, and documentation/RTM/tracker evidence is synchronized.

## 12. Current execution boundary

The Docker environment incident is resolved and the bounded default CI passed, but that command did not execute or approve any migration/cutover stage in this plan. No stage may be marked passed until its own current-SHA schema compatibility, fencing, canary, rollback/forward-recovery, independent QA, security and operator evidence succeeds.
