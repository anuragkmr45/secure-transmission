---
title: HexDNS V1 Recovery and Forward Rollback
status: proposed-human-acceptance-pending
scope: HexDNS Version 1 DNS deployment recovery, last-known-good state, database PITR, failover, and restoration
owner_role: Principal Architect, Platform Engineer, and DNS Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [FRD, NFR, TRD, GA, RTM]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0030, ADR-0031]
---

# HexDNS V1 Recovery and Forward Rollback

## 1. Status and terminology

This document describes both current recovery foundations and the target forward-recovery model. Target procedures are not implemented or runtime-proven at the reviewed SHA. The bounded default CI later ran DNS/HA smokes and CI-lifecycle failure cleanup, but it did not execute rollback, restore, PITR, forward recovery or a production failover drill; none of those broader gates is passed here.

The terms are distinct:

| Term | Meaning |
|---|---|
| Current Manager workflow rollback | Execute inverse provider operations and update Manager desired rows afterward |
| Current Agent local rollback | Replace the Agent `active` directory with the older `previous` directory |
| Release rollback | Return to a previously supported software artifact within an approved compatibility/version floor |
| Database restore | Recover PostgreSQL state from a backup/PITR source into an isolated database environment |
| Target forward recovery | Publish selected verified content as a newly authorized, higher desired generation and effective SOA serial |

“Forward rollback” in the filename means forward recovery of prior content. It does not authorize generation, serial, epoch, schema, or software rollback below an anti-replay/version floor.

## 2. Current behavior

### 2.1 Manager inverse provider rollback

The current workflow generates rollback items from pre-change state. For record creation it may generate a delete; for record update/delete it may generate an upsert of the previous single record value. Zone create/delete rollback remains unsupported in important cases.

When enabled by `HEXDNS_ENABLE_WORKFLOW_ROLLBACK`, the Manager:

1. Reads the stored rollback plan.
2. Performs rollback items sequentially through the configured DNS provider.
3. Stops on the first provider failure.
4. Records per-item results.
5. Updates Manager desired rows for successfully completed inverse operations.

This is non-transactional across PowerDNS and Manager PostgreSQL. It can partially succeed, and generic upsert rollback uses one value rather than reconstructing a complete RRset. It is not the target forward-recovery model.

The lab rollback script verifies record deletion directly against PowerDNS. It explicitly allows dnsdist/Unbound to continue returning a cached positive answer until TTL expiry. That smoke definition is useful current behavior, but it does not prove higher generation/serial recovery, fencing, independent observation, or complete-RRset restoration.

### 2.2 Agent older-local-version rollback

Current Agent promotion:

- renders under `<stateDir>/staged/<version>`;
- moves the current `active` directory to `previous`;
- copies staged files to `active` when apply is enabled;
- writes the last-known-good marker only after the health gate passes.

Current `Rollback` moves the failed `active` directory aside and renames `previous` back to `active`. It writes the older manifest version to `last-known-good`. This is file-level recovery only. The Agent state now also stores a node-wide desired-delivery generation high-water, but rollback does not create a newly authorized DNS deployment generation or verified snapshot. The file is not rollback-resistant, and the Agent still stores no verified DNS content hash, per-zone generation, zone/recovery epoch, fence, authoritative observations, or effective serial.

The strength of local rollback is also bounded by the selected service controller. Restoring files does not by itself prove that a daemon reloaded them or that authoritative/secondary/resolver paths converged.

### 2.3 Portable backup and restore rehearsal

The current Manager backup creates a `hexdns.backup/v1` tar archive containing portable JSON projections and documents, plus a manifest and SHA-256 checksum. Files are created with restrictive modes. AES-GCM archive encryption is available only when configured; encryption is disabled by default.

The manifest identifies the format as `portable-json-plus-docs`. This is useful supplemental export/inspection evidence, not a physical PostgreSQL backup, WAL archive, PITR source, or complete PowerDNS database recovery mechanism.

`PlanRestore` always returns:

- `DryRun: true`;
- `CanExecute: false`;
- compatibility `plan-only`;
- database replacement and service restart steps marked blocked.

When restore configuration allows creation of a restore job, that job remains dry-run and performs no database replacement. The enabled path verifies the archive checksum and each manifest artifact, then records a rehearsal result. `make lab-dr-drill` is defined to prove backup verification and restore planning without destructive restore; `make restore-plan-smoke` additionally proves the rehearsal path. Neither target is a production database restore test.

## 3. Why target recovery is forward-only

After generations, epochs, leases, fencing, signed envelopes, durable delivery, and independent observations exist, reusing an old deployment envelope would:

- violate highest-seen anti-replay state;
- risk enabling a stale writer or claim;
- make per-zone ordering ambiguous;
- permit an older desired hash under an old authorization context;
- create unclear secondary transfer behavior if SOA serial moves backward or is reused;
- break reconciliation history and incident evidence.

Therefore, old content may be selected, but its authority is new. Recovery creates a new immutable desired generation, uses the current/new epoch and fencing token, lets PowerDNS assign an effective serial newer than the failed state, and passes normal independent verification before becoming Active.

## 4. Target verified snapshot

An LKG snapshot is not merely a config-version string. It is an immutable record containing at least:

- zone and snapshot identity;
- complete canonical RRsets and zone-level policy/config needed to serve them;
- canonicalizer/schema/protocol versions;
- source desired generation and desired hash;
- source zone and recovery epochs;
- effective PowerDNS SOA serial observed when verified;
- primary read-back evidence;
- each required authoritative secondary's serial/hash/answer evidence;
- resolver/dnsdist path evidence and convergence timestamps;
- DNSSEC/trust-anchor state where applicable;
- Agent/node and observer identities;
- verification policy/quorum and final classification;
- originating change request, deployment, audit, and artifact references;
- creation, verification, retention, and integrity metadata.

A snapshot becomes LKG only after independent verification establishes Active. Agent/provider self-report alone is insufficient. Failed, merely applied, still-converging, degraded beyond policy, or unverified states cannot become LKG.

## 5. Target forward-recovery workflow

```mermaid
sequenceDiagram
    participant Operator
    participant Manager
    participant DB as Manager PostgreSQL
    participant Agent
    participant PDNS as Hidden primary
    participant Observer

    Operator->>Manager: Request recovery from verified snapshot
    Manager->>DB: Validate policy, snapshot, current generation and epochs
    Manager->>DB: Approve/commit newer desired generation + outbox
    Agent->>Manager: Claim with current lease/fence
    Agent->>Agent: Verify signature, node/zone, generation, epochs and expected-before hash
    Agent->>PDNS: Apply complete snapshot content as new generation
    PDNS-->>Agent: Effective serial newer than failed state
    Agent-->>Manager: Apply/read-back evidence
    Observer->>PDNS: Independent primary/secondary/resolver verification
    Observer-->>Manager: Observed serial/hash/quorum evidence
    Manager->>DB: Mark recovered generation Active and retain failed history
```

Required stages:

1. Freeze conflicting new work for the affected zone without stopping DNS serving.
2. Identify the failed/current generation and classify the failure.
3. Select an independently verified snapshot compatible with the current canonicalizer/schema policy.
4. Compute the complete target zone state and expected-before hash.
5. Obtain normal recovery approval or an explicitly scoped expedited emergency approval.
6. Commit a new desired generation, recovery lineage, deployment ledger, and outbox atomically.
7. Acquire the current writer lease and a newer fence; after restore/reassignment, use a newer recovery/zone epoch.
8. Agent applies complete RRsets to its assigned hidden primary and reads them back.
9. PowerDNS owns the effective SOA serial, which must be newer than the failed state.
10. Observer verifies primary, required secondaries, authoritative answers, resolver path, and DNSSEC where applicable.
11. Mark Active only after configured evidence/quorum passes.
12. Preserve the failed generation, attempts, observations, incident, and recovery relationship immutably.

Recovery never edits historical desired generations in place and never deletes failure evidence.

## 6. Emergency recovery and break glass

Emergency recovery may shorten approval timing but does not bypass single-writer safety. It requires:

- separate authorization and step-up/local management controls;
- a specific incident/reason and bounded zone scope;
- a short expiry;
- exclusive lease/fencing proof;
- a new desired generation and current/new epoch;
- complete audit and mandatory reconciliation;
- post-incident review.

If exclusive fencing cannot be established, mutation is denied. Break glass must not create a concurrent Manager and Agent writer. A local file restore may keep a daemon bootable during control-plane loss, but governed state must later converge through a new forward generation.

## 7. Database PITR and isolated restore

ADR-0030 makes pgBackRest with WAL archiving/PITR the target primary database recovery mechanism. Portable JSON remains supplemental.

Target restore sequence:

1. Declare the incident and fence the old writable database primary.
2. Identify the recovery point, required Manager/PowerDNS databases, artifact versions, encryption keys, and RPO/RTO impact.
3. Verify repository integrity, base backup, WAL continuity, checksums, encryption/key availability, and software/schema compatibility.
4. Restore into an isolated network and new volumes. It must not share production writer credentials, DNS ingress, Agent claims, or client traffic.
5. Start PostgreSQL in recovery mode and validate the selected point without promoting it to production.
6. Apply only the documented compatible migration path; do not rewrite history or run unreviewed direct SQL repairs.
7. Compare Manager intent, outbox/deployment state, PowerDNS serving data, audit chain, and recovery metadata.
8. Assign a new recovery epoch, invalidate old leases/fences/claims, and ensure Agents retain/reconcile highest-seen state safely.
9. Start Manager/Agent/observer in non-mutating or controlled reconciliation mode.
10. Verify primary data, each required secondary, resolver paths, DNSSEC, audit, and application readiness.
11. Promote the restored database/service path only after the old primary is fenced and recovery acceptance passes.
12. Preserve the old environment read-only for the approved incident-retention window; later disposal is a separately authorized action.

Manager PostgreSQL and the hidden-primary PowerDNS PostgreSQL database may require a coordinated recovery point. Authoritative secondaries continue serving the last transferred state while Manager/primary recovery occurs. They must not be silently treated as a governance source of truth.

## 8. Failure matrix

| Failure | Serving expectation | Mutation/durable-state expectation | Recovery action |
|---|---|---|---|
| Manager unavailable before delivery | Last verified DNS continues from serving plane | No new governed mutation; queued work remains durable | Restore Manager and resume in per-zone order |
| Signer/trusted time unavailable | Existing valid DNS continues | New signed mutation/lease/rollover stops fail-closed | Restore trust/time; issue fresh envelope, never extend an expired one silently |
| Agent unavailable | Secondaries continue serving last transferred state | Task remains pending/visible; no alternate unfenced writer | Recover/reassign with new lease/fence/epoch where required |
| Agent crashes before write | Serving state unchanged | Claim expires; retry is idempotent | Redeliver to valid writer |
| PowerDNS write succeeds, Agent crashes before acknowledgement | New primary state may exist; secondaries may be converging | Duplicate task must read back and return/complete prior semantic result | Reconcile by hash/serial; no blind second mutation |
| Health/read-back fails after mutation | Do not call deployment Active | Retain failed attempt and observations | Create newer forward recovery generation if required |
| Required secondary lags | Available secondaries may still answer old/new data | State remains Converging/Degraded per quorum policy | Retry transfer/repair; recover only if policy requires |
| Resolver cache retains prior positive/negative answer | Authoritative state may already be correct | State remains within convergence window, not false Active | Wait/probe bounded by TTL/negative-cache policy |
| Manual/unexpected PowerDNS drift | Serving may differ from desired | Observer records Drifted; high-risk data is not auto-repaired | Approval-required repair or forward recovery |
| Stale writer or old Agent returns | Last valid serving state continues | Old generation/epoch/fence is rejected before mutation | Issue only a newer authorized epoch/fence |
| Hidden primary unavailable | Client-serving secondaries continue | New writes stop; no promotion without fencing | Recover primary or promote through approved fenced ownership change |
| Manager DB primary fails | DNS serving remains independent | Old database writer must be fenced before promotion | Promote tested standby; reconcile pending outbox/evidence |
| Database corruption/PITR required | DNS secondaries continue last verified state | Freeze new governed writes | Isolated PITR, new recovery epoch, reconciliation, then promotion |
| DNSSEC rollover interrupted | Continue serving only still-valid signed state | Block unsafe key transition/new mutation | Resume or perform approved emergency forward rollover before expiry |
| Recovery itself fails | Keep the safest verified serving state available | Failed recovery generation is retained and not Active | Diagnose, select a valid snapshot, issue another newer recovery generation |

## 9. Verification gates

Forward recovery is not proven until tests demonstrate:

- old content restored as a higher generation and effective serial;
- complete RRset sibling preservation;
- current zone/recovery epoch and fence enforcement;
- duplicate/interrupted recovery idempotency;
- old bundle, stale writer, and restored old Agent rejection;
- primary read-back plus required secondary/authoritative/resolver evidence;
- Manager outage while last-verified DNS continues;
- PowerDNS-success/Agent-crash convergence;
- isolated PITR to a chosen point;
- old database primary fencing;
- post-restore reconciliation and new recovery epoch;
- DNSSEC/trusted-time behavior where applicable.

Existing `make lab-rollback-smoke`, `make backup-smoke`, `make restore-plan-smoke`, and `make lab-dr-drill` are current foundation commands. They do not prove the target gates above. No target gate may be marked complete from their existence or historical output.

## 10. Migration from current rollback

1. Preserve current inverse/provider and local-file rollback behind legacy feature flags.
2. Add canonical complete-RRset state, generations, hashes, verified snapshots, outbox/inbox, epochs, fencing, observer evidence, and recovery lineage through expand migrations.
3. Backfill snapshots only from states that can be independently verified; mark uncertain history unverified.
4. Run forward recovery in non-mutating plan/shadow mode.
5. Canary a low-risk zone and deliberately exercise failure/recovery.
6. Change workflow “rollback” to create a governed forward-recovery request rather than call inverse provider operations.
7. Disable legacy normal rollback after canary, regression, UAT, security, and failure evidence passes.
8. Retain local bootable-config restoration only as a bounded node safety mechanism; reconcile it through a newer desired generation.
9. Contract legacy schema/endpoints only after the supported rolling-version window and release rollback evidence pass.

At no stage may both legacy and target paths act as concurrent normal writers for the same zone.

## 11. Resolved `ENV-DOCKER-001` incident

`ENV-DOCKER-001` was resolved by an authorized Docker Desktop restart, project-only cleanup and successful bounded default CI with verified teardown. Controlled startup and smoke failures also preserved unrelated canaries and removed every generated project resource.

This resolution only restores the environment and CI lifecycle. PITR, isolated restore, forward-recovery generations, recovery epochs, production failover and target rollback drills remain unexecuted and must use fresh isolated state at the current reviewed source. The default-CI DNS/HA smokes and historical reports do not satisfy those target gates.

## 12. Evidence references

| Current/target fact | Evidence |
|---|---|
| Current inverse rollback-plan construction | `services/manager-api/internal/workflow/workflow.go:489-581` |
| Current Manager rollback execution | `services/manager-api/internal/api/server.go:1355-1483`, `services/manager-api/internal/api/server.go:2340-2408` |
| Current Agent file promotion/rollback | `services/agent/internal/apply/apply.go:34-111` |
| Current Agent state fields | `services/agent/internal/state/state.go:9-46` |
| Current portable backup format | `services/manager-api/internal/api/backup.go:64-124` |
| Current restore is rehearsal-only | `services/manager-api/internal/backup/backup.go`, `services/manager-api/internal/api/backup.go` |
| Current non-destructive DR drill definition | `scripts/dev/lab-dr-drill.sh:21-39` |
| Current cached-answer rollback caveat | `scripts/dev/lab-rollback-smoke.sh:282-295` |
| Target forward recovery | `docs/adr/0026-forward-recovery-last-known-good.md` |
| Target epochs/fencing | `docs/adr/0024-zone-epoch-writer-lease-fencing-anti-replay.md` |
| Target independent verification | `docs/adr/0025-desired-observed-verification-quorum-drift.md` |
| Target PITR/HA | `docs/adr/0030-postgresql-backup-pitr-restore-ha.md` |
| Migration/cutover safety | `docs/architecture/MIGRATION_AND_CUTOVER_PLAN.md` |
| Bounded CI/environment recovery | `docs/planning/CODEX_EXECUTION_STATE.yaml`; `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/CI_QUALITY_BASELINE.md` |
