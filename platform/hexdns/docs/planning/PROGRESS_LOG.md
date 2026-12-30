---
title: HexDNS V1 Architecture Maturity Progress Log
status: active
scope: HexDNS Version 1 architecture-maturity and delivery program
owner_role: Scrum Master
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: []
related_adrs: []
---

# Progress Log

## 2026-07-29 — ACME DNS-01 cleanup-request replay timestamp-order guard

- Source marker `9507c5dbe6284551f63e4e5a73d2f40461274a70` makes cleanup-request replay and cleanup publication proof require `CleanupRequestedAt` to be after `ObservedAt` before Manager store replay, protected-value listing, active-conflict proof, or cleanup desired-state compilation trusts retained cleanup-request evidence.
- Retained cleanup-request rows with `CleanupRequestedAt == ObservedAt` no longer prove causal cleanup request recording after authoritative present observation.
- Focused Dockerized store regressions, adjacent store/API subsets, `make test-manager`, and source-side gates pass after the guard.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANUP_REQUEST_REPLAY_TIMESTAMP_ORDER_CURRENT_EVIDENCE.md`. HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store source-test hardening, not production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 live proof-chain timestamp-order guard

- Source marker `1807848fb9958337f0599ae9220c0376a283edb4` makes normal ACME DNS-01 live proof links require strict predecessor ordering before Manager store transitions or public status projection trusts retained evidence.
- Retained live rows with `ObservationPendingAt == AgentAcknowledgedAt`, `ObservedAt == ObservationPendingAt`, or `CleanupRequestedAt == ObservedAt` no longer prove causal publication, authoritative observation, or cleanup-request progress.
- Focused Dockerized store/API regressions, `make test-manager`, and source-side gates pass after the guard.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_LIVE_PROOF_CHAIN_TIMESTAMP_ORDER_CURRENT_EVIDENCE.md`. HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store/API source-test hardening, not production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 Agent acknowledgement timestamp-order guard

- Source marker `74c6d4ba29a69868eaa316c828c5e149c3171762` makes normal Agent acknowledgement proof require `AgentAcknowledgedAt` to be after `PresentRequestedAt` before Manager store observed transitions or public status projection trusts retained Agent acknowledgement evidence.
- Retained live rows with `AgentAcknowledgedAt == PresentRequestedAt` no longer prove causal Agent progress.
- Focused Dockerized store/API regressions, adjacent Dockerized ACME DNS-01 store/API subsets, and `make test-manager` pass after the guard.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_AGENT_ACKNOWLEDGEMENT_TIMESTAMP_ORDER_CURRENT_EVIDENCE.md`. HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store/API source-test hardening, not production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 terminal progress timestamp-order guard

- Source marker `c72940b2f948c60abdd8665ab789e71f8de07553` makes terminal failed/expired progress proof require
  Agent progress timestamps to be after their predecessor timestamps before
  Manager store expired replay or public status projection trusts retained
  Agent progress evidence.
- Retained terminal rows with `AgentAcknowledgedAt == PresentRequestedAt` or
  `ObservationPendingAt == AgentAcknowledgedAt` no longer prove causal Agent
  progress.
- Focused Dockerized store/API regressions, adjacent Dockerized ACME DNS-01
  store/API subsets, and `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_TERMINAL_PROGRESS_TIMESTAMP_ORDER_CURRENT_EVIDENCE.md`. HDNS-B0018 and HDNS-S005 remain In Progress: this is
  bounded Manager store/API source-test hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 cleaned timestamp-order guard

- Source marker `91c0e10b3353a187dd1c1301ecc583fc3e6152f8` makes
  cleaned proof require `cleanedAt` to be later than the retained
  cleanup-delivered timestamp before Manager store cleaned replay or public
  status projection trusts retained cleanup-observed evidence.
- A retained cleaned row with `cleanedAt == cleanupDeliveredAt` no longer
  proves cleanup absence observation after Agent cleanup delivery.
- Focused Dockerized store/API regressions, adjacent Dockerized ACME DNS-01
  store/API subsets, the node-delivery cleanup subset, and
  `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANED_TIMESTAMP_ORDER_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  store/API source-test hardening, not production DNS/VIP behavior, production
  independent observer evidence, production PostgreSQL/PowerDNS proof,
  clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 cleanup delivery timestamp-order guard

- Source marker
  `e4adb6671c146af3303b6cf6333cad5de36c90b4` makes cleanup
  delivered proof require `cleanupDeliveredAt` to be later than the retained
  cleanup-request timestamp before Manager store cleaned replay or public
  status projection trusts retained Agent cleanup delivery.
- A retained cleanup-delivered row with `cleanupDeliveredAt ==
  cleanupRequestedAt` no longer proves independent Agent cleanup application
  after the cleanup request.
- Focused Dockerized store/API regressions, adjacent Dockerized ACME DNS-01
  store/API subsets, the node-delivery cleanup subset, and
  `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANUP_DELIVERY_TIMESTAMP_ORDER_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  store/API source-test hardening, not production DNS/VIP behavior, production
  independent observer evidence, production PostgreSQL/PowerDNS proof,
  clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 cleanup generation updatedAt proof guard

- Source marker
  `ce6f561f755ab4a4a18e87403c21f74651013027` makes
  cleanup generation proof require `updatedAt` to be later than the retained
  cleanup-request timestamp before Manager store replay, Agent cleanup delivery
  claims, fresh same-value create eligibility, or public status projection
  trusts retained cleanup generation and delivery ID markers.
- A retained cleanup-desired row with stale `updatedAt` no longer replays as
  valid cleanup work, advances to cleanup-delivered, blocks a fresh same-value
  create, or projects normal cleanup progress in public status.
- The expected-red focused store regression failed before implementation
  because a cleanup-desired retained row with `updatedAt == cleanupRequestedAt`
  replayed successfully. Focused and adjacent Dockerized ACME DNS-01 store/API
  regressions, the focused node-delivery regression, and `make test-manager`
  pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANUP_GENERATION_UPDATED_AT_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  store/API source-test hardening, not production DNS/VIP behavior, production
  independent observer evidence, production PostgreSQL/PowerDNS proof,
  clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 desired delivery updatedAt proof guard

- Source commit `14df5763d5a316354b823192d6eb5ad87d6398ca`
  makes desired/queued/delivered delivery proof require `updatedAt` to be later
  than the retained present-request timestamp before Manager store replay,
  duplicate active-value conflict detection, or public status projection trusts
  retained delivery generation and delivery ID markers.
- A retained desired row with stale `updatedAt` no longer replays as valid or
  blocks a fresh same-value create as an active conflict.
- The expected-red focused store regression failed before implementation
  because a desired retained row with `updatedAt == presentRequestedAt`
  replayed successfully instead of returning `ErrConflict`. Focused and
  adjacent Dockerized ACME DNS-01 store/API regressions plus
  `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_DESIRED_DELIVERY_UPDATED_AT_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  store/API source-test hardening, not production DNS/VIP behavior, production
  independent observer evidence, production PostgreSQL/PowerDNS proof,
  clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 active conflict request-time proof guard

- Source commit `b8eb2b9909c76615ffc94091615b65b3101ba1ca`
  makes duplicate active-value conflict detection require coherent live-value
  proof for the retained intent phase before a retained same-value row can
  block a new create request.
- Malformed retained request-time proof, expired pre-observation rows, terminal
  rows, and ambiguous retained rows no longer create false active conflicts.
- The expected-red focused store regression failed before implementation
  because a retained same-value row with malformed `PresentRequestedAt`
  returned `conflict` for a fresh create. Focused and adjacent Dockerized ACME
  DNS-01 store/API regressions plus `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_ACTIVE_CONFLICT_REQUEST_TIME_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not production DNS/VIP behavior, production
  independent observer evidence, production PostgreSQL/PowerDNS proof,
  clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 ambiguous status evidence reference guard

- Source commit `00d800173315e845b698c636a81699dbddd801e4`
  makes ACME DNS-01 ambiguous public status projection suppress
  `auditEvidenceReference` whenever retained proof is ambiguous.
- Malformed retained publication proof no longer exposes a normal-looking
  `acme_dns01_intent:*` reference while projecting ambiguous status; a valid
  public `intentId` remains visible only when retained ID proof is valid.
- The expected-red focused status regression failed before implementation
  because malformed retained value-fingerprint proof returned
  `auditEvidenceReference:"acme_dns01_intent:adci-1"`. Focused and adjacent
  Dockerized ACME DNS-01 API regressions plus `make test-manager` pass after
  the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_AMBIGUOUS_STATUS_EVIDENCE_REFERENCE_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  source-test hardening, not production DNS/VIP behavior, production
  independent observer evidence, production PostgreSQL/PowerDNS proof,
  clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — Agent pending apply dry-run replay guard

- Source commit `501a5b320b0035f7ad93f8506c81964a972210cc`
  makes retained pending apply-result replay reject dry-run proof that does not
  match the Manager-facing apply-result status contract.
- The Agent now rejects retained `status:"dry_run"` before Manager replay, and
  retained `result.dryRun` must be boolean when present; `dryRun:true` must use
  Manager status `succeeded`.
- The expected-red focused replay regression failed before implementation
  because retained dry-run contradictions reached
  `POST /api/v1/agent/config-apply-result`. Focused and adjacent Dockerized
  Agent replay/status regressions and `make test-agent` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PENDING_APPLY_DRY_RUN_REPLAY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test anti-replay hardening, not live production Agent mTLS reconnect,
  external signing-key custody or rotation, CA rollover, revocation
  distribution, rollback-resistant multi-replica state, production
  service-manager behavior, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — Restore running startedAt lifecycle guard

- Source commit `0de9a87fb3c44c05c2269bc0f0dabb7729b53239`
  makes restore job `running` lifecycle timestamps explicit.
- SeedStore and PostgresStore now reject direct dry-run `running` restore
  creation unless `startedAt` is parseable, and planned-to-running updates
  assign a canonical store timestamp before state or audit mutation.
- The expected-red focused store regression failed before implementation
  because direct running creation without `startedAt` was accepted and a
  planned-to-running update retained an empty `StartedAt`. Focused and adjacent
  Dockerized restore-store regressions and `make test-manager` pass after the
  guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_RUNNING_STARTED_AT_LIFECYCLE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not PostgreSQL/WAL PITR restore, destructive isolated
  restore execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state, forward
  recovery generation, production backup custody, clean-target HDNS-T0398,
  external acceptance, UAT, release, or GA.

## 2026-07-29 — Restore terminal update timestamp-order guard

- Source commit `7ee81b0b2d3fa8d824dbc9c7abaf6629d7adb4ec`
  makes restore job terminal update paths reject retained running dry-run rows
  whose execution timestamps would be rewound.
- SeedStore and PostgresStore now share a lifecycle check for `succeeded` and
  `failed` updates: the retained `startedAt` must be parseable and no later than
  the generated terminal `completedAt` before state or audit mutation.
- The expected-red focused store regression failed before implementation
  because a legacy running dry-run row with future `startedAt` updated to
  `succeeded`. Focused and adjacent Dockerized restore-store regressions and
  `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_TERMINAL_UPDATE_TIMESTAMP_ORDER_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not PostgreSQL/WAL PITR restore, destructive isolated
  restore execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state, forward
  recovery generation, production backup custody, clean-target HDNS-T0398,
  external acceptance, UAT, release, or GA.

## 2026-07-29 — Restore non-terminal completedAt update guard

- Source commit `700321c949e79202af951144fb87637dc53a3169`
  makes restore job updates scrub stale completion timestamps when the target
  restore status is still non-terminal.
- SeedStore now writes the canonical lifecycle `completedAt` value on every
  update, including the empty value for planned or running statuses.
  PostgresStore sets `restore_jobs.completed_at` to `NULL` for non-terminal
  update targets while storing canonicalized result JSON.
- The expected-red focused store regression failed before implementation
  because a legacy planned dry-run restore row updated to running while
  preserving stale job-level `CompletedAt`. Focused and adjacent Dockerized
  restore-store regressions and `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_NONTERMINAL_COMPLETED_AT_UPDATE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not PostgreSQL/WAL PITR restore, destructive isolated
  restore execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state, forward
  recovery generation, production backup custody, clean-target HDNS-T0398,
  external acceptance, UAT, release, or GA.

## 2026-07-29 — Restore update dry-run guard

- Source commit `9efe56aa48f938ca7eaf52ba385dece5bab3a1da` makes restore job updates fail closed when the retained
  restore job is not marked `dryRun: true`.
- SeedStore and PostgresStore reject legacy or externally retained non-dry-run
  restore rows before lifecycle mutation or audit writes. The Postgres update
  path also binds `dry_run = true` in the SQL update predicate.
- The expected-red focused store regression failed before implementation
  because a legacy planned non-dry-run restore row was cancelled and audited.
  Focused and adjacent Dockerized restore-store regressions and
  `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_UPDATE_DRY_RUN_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not PostgreSQL/WAL PITR restore, destructive isolated
  restore execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state, forward
  recovery generation, production backup custody, clean-target HDNS-T0398,
  external acceptance, UAT, release, or GA.

## 2026-07-29 — Restore dry-run-only create guard

- Source commit `3362978f0f054b84d2078a5a073ef5bd936af880` makes restore job creation fail closed unless the retained
  restore job is explicitly marked `dryRun: true`.
- SeedStore and PostgresStore now reject planned, running, and cancelled
  non-dry-run restore jobs through the shared restore lifecycle validator before
  state or audit mutation.
- The expected-red focused store regression failed before implementation
  because non-dry-run restore rows were persisted. Focused and adjacent
  Dockerized restore-store regressions and `make test-manager` pass after the
  guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_DRY_RUN_ONLY_CREATE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not PostgreSQL/WAL PITR restore, destructive isolated
  restore execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state, forward
  recovery generation, production backup custody, clean-target HDNS-T0398,
  external acceptance, UAT, release, or GA.

## 2026-07-29 — Restore terminal rehearsal proof guard

- Source commit `2ec23e02039b70a6e58993a8634bbac82df134e6` makes restore job persistence reject terminal `succeeded` or
  `failed` proof unless the job is a dry-run rehearsal and the retained
  `RestoreResult` also claims rehearsal evidence.
- SeedStore and PostgresStore create/update paths now return `ErrConflict`
  before storing restore state or audit events for terminal non-dry-run or
  non-rehearsal success/failure proof.
- The expected-red focused store regression failed before implementation
  because terminal non-rehearsal proof was accepted. Focused and adjacent
  Dockerized restore-store regressions and `make test-manager` pass after the
  guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_TERMINAL_REHEARSAL_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not PostgreSQL/WAL PITR restore, destructive isolated
  restore execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state, forward
  recovery generation, production backup custody, clean-target HDNS-T0398,
  external acceptance, UAT, release, or GA.

## 2026-07-29 — Agent pending apply retained fence binding

- Source commit `4c76befa0688bc1c170a2b742802bd92dda12101` makes retained
  pending apply-result replay bind `result.zoneWriter` evidence to the Agent's
  local delivery fence high-water when matching fence evidence is still
  retained for that delivery.
- Replayed writer evidence now fails locally before Manager contact when a
  successful fenced retained delivery omits writer evidence, when a fenced
  retained delivery reports writer-skipped, when writer zone IDs are outside the
  retained delivery fences, when writer zone names or desired/observed hashes
  contradict the retained delivery fence, or when a successful writer report
  omits a retained fenced zone.
- Focused and adjacent Dockerized Agent replay/status regressions and
  `make test-agent` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PENDING_APPLY_RETAINED_FENCE_BINDING_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test anti-replay hardening, not live production Agent mTLS reconnect,
  external signing-key custody or rotation, CA rollover, revocation
  distribution, rollback-resistant multi-replica state, clean-target
  HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — Agent pending apply writer evidence replay guard

- Source commit `a1203355f2d3bc22b7cf7b82aa8a440492f187f7` makes retained
  pending apply-result replay validate `result.zoneWriter` evidence locally
  before any Manager replay attempt.
- Corrupted retained writer evidence now fails local decode for unsupported
  report fields, missing or invalid status, duplicate zone identities,
  non-canonical zone names, malformed or mismatched SHA-256 state hashes,
  missing or non-exact SOA serial evidence, and inconsistent partial/error
  fields.
- The expected-red focused Agent regression failed before implementation
  because malformed retained `zoneWriter` evidence reached
  `POST /api/v1/agent/config-apply-result`. Focused and adjacent Dockerized
  Agent replay/status regressions and `make test-agent` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PENDING_APPLY_WRITER_EVIDENCE_REPLAY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test anti-replay hardening, not live production Agent mTLS reconnect,
  external signing-key custody or rotation, CA rollover, revocation
  distribution, rollback-resistant multi-replica state, clean-target
  HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — Agent pending apply replay binds retained delivery

- Source commit `15f00495fed56144b22b3438c84238e34ef7fd21` binds retained
  pending apply-result replay to the Agent's local delivery inbox before any
  Manager replay attempt.
- Pending apply-result replay now requires a matching unacknowledged retained
  delivery, matching retained config version, terminal retained inbox status,
  and exact retained result JSON.
- The expected-red focused Agent regression failed before implementation
  because unbound retained delivery states reached
  `POST /api/v1/agent/config-apply-result`. Focused and adjacent Dockerized
  Agent replay/status regressions and `make test-agent` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PENDING_APPLY_RETAINED_DELIVERY_BINDING_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test anti-replay hardening, not live production Agent mTLS reconnect,
  external signing-key custody or rotation, CA rollover, revocation
  distribution, rollback-resistant multi-replica state, clean-target
  HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — Agent pending apply identity replay guard

- Source commit `f5ff75c89f6f3fdb1f0ea3b8734afb4c4b19a70e` makes the Agent
  reject corrupted locally retained pending apply-result identity metadata
  before replaying it to Manager.
- Retained pending apply results now validate delivery IDs,
  delivery-claim tokens and config versions with the same exactness shape used
  by Manager apply-result admission.
- The expected-red focused Agent regression failed before implementation
  because padded/control/path-like retained identities reached
  `POST /api/v1/agent/config-apply-result`. Focused and adjacent Dockerized
  Agent replay/status regressions and `make test-agent` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PENDING_APPLY_IDENTITY_REPLAY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test anti-replay hardening, not live production Agent mTLS reconnect,
  external signing-key custody or rotation, CA rollover, revocation
  distribution, rollback-resistant multi-replica state, clean-target
  HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — Agent pending apply metadata replay guard

- Source commit `fd8f6a4d7164ba49d194a30cf0247620b07a43ab` makes the Agent
  reject corrupted locally retained pending apply-result metadata before
  replaying it to Manager.
- Retained pending apply results now validate apply-result sub-status
  vocabularies, canonical uppercase SHA-256 certificate fingerprint shape, and
  canonical UTC RFC3339Nano lifecycle timestamp order during local decode.
- The expected-red focused Agent regression failed before implementation
  because padded/unsupported retained metadata reached
  `POST /api/v1/agent/config-apply-result`. Focused and adjacent Dockerized
  Agent replay/status regressions and `make test-agent` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PENDING_APPLY_METADATA_REPLAY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test anti-replay hardening, not live production Agent mTLS reconnect,
  external signing-key custody or rotation, CA rollover, revocation
  distribution, rollback-resistant multi-replica state, clean-target
  HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 failed proof requires fresh updatedAt

- Source commit `da6fd3d6f619cc8c9ce0b9d4166b39daddaeecdf` makes ACME
  DNS-01 terminal `failed` status projection require retained `updatedAt`
  proof later than the present request before exposing terminal
  `failureCode`/`failureReason`.
- The expected-red focused API status regression failed before implementation
  because stale terminal failure proof projected normal `failed` status.
  Focused and adjacent Dockerized ACME DNS-01 API status/check regressions and
  `make test-manager` pass after the guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_FAILURE_UPDATED_AT_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 retained proof requires exact zone input

- Source commit `41aee2811829035a699b060d247d1537aa9257ab` makes the
  shared ACME DNS-01 retained publication proof helper reject padded,
  uppercase, empty, invalid, or control-bearing zone-name input instead of
  silently canonicalizing it into proof.
- Focused store regression proves malformed zone-name proof input fails
  closed for SeedStore and PostgresStore proof callers; adjacent ACME DNS-01
  API/store subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_RETAINED_PROOF_ZONE_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 status requires retained proof

- Source commit `1820fe722256a58ca8c5d4a508de7f7c22407c62` makes ACME
  DNS-01 status projection require retained publication identity proof before
  a retained row can be reported as normal requested, delivery-pending,
  retryable, or observed status.
- Focused API regression proves a retained row with corrupt publication proof
  projects `ambiguous` instead of `intent_recorded`,
  `pending_agent_delivery`, or `retryable=true`; adjacent ACME DNS-01
  API/store subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_RETAINED_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  API/store source-test and HexShield candidate-pin hardening, not production
  DNS/VIP behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 compile requires retained proof

- Source commit `9d1416427d361289982c6b11b0c0ac7c41ff752a` makes ACME
  DNS-01 present and cleanup desired-state compile require retained
  publication identity proof before a retained row can be projected into
  desired TXT state, mutated, audited, or returned.
- Focused store regressions prove corrupted retained protected-value-key proof
  is rejected for both present desired-state compile and cleanup desired-state
  compile; adjacent ACME DNS-01 API/store subsets and `make test-manager`
  pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_COMPILE_RETAINED_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 create replay requires retained proof

- Source commit `562cf102f1bcebd0b7533ab10ad7501876186a45` makes ACME
  DNS-01 idempotent create replay require retained publication identity proof
  before returning a retained pending intent.
- Focused store regressions prove corrupted retained protected-value-key proof
  is rejected instead of returning a requested intent with `Replayed=true`;
  adjacent ACME DNS-01 API/store subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CREATE_REPLAY_RETAINED_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 delivery claims require retained proof

- Source commit `9d6dea356322c8ab23f80840e912717337d4600f` makes ACME
  DNS-01 delivery-ID/generation claim transitions require retained publication
  identity proof before intents can be replayed, advanced, audited, or
  returned.
- Focused store regressions prove corrupted retained ID, owner, requester, and
  protected-value-key metadata are rejected across queued delivery claim,
  Agent-acknowledged claim, observation-pending claim, and cleanup-delivered
  claim transitions; adjacent ACME DNS-01 API/store subsets and
  `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_DELIVERY_CLAIM_RETAINED_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 direct transitions require retained proof

- Source commit `63f6d35b8cebbe5f5554be92a08876560954699a` makes ACME
  DNS-01 direct desired and queued store transitions require retained
  publication identity proof before intents can be replayed, advanced, audited,
  or returned.
- Focused store regressions prove corrupted retained protected-value-key and
  owner metadata are rejected across direct desired transition, desired replay,
  queued transition, and queued replay; adjacent ACME DNS-01 API/store subsets
  and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_DIRECT_TRANSITION_RETAINED_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 expired intents require retained identity proof

- Source commit `9c6c37cff33bf9c952c6ec7e217785209b35a2eb` makes ACME
  DNS-01 terminal expiry transitions require retained publication identity
  proof before intents can be replayed, advanced, audited, or returned by
  store expiry selection.
- Focused store regressions prove comma-bearing retained IDs are ignored
  instead of expired, replayed, or audited; adjacent ACME DNS-01 API/store
  expiry subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_EXPIRED_INTENT_IDENTITY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 cleaned intents require retained identity proof

- Source commit `fe72c74168f0fa46702afbcbe8892dc813bd376a` makes ACME
  DNS-01 cleanup absence-proof transitions require retained publication
  identity proof before cleanup-delivered or cleaned intents can be replayed,
  advanced, audited, or returned by the cleanup endpoint.
- Focused API and store regressions prove comma-bearing retained IDs are
  ignored instead of exposed, replayed, or advanced; adjacent ACME DNS-01
  API/store subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANED_INTENT_IDENTITY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  API/store source-test and HexShield candidate-pin hardening, not production
  DNS/VIP behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 cleanup intents require retained identity proof

- Source commit `10d3e73533cef9d54fd46adf493bcc0c28d88413` makes ACME
  DNS-01 direct and stale cleanup-request selection require retained
  publication identity proof before intents can be replayed, advanced, audited,
  or returned in cleanup-stale `intentIds`.
- Focused API and store regressions prove comma-bearing retained IDs are
  ignored instead of exposed or advanced; adjacent ACME DNS-01 API/store
  subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANUP_INTENT_IDENTITY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  API/store source-test and HexShield candidate-pin hardening, not production
  DNS/VIP behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 status masks malformed retained intent IDs

- Source commit `fe312c2c37e8f8724e0c66f024e88df966434d6d` makes ACME
  DNS-01 status projection fail closed when retained intent IDs are malformed.
- Focused API status regressions prove comma-bearing retained IDs project as
  ambiguous and do not expose malformed `intentId` or ID-derived
  `auditEvidenceReference`. Adjacent ACME DNS-01 API/store subsets and
  `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_INTENT_ID_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 retained intent IDs reject malformed values

- Source commit `f945bdeadef3bef15e5c7fcab3cafc3e67493bc6` makes ACME
  DNS-01 intent IDs reject commas, control characters, invalid UTF-8,
  whitespace drift, and overlong values before direct store scope use,
  desired-state compile input trust, or retained publication proof trust.
- Focused store regressions prove corrupt retained requested rows with
  comma/control intent IDs are excluded from protected-value publication lists
  before desired-state compilation. Adjacent ACME DNS-01 API/store subsets and
  `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_RETAINED_INTENT_ID_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 requester identities reject commas

- Source commit `b619faa43aea52f4bce81222943ff313ea835e75` makes ACME
  DNS-01 requester identities comma-free in Manager store create
  normalization and retained publication proof validation.
- Focused store regressions prove comma-bearing requester identities are
  rejected before intent creation and excluded from protected-value
  publication lists before desired-state compilation. Adjacent ACME DNS-01
  API/store subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_REQUESTER_IDENTITY_COMMA_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 optional identities reject commas

- Source commit `ed14c696b87713b790cc2087d43177378d12fc82` makes ACME
  DNS-01 retained optional identities comma-free across Manager status
  projection and SeedStore/PostgresStore create normalization.
- Focused API/store regressions prove comma-bearing `certificateRequestID` and
  `correlationID` are rejected before intent creation and masked as ambiguous
  when corrupt retained rows are projected through public status. Adjacent
  ACME DNS-01 API/store subsets and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_OPTIONAL_IDENTITY_COMMA_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  API/store source-test and HexShield candidate-pin hardening, not production
  DNS/VIP behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 delivery IDs reject commas

- Source commit `167935b54ed93d9987a518675d88a083465c294e` makes ACME DNS-01
  delivery IDs comma-free across Manager status projection, SeedStore and
  PostgresStore desired-state normalization, and retained publication proof
  helpers.
- Focused API/store regressions prove comma-bearing delivery IDs are rejected
  before desired mutation and are masked as ambiguous in public status
  projection. Adjacent ACME DNS-01 API/store subsets, the Postgres ACME
  integration compile/skip subset, and `make test-manager` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_DELIVERY_ID_COMMA_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  API/store source-test and HexShield candidate-pin hardening, not production
  DNS/VIP behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — Postgres DNS-01 compile returns database-clocked rows

- Source commit `7edcde107d1708f21d42dcc9008f8966dab91f09` makes the Postgres
  ACME DNS-01 publication and cleanup desired-state compile paths return and
  audit the row scanned from `UPDATE ... RETURNING`, instead of the shared
  compiler's tentative in-memory projection.
- The live Postgres DB-clock regression now verifies publication compile and
  cleanup compile return status, generation, delivery ID, and `updated_at`
  matching the stored database row.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_POSTGRES_COMPILE_DB_ROW_PROJECTION_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  Postgres store source-test and HexShield candidate-pin hardening, not
  production DNS/VIP behavior, production independent observer evidence,
  production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
  acceptance, UAT, release, or GA.

## 2026-07-29 — Postgres DNS-01 proof timestamps use the database clock

- Source commit `dc01c8a6569c626a20641b86dc9f074106ae0619` makes Postgres
  ACME DNS-01 retained-intent Agent publication and cleanup terminal proof
  timestamps use database `now()` so they are covered by the same
  database-owned `updated_at` trigger clock.
- The live Postgres proof-chain regression walks one intent through desired,
  queued, Agent-acknowledged, observation-pending, observed, cleanup-requested,
  cleanup-desired, cleanup-delivered, and cleaned states and verifies each
  retained proof helper accepts the resulting timestamp chain.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_POSTGRES_DB_CLOCK_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  Postgres store source-test and HexShield candidate-pin hardening, not
  production DNS/VIP behavior, production independent observer evidence,
  production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
  acceptance, UAT, release, or GA.

## 2026-07-29 — Postgres DNS-01 live fixtures match migrated schema

- Source commit `243bc70780b0211e7bfa5d43f85c11e8c3f47a36` repairs ACME
  DNS-01 live Postgres integration fixtures so duplicate active-value rejection
  and stale same-value replacement run against canonical challenge FQDNs and
  schema-valid expired requested proof.
- The expected-red live runs failed before the tested behavior: challenge FQDNs
  were built from API-facing `zone.Name` without canonical absolute formatting,
  and the stale replacement fixture wrote an impossible `expires_at` before
  `present_requested_at`. The repaired fixtures now prove the intended migrated
  Postgres behavior: duplicate live same-value create conflicts, and a terminal
  expired same-value intent no longer blocks a fresh replacement intent.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_POSTGRES_LIVE_FIXTURE_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded live Postgres
  test/evidence harness repair, not production DNS/VIP behavior, production
  independent observer evidence, production PostgreSQL/PowerDNS proof,
  clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 — Postgres DNS-01 cleanup compile accepts expired observed proofs

- Source commit `ec21e2d62d86349d13a4930229cfcd1e8860a98f` aligns the
  Postgres ACME DNS-01 cleanup compile path with cleanup-lane intent semantics:
  expired but fully observed DNS-01 proofs can still produce the cleanup
  desired-state generation that removes the ACME TXT value.
- The live Postgres regression showed cleanup-requested protected values were
  first excluded because `cleanup_requested_at` was not covered by the row's
  database `updated_at`; after switching cleanup-requested timestamps to
  database `now()`, cleanup compile still conflicted on the stale
  `expires_at > now()` cleanup predicate. The requested/presentation compile
  path keeps its active-expiry guard.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_POSTGRES_EXPIRED_CLEANUP_COMPILE_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  Postgres store source-test and HexShield candidate-pin hardening, not
  production DNS/VIP behavior, production independent observer evidence,
  production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
  acceptance, UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 stale cleanup rejects future cutoffs

- Source commit `7a864a61e5175ffebe91e263a5816e9955dbe7d4` makes ACME
  DNS-01 stale cleanup reject zero or future `staleBefore` cutoffs in both
  SeedStore and PostgresStore before state lookup, transaction start, retained
  intent mutation, or audit writes.
- The expected-red focused regression showed the Postgres path reached
  `BeginTx` instead of rejecting a future cutoff before database use. After the
  fix, future stale-cleanup cutoffs return `ErrConflict`, accepted cutoffs are
  normalized to UTC, and older proof-chain tests use genuinely stale retained
  request timestamps with a past cutoff.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STALE_CLEANUP_CUTOFF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — Restore result timestamps are canonicalized

- Source commit `49b94593bf07c6f962e3a8588b8f2c4f0af3c731` makes restore
  job persistence canonicalize retained `result.completedAt` against the
  restore job lifecycle `completedAt`.
- The expected-red seed-store regression showed terminal restore creation could
  preserve a stale `result.completedAt` that contradicted the retained job
  completion timestamp. After the fix, seed and Postgres create/update paths
  align terminal restore result timestamps with the retained job timestamp and
  scrub `result.completedAt` for non-terminal jobs.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_RESULT_TIMESTAMP_CANONICALIZATION_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress pending real PITR/destructive
  restore, recovery epoch assignment, reconciliation, clean-target HDNS-T0398,
  UAT, release, and GA.

## 2026-07-29 — Restore result status matches lifecycle status

- Source commit `12e49ac4c94cc43f50a2368894c54818f70f1a08` makes restore
  job persistence reject contradictory lifecycle evidence before retained state
  or audit mutation.
- The expected-red seed-store regression showed a `succeeded` restore job could
  be created with `result.status=failed`. After the fix, seed and Postgres
  restore-job create/update paths require `result.status` to exactly match the
  retained restore lifecycle status.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_RESULT_STATUS_TRUTH_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded restore audit
  truth hardening, not PostgreSQL WAL/PITR restore, destructive isolated restore
  execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state,
  clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-29 — Backup verification enforces retention in store

- Source commit `c3c6a38a74808815749aac9f51ca2611e862253a` makes backup
  verification updates reject expired retained backups inside the seed and
  Postgres stores, not only at the public API boundary.
- The expected-red seed-store regression showed an expired `succeeded` backup
  could be marked `verified` directly through `UpdateBackupVerification`. After
  the fix, seed verification requires an unexpired `expiresAt`, and the
  Postgres update repeats the guard in SQL so expiry between read and update
  fails closed without a success audit event.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BACKUP_VERIFICATION_RETENTION_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded backup/restore
  source-test hardening, not PostgreSQL WAL/PITR restore, destructive isolated
  restore execution, recovery epoch assignment, post-restore Manager/PowerDNS
  reconciliation, stale-writer rejection after restored database state,
  clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-29 — Restore metadata rejects duplicate JSON keys

- Source commit `df27d95f2f2ac8dc323b20029f2f7ec29430960e` makes restore
  archive rehearsal reject duplicate JSON object keys in replay-safety and
  recovery metadata artifacts before Go unmarshalling can collapse them with
  last-key-wins semantics.
- The expected-red regression showed
  `metadata/post-restore-reconciliation-policy.json` could include a duplicate
  `databaseReplacementBlocked` key with an unsafe first value and a safe-looking
  second value, and restore rehearsal still succeeded. After the fix, duplicate
  artifact metadata keys fail rehearsal with a recovery-metadata warning while
  preserving the database-replacement-blocked boundary.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_METADATA_DUPLICATE_KEY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded
  non-destructive restore rehearsal hardening, not PostgreSQL WAL/PITR restore,
  destructive isolated restore execution, recovery epoch assignment,
  post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
  restored database state, clean-target HDNS-T0398, independent UAT, release,
  or GA.

## 2026-07-29 — Manager PKI validates before dev CA creation

- Source commit `a0fff83d053dc39bf875b5ec191484c6b2eaf85e` makes
  Manager PKI initialization reject non-exact PKI modes and canonicalize CA
  material paths before dev-local CA auto-create can write certificate or key
  files.
- The expected-red regressions showed a padded `dev-local-ca` mode was
  accepted and generated CA material, and a padded certificate path wrote a CA
  file before the later read-path validation rejected the malformed value. After
  the fix, mode, file path and dev-auto-create parent custody are checked before
  file creation or CA material loading.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/MANAGER_PKI_DEV_AUTO_CREATE_PREFLIGHT_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Manager PKI
  source-test hardening, not production CA custody, revocation distribution, CA
  rollover, workload-certificate lifecycle ownership, live Agent mTLS reconnect,
  clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-29 — Agent commands enforce production posture config

- Source commit `64bb4f59e82ab6dcaa08aa4f9e211b0ee07530f5` makes Agent
  command-side production runtime posture validation reusable and enforces it
  before direct `config.Config` values can drive Manager enrollment,
  reconciliation state loading, manual apply, manual rollback, runtime startup
  or background credential/certificate operations.
- The expected-red regressions showed manual apply promoted a staged config with
  `runtimeProfile=production` while guarded-apply controls were absent, manual
  rollback restored the previous config with the same direct-config bypass, and
  enrollment contacted Manager before unsafe production transport/identity
  posture was rejected. After the fix, non-lab command configs reuse the same
  production posture checks as `config.Load` before Manager contact or local
  mutation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_COMMAND_PRODUCTION_POSTURE_CONFIG_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test production posture hardening, not live production Agent mTLS
  reconnect evidence, revocation distribution, CA rollover, external
  signing-key custody/rotation, production service-manager behavior,
  rollback-resistant multi-replica state, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-29 — Agent state directory config requires exact values

- Source commit `34fe525899d250a70e9af35368ac6d23540e1423` makes Agent
  command-side `stateDir` exact before local state, staged configuration,
  rollback state or default certificate material paths can be read or mutated.
- The expected-red regressions showed manual apply promoted a staged config from
  a padded absolute state directory, manual rollback restored the previous
  config from a padded absolute state directory, and default certificate path
  resolution accepted malformed `StateDir=" \t"`. After the fix, direct or
  retained `config.Config` values fail closed for whitespace-padded, relative,
  control-character, non-canonical or root state directories, matching
  `config.Load` behavior.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_STATE_DIR_CONFIG_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test state directory config hardening, not live production Agent mTLS
  reconnect evidence, revocation distribution, CA rollover, external
  signing-key custody/rotation, production service-manager behavior,
  rollback-resistant multi-replica state, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-29 — Agent DNS probe file config requires exact values

- Source commit `91de2431791ff0f0f77f6fb8ad6f4082d5d3ba90` makes Agent
  command-side `dnsProbesFile` exact before guarded apply or configured probe
  execution can interpret the probe file path.
- The expected-red poll-once regression showed `DNSProbesFile=" \t"` was
  accepted while desired-state activation probes authorized apply; the manual
  apply regression returned a generic unavailable-probe error instead of a
  precise malformed-path rejection. After the fix, direct or retained
  `config.Config` values fail closed for whitespace-only, padded,
  control-character, relative or non-canonical DNS probe file paths, matching
  `config.Load` behavior.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_DNS_PROBE_FILE_CONFIG_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test DNS probe file config hardening, not live production Agent mTLS
  reconnect evidence, revocation distribution, CA rollover, external
  signing-key custody/rotation, production service-manager behavior,
  rollback-resistant multi-replica state, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-29 — Agent TLS material config requires exact values

- Source commit `8c36b0054e3470dad2a7aa9e32a437b355f35398` makes Agent
  command-side TLS material paths exact before Manager client construction,
  enrollment, certificate commands, renewal or heartbeat certificate metadata
  paths interpret custom CA, certificate or key files.
- The expected-red command-client regression showed bearer-mode operational and
  enrollment clients treated `CACertPath=" \t"` as absent and returned usable
  clients. After the fix, direct or retained `config.Config` values fail closed
  for whitespace-only, padded, control-character, relative or non-canonical TLS
  material paths, matching `config.Load` behavior.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_TLS_MATERIAL_CONFIG_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test TLS material config hardening, not live production Agent mTLS
  reconnect evidence, revocation distribution, CA rollover, external
  signing-key custody/rotation, production service-manager behavior,
  rollback-resistant multi-replica state, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-29 — Agent credential custody config requires exact values

- Source commit `20ba7f63365c14e6ed2e90b4c42bbf0d3da40948` makes Agent
  enrollment, state loading and credential rotation require exact command-side
  `nodeCredential` and `nodeCredentialFile` custody values.
- The expected-red enrollment regression showed `nodeCredentialFile=" \t"` was
  treated as absent, allowing enrollment to contact Manager instead of rejecting
  malformed protected file custody before request. After the fix, direct or
  retained `config.Config` values fail closed for whitespace-only, padded,
  control-character, relative or non-canonical credential-file paths, and state
  loading rejects malformed literal credentials before they can override local
  state.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_CREDENTIAL_CUSTODY_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test credential custody hardening, not live production Agent mTLS
  reconnect evidence, revocation distribution, CA rollover, external
  signing-key custody/rotation, production service-manager behavior,
  rollback-resistant multi-replica state, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-29 — Agent desired-state scope config requires exact values

- Source commit `4fd7f3112b15703768057f9982d8e1a9dc141264` makes Agent
  signed desired-state verification require exact configured environment and
  site values before comparing them with signed desired-state metadata.
- The expected-red verifier regression showed a padded configured environment
  was trimmed and accepted as matching the signed desired state. After the fix,
  direct or retained `config.Config` values such as ` lab` or `DC1 ` fail
  closed before signed desired-state scope comparison.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_DESIRED_STATE_SCOPE_CONFIG_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test signed desired-state scope hardening, not live production Agent
  mTLS reconnect evidence, revocation distribution, CA rollover, external
  signing-key custody/rotation, production service-manager behavior,
  rollback-resistant multi-replica state, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-29 — Agent command auth modes require exact values

- Source commit `b96179a1b177b15237e824cce987342a8503c92b` makes Agent
  command-client selection require exact canonical `authMode` values before
  operational Manager clients, enrollment clients or renewed-identity reconnect
  checks can treat a config as mTLS or auto mode.
- The expected-red command regression showed padded and uppercase modes were
  normalized: ` mtls ` and `MTLS` reached mTLS certificate identity reads, and
  `Auto` returned a usable client. After the fix, direct or retained
  `config.Config` values fail closed before TLS material lookup or client
  construction.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_COMMAND_AUTH_MODE_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test command-client hardening, not live production Agent mTLS
  reconnect evidence, revocation distribution, CA rollover, external
  signing-key custody/rotation, production service-manager behavior,
  rollback-resistant multi-replica state, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-29 — Agent preflight auth modes require exact values

- Source commit `d696955f6136106bd8d869d19d9c88dd9ac03b3e` makes Agent
  preflight require exact canonical `authMode` values before zone-writer trust
  posture checks or Manager TLS material selection can treat a config as mTLS.
- The expected-red preflight regressions showed padded and uppercase mTLS
  modes were accepted far enough to probe the writer socket or load default
  mTLS certificate paths. After the fix, direct or retained `config.Config`
  values such as ` mtls ` and `MTLS` fail closed before those trust decisions.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PREFLIGHT_AUTH_MODE_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test preflight hardening, not live production Agent mTLS reconnect
  evidence, revocation distribution, CA rollover, external signing-key
  custody/rotation, production service-manager behavior, rollback-resistant
  multi-replica state, clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-29 — ACME DNS-01 intent IDs require exact values

- Source commit `62d9e9f3a89919b71ae2e92e41eb69740cd23681` makes Manager
  ACME DNS-01 direct store intent-ID scoped transitions reject padded IDs
  before desired or queued transition lookup, retained intent mutation or audit
  write.
- The expected-red store regression showed padded intent IDs advanced desired
  and queued transitions. After the fix, SeedStore and the shared PostgresStore
  intent lookup fail closed with `ErrNotFound`, matching the exact read path.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_INTENT_ID_SCOPE_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 zone scope requires exact values

- Source commit `8cdf80f911d3e1cb0fcc63f896c24ba99d390e0a` makes Manager
  ACME DNS-01 direct store zone-scoped operations reject padded zone IDs before
  protected-value listing, desired-state compilation, stale cleanup marking or
  retained intent transitions.
- The expected-red store regression showed padded `zoneID` input listed
  protected values, compiled desired state and advanced an observed transition.
  After the fix, SeedStore/PostgresStore fail closed before retained intent
  mutation, desired-state mutation, protected-value disclosure or audit write.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_ZONE_SCOPE_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 transition fingerprints require exact values

- Source commit `f9b355d3f96bf0aa1d5cda205001d7026547c544` makes Manager
  ACME DNS-01 retained intent transition scope reject padded TXT value
  fingerprints before observed, expired, cleanup-requested or cleaned
  transition mutation, audit write or replay.
- The expected-red store regression showed a padded observed fingerprint
  matched retained proof and mutated an observation-pending intent to observed.
  After the fix, direct SeedStore/PostgresStore transition paths fail closed
  before mutation, matching the exact retained proof rules used by DNS-01
  creation and desired-state compilation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_TRANSITION_FINGERPRINT_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 compile proof fields require exact values

- Source commit `bfc40d8c0ab91fe0d68c0147788577c45f008a94` makes Manager
  ACME DNS-01 desired-state compile normalization reject padded challenge FQDN,
  TXT value fingerprint and TXT value inputs before retained intent mutation,
  audit write or desired-state generation.
- The expected-red store regression showed padded compile proof fields were
  accepted and mutated desired state plus retained intent status. After the
  fix, direct SeedStore/PostgresStore compile paths fail closed before mutation,
  matching the exact retained publication proof rules used by desired-state
  compilation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_COMPILE_PROOF_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 proof identity inputs require exact values

- Source commit `67d0fb634c5d9642bf72efd2bcc261481b558888` makes Manager
  ACME DNS-01 store normalization reject padded TXT value fingerprints, ACME
  owners and requester identities instead of silently trimming retained proof
  identity fields before storage or audit.
- The expected-red store regression showed direct intent creation accepted a
  padded value fingerprint. After the fix, direct SeedStore/PostgresStore create
  paths fail closed before mutation or audit write, matching the exact retained
  publication proof rules used by desired-state compilation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_PROOF_IDENTITY_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 custody fields require exact input

- Source commit `3bc8efacfc0f925a058c062953b05511daff5b83` makes Manager
  ACME DNS-01 store normalization reject padded protected values,
  protected-value key identities, certificate request identities and
  correlation identities instead of silently trimming custody metadata before
  retaining proof.
- The expected-red store regression showed direct intent creation accepted a
  padded protected value. After the fix, direct SeedStore/PostgresStore create
  paths fail closed before mutation or audit write, matching the exact retained
  publication proof rules already used by desired-state compilation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CUSTODY_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 store idempotency proof rejects commas

- Source commit `09509df13b14f9ba3b27355edf6d446cb1aa7057` makes Manager
  ACME DNS-01 store normalization and retained publication proof reject
  comma-bearing idempotency keys, matching the public DNS-01 API grammar.
- The expected-red store regression showed direct intent creation accepted a
  comma-bearing idempotency key and requested publication listing returned a
  retained row with that malformed key for desired-state compilation. After the
  fix, SeedStore/PostgresStore create paths fail closed through shared
  normalization, and corrupt retained rows are excluded from publication lists.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STORE_IDEMPOTENCY_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 retained idempotency proof rejects commas

- Source commit `c3306fc4898ab9ca2779200d401bbc67cc9009d0` makes Manager
  ACME DNS-01 status projection reject comma-bearing retained idempotency keys,
  matching the request-time DNS-01 idempotency key grammar.
- The expected-red API status regression showed a retained requested row with a
  comma-bearing idempotency key projected as expired and wrote expiry proof
  instead of treating the damaged identity metadata as ambiguous. After the
  fix, status polling projects ambiguous state, suppresses retained proof
  material, avoids provider mutation, and leaves the retained row unchanged.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_RETAINED_IDEMPOTENCY_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  source-test and HexShield candidate-pin hardening, not production DNS/VIP
  behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — ACME DNS-01 transitions reject backward updatedAt advances

- Source commit `43ad34261ab99a2dffc1ffa32dd6970080623ee5` makes retained
  ACME DNS-01 intent transitions refuse to write a new transition timestamp
  earlier than the row's existing `updatedAt`.
- The expected-red store regression showed desired, queued,
  Agent-acknowledged, observation-pending, observed, expired,
  cleanup-requested, cleanup-delivered, and cleaned transitions could advance a
  corrupt retained row with future `updatedAt` proof. After the fix, those
  paths fail closed or no-op before mutation and audit write, and desired-state
  compilation uses the passed transition timestamp consistently.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_TRANSITION_TIMESTAMP_ADVANCE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  store/API source-test and HexShield candidate-pin hardening, not production
  DNS/VIP behavior, production independent observer evidence, production
  PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
  release, or GA.

## 2026-07-29 — Agent delivery inbox timestamps are ordered

- Source commit `41a1662d80c6c2e6764c76d9a18932877c66f779` makes the Agent
  delivery inbox reject backward delivery transition timestamps before retained
  state mutation and during retained-state validation after restart.
- The expected-red Agent state regression showed the pre-change transition path
  accepted an applying timestamp earlier than the delivery receipt. After the
  fix, `updatedAt` cannot precede `receivedAt`, and acknowledgement evidence
  cannot precede the terminal result update.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_DELIVERY_INBOX_TIMESTAMP_ORDER_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  source-test anti-replay hardening, not live production Agent mTLS reconnect
  evidence, external signing-key custody/rotation, CA rollover, production
  service-manager or live rollback drill behavior, rollback-resistant
  multi-replica state, clean-target HDNS-T0398, external HexShield acceptance,
  UAT, release, or GA.

## 2026-07-29 — Provider clear reasons are exact evidence

- Source commit `e21c9d0f17895e540ec8390e109d2956116c3ffb` makes the
  provider mutation store reject padded operator-clear reconciliation reasons
  before changing an ambiguous provider attempt to failed/operator-cleared or
  releasing the mutation fence.
- The expected-red seed-store regression showed the pre-change direct store path
  accepted a padded clear reason and returned success. After the fix, clear
  reasons are validated exactly instead of being silently trimmed at the shared
  seed/Postgres store boundary.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/PROVIDER_MUTATION_CLEAR_REASON_EXACTNESS_CURRENT_EVIDENCE.md`.
  HDNS-B0011 and HDNS-S005 remain In Progress: this is bounded Manager store
  source-test hardening, not PowerDNS-native renewable CAS lease proof,
  split-brain-proof authority-token evidence across hosts, production
  PowerDNS/PostgreSQL compatibility, production VIP/independent observer
  evidence, clean-target HDNS-T0398, external HexShield acceptance, UAT, release,
  or GA.

## 2026-07-29 — Air-gap signing key ancestry is preflighted

- Source commit `6e94f6ff8d0232da5881b51a47a8b3d4ba69da25` makes
  `sign-bundle.sh` and `verify-bundle.sh` reject unsafe signing-key,
  public-key, public-key auto-create, trusted-verifier, and signature public-key
  parent ancestry before invoking OpenSSL, deriving keys, executing a trusted
  verifier, or validating signatures.
- The expected-red focused regressions showed the pre-change signing and
  verification paths accepted trusted inputs through symlinked higher-level
  parents, including execution of a redirected trusted verifier. After the fix,
  user-controlled symlinked parent components fail closed before those trusted
  inputs are used.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_KEY_ANCESTRY_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap installer control ancestry is preflighted

- Source commit `a7e361b0de6639c489329a7a577c8ef1dce7259e` makes
  `verify-install.sh`, `rollback.sh`, `acceptance.sh`, and HA runbook scripts
  reject unsafe control/output path ancestry before accepting install roots,
  rollback manifests, acceptance output directories, or HA work roots.
- The expected-red focused regressions showed the pre-change scripts returned
  success through symlinked higher-level parents: verify-install printed PASS,
  rollback produced a dry-run success, acceptance wrote output, and HA runbooks
  wrote under a redirected work root. After the fix, user-controlled symlinked
  path components and unsafe directory modes fail closed before those actions.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_INSTALLER_CONTROL_ANCESTRY_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap installer bundle ancestry is preflighted

- Source commit `9942407677be55dd20e09bb3a38211d3965c8887` makes
  `preflight.sh`, `install.sh`, `upgrade.sh`, and `acceptance.sh` reject unsafe
  bundle path ancestry before Docker probing, bundle-controlled verifier
  execution, copied tree validation, or acceptance output generation.
- The expected-red focused regressions showed the pre-change scripts reached a
  fake Docker executable or executed a fake bundle verifier through a symlinked
  bundle parent. After the fix, each entry point rejects user-controlled
  symlinked bundle path components and unsafe directory modes before trusting
  bundle contents.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_INSTALLER_BUNDLE_ANCESTRY_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap bundle secret scan rejects unsafe custody

- Source commit `2b18de04ac13085b01456e3eb16e3ac77563d0bb` makes
  `scan-bundle-secrets.sh` reject unsafe scan-root and bundle-entry custody
  before walking or grepping bundle contents.
- The expected-red focused regressions showed the scanner returned success for
  a symlinked scan-root directory and for a bundle containing a symlinked file
  pointing outside the bundle. After the fix, the scanner requires a real
  non-symlink root directory, rejects group/world-writable directories, and
  rejects non-regular, symlinked, hardlinked, or group/world-writable files
  before reporting a clean secret scan.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_SECRET_SCAN_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap package placeholders reject unsafe custody

- Source commit `9cd98fcf0eb65b3fa216108f8923776a29110c3a` makes
  `verify-packages.sh` reject unsafe package placeholder custody before reading
  RPM/DEB package-list metadata.
- The expected-red focused regressions showed the verifier returned success for
  a symlinked `package-list.rpm.txt` pointing outside the bundle and for a
  symlinked `packages` directory containing otherwise valid placeholder files.
  After the fix, the verifier requires a real non-symlink bundle directory, a
  real non-symlink packages directory, and regular non-symlink single-link
  non-writable package-list files before accepting package mirror placeholder
  state.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_PACKAGE_PLACEHOLDER_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap image save and verify helpers reject unsafe custody

- Source commit `6e932a4a5a8fc9c79cc6351b5b084ffbe3ca68fc` makes
  `save-images.sh` and `verify-images.sh` reject unsafe image archive custody
  before write or verification paths proceed.
- The expected-red focused regressions showed `save-images.sh` returned success
  and wrote through a symlinked archive output path, while `verify-images.sh`
  returned success for a symlinked `images/image-archives` directory. After the
  fix, both helpers validate image-list/archive controls before accepting or
  mutating image mirror artifacts.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_IMAGE_ARCHIVE_SAVE_VERIFY_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap image archive loads reject unsafe custody files

- Source commit `81c982a4b9dd69a89b1517e799d67a3ad195fac4` makes
  `load-images.sh` reject unsafe image archive custody before Docker import.
- The expected-red focused regression showed the loader reached a fake Docker
  executable for a symlinked `images/image-archives/manager.tar` instead of
  rejecting the archive before import. After the fix, the loader requires a
  non-symlink image archive directory and regular non-symlink single-link
  non-writable `*.tar` archive files before dry-run output or `docker load`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_IMAGE_ARCHIVE_LOAD_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap artifact manifest verifier rejects symlinked artifacts

- Source commit `7e9c82e8b5f012d55c8ad3725307d21929d6a26d` makes
  `verify-artifact-manifest.sh` reject unsafe manifest controls and artifact
  files before hashing bundle contents.
- The expected-red focused regression showed the verifier returned success for
  a manifest entry whose bundle artifact path was a symlink to another file
  with the expected checksum. After the fix, the verifier requires a
  non-symlink bundle root, non-symlink single-link manifest control file,
  in-bundle artifact paths, and regular non-symlink single-link non-writable
  artifact files.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_ARTIFACT_MANIFEST_VERIFIER_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap artifact manifest output is preflighted

- Source commit `32ab7a381e7c9e050561ae6d512c57c96b980a07` makes
  `create-artifact-manifest.sh` reject unsafe artifact-manifest output control
  paths before opening them for write.
- The expected-red focused regression showed the script exited 0 for a
  symlinked `artifact-manifest.json` output and followed the symlink to
  overwrite an outside canary. After the fix, the generator rejects symlinked
  bundle roots, output paths outside the bundle root, symlink components, and
  unsafe existing manifest output files.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_ARTIFACT_MANIFEST_OUTPUT_PREFLIGHT_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap bundle outputs reject symlink paths

- Source commit `1f3c473214fdad95b7f91b9f5df40af6581ad4b0` makes the shared
  air-gap output resolver reject symlinked bundle output paths before
  `create-offline-bundle.sh` or `create-dev-offline-bundle.sh` can run Docker
  or delete/mutate a resolved target directory.
- The expected-red focused regression showed the production bundle creator
  reached Go builder image inspection and the dev bundle creator invoked the
  fake Docker command instead of rejecting a symlinked approved-root output
  path. After the fix, the resolver rejects existing symlink components on the
  original output path while retaining the resolved strict-descendant boundary.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_OUTPUT_SYMLINK_PREFLIGHT_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing preflights manifest controls

- Source commit `c98bdea7492b3af3a9c5b60b7d091279860fe435` makes
  `sign-bundle.sh` reject unsafe bundle manifest control files before writing
  signature metadata or the disabled-signing placeholder.
- The expected-red focused regression showed the disabled-signing path followed
  a symlinked `manifest.sig` and overwrote an outside canary file with
  `SIGNING_DISABLED`. After the fix, manifest, checksum, and signature control
  files are checked before enabled signing writes, and `manifest.sig` is checked
  before disabled signing writes.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_CONTROL_FILE_PREFLIGHT_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap public-key auto-create preflights custody

- Source commit `0a9367bc9e7dc56cc7d8df45e752d10a3dae7679` makes
  `sign-bundle.sh` reject unsafe missing public-key output targets before
  deriving a public key from the supplied private key.
- The expected-red focused regression showed the signing path wrote
  `keys/signing.key.pub` inside the candidate bundle before rejecting the
  public-key target. After the fix, missing public-key targets are checked for
  inside-bundle placement and group/world writable custody before OpenSSL runs.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_PUBLIC_KEY_AUTO_CREATE_CUSTODY_PREFLIGHT_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing rejects mismatched key pairs

- Source commit `dbc00d6099064864df5e0eb2abbd35278434ffe4` makes
  `sign-bundle.sh` reject supplied signing public keys that do not match the
  supplied signing private key before mutating signature metadata.
- The expected-red focused regression showed the signing path returned success
  with a private key and a public key from a different Ed25519 key pair. After
  the fix, the signer verifies a bounded private-key/public-key probe before
  updating `manifest.json`, `manifest.sha256`, or `manifest.sig`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_KEY_PAIR_BINDING_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap verification binds signature key IDs

- Source commit `1cfff1c6718659cf58b46b9bf8d6b1024ff59f23` makes
  `verify-bundle.sh` reject signed bundles whose manifest-advertised signature
  `keyId` does not match the supplied trusted public key.
- The expected-red focused regression showed the verification path returned
  success for a bundle signed by the trusted private key while `manifest.json`
  advertised a different signature `keyId`. After the fix, the key ID is
  recomputed from the trusted public key before OpenSSL signature verification.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNATURE_KEY_ID_BINDING_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing public keys reject unsafe custody

- Source commit `bfc4e8cb4ab7171745282d0a4fb67022d9aea071` makes
  `sign-bundle.sh` reject group/world writable public signing keys and
  public-key custody directories before deriving signature metadata.
- The expected-red focused regression showed the signing path accepted a
  group/world writable public key and signed successfully. After the fix,
  public signing key custody is checked before bundle signature metadata is
  updated.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_PUBLIC_KEY_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap dev signing key auto-create preflights custody

- Source commit `7031dd29ca06c18963c3be628ab53a0c348dc2b9` makes
  `sign-bundle.sh` reject an unsafe dev auto-created private-key custody
  directory before writing key material.
- The expected-red focused regression showed the script rejected a writable
  custody directory only after creating `signing.key`. After the fix, an
  existing group or world writable target directory fails before OpenSSL runs.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_DEV_SIGNING_KEY_CUSTODY_PREFLIGHT_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing anchors reject hardlinks

- Source commit `baf9557b35444be15ab753aa0360d560ce4af101` makes air-gap
  bundle signing and signed-bundle verification reject hardlinked signing
  anchors.
- The expected-red focused regression showed `sign-bundle.sh` accepted a
  hardlinked private signing key and signed successfully. After the fix,
  private signing keys, public signing keys, trusted artifact verifiers, and
  signature public keys must have exactly one filesystem link before signing or
  verification can continue.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_ANCHOR_HARDLINK_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap bundle files reject hardlinks

- Source commit `aa780b70805220a583541d706f2ce42df9b8b898` makes both the
  lightweight manifest validator and trusted artifact-version verifier reject
  hardlinked bundle files.
- The expected-red focused regression showed both validators accepted
  hardlinked `manifest.json`, `manifest.sha256`, `manifest.sig`, and
  `licenses/LICENSES_SUMMARY.md`. After the fix, accepted bundle files must
  have exactly one filesystem link before validation can pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_HARDLINK_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap bundle directories reject writable modes

- Source commit `ffec88abc10d7c848515be6c48e47ce36d1a420c` makes both the
  lightweight manifest validator and trusted artifact-version verifier reject
  group or world writable bundle subdirectories.
- The expected-red focused regression showed both validators accepted bundles
  with `licenses/` and `packages/` directories set to mode `0777`. After the
  fix, bundle directory custody must remain owner-controlled before inventory
  validation can pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_DIRECTORY_MODE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest controls reject unsafe custody

- Source commit `e6f12808d3737eb50b78e2f2e98499d399f1a0d7` makes the
  lightweight manifest validator reject symlinked manifest parent directories
  and group/world writable bundle roots; the trusted artifact-version verifier
  now rejects group/world writable bundle roots as well.
- The expected-red focused regression showed `validate-bundle-manifest.sh`
  returned success for a bundle rooted in a `0777` directory. After the fix,
  manifest control metadata must live in an owner-controlled bundle root before
  either validator accepts the bundle.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_MANIFEST_CONTROL_CUSTODY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest path rejects symlink controls

- Source commit `7ed5bd108aae8ba622209c9751b826c1ff5797ef` makes the
  lightweight manifest validator reject a symlinked `manifest.json` argument
  before resolving it.
- The expected-red focused regression showed `validate-bundle-manifest.sh`
  returned success when invoked on a symlink pointing at another valid bundle's
  manifest. After the fix, supplied manifest control paths must be regular
  non-symlink files before validation can continue.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_MANIFEST_CONTROL_SYMLINK_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest controls reject writable modes

- Source commit `f6f3d906b9e89ec53d034e4b1729c23873802825` makes the
  lightweight manifest validator and trusted artifact-version verifier reject
  group or world writable `manifest.json`, `manifest.sha256`, and
  `manifest.sig` control files.
- The expected-red focused regression showed the three control files were
  accepted with mode `0666` before the fix. After the fix, bundle identity,
  checksum, and signature control metadata must remain owner-controlled before
  either validator accepts the bundle.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_MANIFEST_CONTROL_MODE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap bundle artifacts reject writable modes

- Source commit `f0f049e1cb3ee5ca1a55292f7382daa91880aaf2` makes the lightweight
  manifest validator and trusted artifact-version verifier reject group or world
  writable bundle artifacts even when manifest metadata is self-consistent with
  the unsafe mode.
- The expected-red focused regression showed `validate-bundle-manifest.sh`
  accepted an artifact with actual mode `0666` and manifest mode `0o666`.
  After the fix, release bundle artifacts cannot be group/world writable.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_WRITABLE_ARTIFACT_MODE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap verification trust anchors reject writable files

- Source commit `b95ac48cc56b2b510c42d4acca564c4bcf7a0bdf` makes
  `verify-bundle.sh` reject group or world writable trusted artifact verifier
  files and signature public key files.
- The expected-red focused regression showed `verify-bundle.sh` accepted a
  group/world writable trusted artifact verifier file and returned success.
  After the fix, verification trust anchors need owner-controlled file modes as
  well as owner-controlled custody directories.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_VERIFICATION_TRUST_ANCHOR_MODE_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap verification trust anchors reject writable custody directories

- Source commit `28b0980e02c1bd2b7469fd7c3a2de1ea08bcdc40` makes
  `verify-bundle.sh` reject trusted artifact verifiers and signature public
  keys whose immediate custody directory is group or world writable.
- The expected-red focused regression showed `verify-bundle.sh` accepted a
  trusted artifact verifier from a `0777` custody directory and returned
  success. After the fix, verification trust anchors must be regular
  non-symlink files outside the bundle and in owner-controlled directories.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_VERIFICATION_TRUST_ANCHOR_CUSTODY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap dev signing key paths preflight before key creation

- Source commit `52fe083a276b1731d6ce13a600ca667ef5340b68` makes
  `sign-bundle.sh` reject dev auto-created signing private-key paths that would
  resolve inside the candidate bundle before creating key material.
- The expected-red focused regression showed `sign-bundle.sh` rejected an
  inside-bundle dev signing key path only after writing `keys/signing.key` into
  the bundle. After the fix, the script fails closed without writing the
  private key or derived public key.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_DEV_SIGNING_KEY_PATH_PREFLIGHT_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing rejects writable key custody directories

- Source commit `9c38ee640b35800cd1886078bd3aab4ed055f48f` makes
  `sign-bundle.sh` reject supplied private signing keys whose immediate custody
  directory is group or world writable before invoking OpenSSL.
- The expected-red focused regression showed `sign-bundle.sh` accepted a `0600`
  private signing key in a `0777` custody directory and signed successfully.
  After the fix, the private-key file and its immediate custody directory both
  need owner-controlled permissions.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_PRIVATE_KEY_DIRECTORY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing rejects loose private-key modes

- Source commit `f2d5437689364b093c563f7d11b026c5c988be24` makes
  `sign-bundle.sh` reject supplied private signing keys that are group or world
  accessible before invoking OpenSSL.
- The expected-red focused regression showed `sign-bundle.sh` accepted a
  `0644` private signing key and signed successfully. After the fix, supplied
  signing private keys must retain owner-only access.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_PRIVATE_KEY_MODE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing keys must stay outside the bundle

- Source commit `fc65542210ce00cfaa78e867158a4707947284ea` makes
  `sign-bundle.sh` and `verify-bundle.sh` canonicalize signing key paths and
  reject key custody files that resolve inside the candidate bundle.
- The expected-red focused regression showed `sign-bundle.sh` accepted a
  regular private signing key stored inside the bundle and signed successfully.
  After the fix, in-bundle private/public signing keys and in-bundle public
  verification keys fail closed.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_EXTERNAL_SIGNING_KEY_BOUNDARY_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap signing rejects symlinked keys

- Source commit `bd146cacf50b0c2744b406514a54104a1f6afd4a` makes
  `sign-bundle.sh` reject symlinked private/public signing keys and
  `verify-bundle.sh` reject symlinked public verification keys before invoking
  OpenSSL.
- The expected-red focused regression showed `sign-bundle.sh` accepted a
  symlinked private key and signed successfully. After the fix, symlinked
  signing custody files fail closed during signing and verification.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SIGNING_KEY_CUSTODY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody or
  rotation, production signed bundle custody, approved package mirror archives,
  legal-complete SBOM/license evidence, full transitive dependency inventory,
  approved vulnerability scanning/triage, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest requires release artifacts

- Source commit `eb7edd797da02c64827bcb5da6a28b189d6c920b` makes the
  lightweight air-gap bundle manifest validator require the core release
  artifacts `VERSION`, `bin/hexdns-manager`, `bin/hexdns-agent`,
  `images/images.txt` and `checksums.sha256` before a bundle can pass.
- The expected-red focused regression showed the validator accepted both a
  self-consistent manifest/checksum inventory with `bin/hexdns-agent` removed
  and a self-consistent non-executable `bin/hexdns-agent` with mode `0o644`.
  After the fix, both malformed bundles fail closed.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_RELEASE_ARTIFACT_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest validates checksum inventory grammar

- Source commit `b2dd378095cab474ebc75cb0a085bad93180a281` makes the
  lightweight air-gap bundle manifest validator require `checksums.sha256` to
  end with a terminal newline before parsing its digest inventory.
- The expected-red focused regression showed the validator accepted a
  self-consistent `checksums.sha256` artifact without a terminal newline when
  manifest artifact metadata and `manifest.sha256` were updated to match. After
  the fix, that malformed checksum inventory fails closed.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_CHECKSUM_INVENTORY_GRAMMAR_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest rejects duplicate JSON keys

- Source commit `23e50ed115210e44a9a9a3bcf7ff0b3db30b07ec` makes the
  lightweight air-gap bundle manifest validator reject duplicate keys anywhere
  in `manifest.json`, matching the heavier artifact verifier's
  duplicate-key-free JSON boundary.
- The expected-red focused regression showed the validator accepted duplicate
  top-level `product` and nested `git.commit` keys because default JSON parsing
  used last-key-wins semantics. After the fix, duplicate manifest keys fail
  closed as invalid manifest JSON.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_DUPLICATE_MANIFEST_KEY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest binds VERSION file identity

- Source commit `77701572c211930183a6521a2ce64674fa9a7a21` makes the
  lightweight air-gap bundle manifest validator bind the bundle `VERSION` file
  to manifest identity. The `VERSION` file must be an ASCII regular
  non-symlink file containing exactly the manifest `productVersion` plus one
  newline.
- The expected-red focused regression showed the validator accepted stale,
  malformed, and multi-line `VERSION` content when artifact metadata,
  `checksums.sha256`, and `manifest.sha256` were internally consistent. After
  the fix, those bundles fail closed as invalid version metadata.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_VERSION_FILE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest rejects symlinked bundle entries

- Source commit `ea46861963f276b3504a24febe33f23caed64624` makes the
  lightweight air-gap bundle manifest validator treat symlink entries as
  observed inventory before directory filtering, so symlinked directories inside
  a bundle fail as inventory drift instead of being silently skipped.
- The expected-red focused regression showed the validator accepted an extra
  symlinked directory because the file walk treated it as a directory and
  excluded it from the actual bundle file set. After the fix, that malformed
  bundle fails closed before passing lightweight validation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_SYMLINK_ENTRY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest validates signature file state

- Source commit `bfe115b36725d7106fd5a29f083106f8775cc2cd` makes the
  lightweight air-gap bundle manifest validator reject contradictory
  `manifest.sig` file state. Disabled signing now requires the exact
  `SIGNING_DISABLED` placeholder, and enabled signing requires a present
  regular non-empty signature file.
- The expected-red focused regression showed the validator accepted a tampered
  disabled-signature placeholder and an enabled signature with an empty
  `manifest.sig`; a missing enabled signature reached the later inventory
  boundary instead of failing as signature metadata. After the fix, those
  contradictions fail closed at the signature boundary.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_SIGNATURE_FILE_STATE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not production signing-key custody,
  approved package mirror archives, legal-complete SBOM/license evidence, full
  transitive dependency inventory, approved vulnerability scanning/triage,
  clean-target offline import, public-egress-denial execution, UAT, release, or
  GA.

## 2026-07-29 — Air-gap manifest validates bundle inventory checksums

- Source commit `b305c2e3058510361ab5a6e0097ca13e07e148fd` makes the
  lightweight air-gap bundle manifest validator reject actual bundle inventory
  and checksum drift. The validator now compares the real bundle file set,
  artifact byte sizes, SHA-256 digests, filesystem modes, `checksums.sha256`,
  and `manifest.sha256` against the manifest metadata.
- The expected-red focused regression showed the validator accepted missing
  artifact files, extra files, stale artifact size/checksum/mode metadata,
  stale `checksums.sha256` inventory, stale checksum digest content, and stale
  `manifest.sha256`. After the fix, those malformed bundles fail closed before
  passing lightweight validation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_INVENTORY_CHECKSUM_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging source-test hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest validates identity metadata

- Source commit `1072f12bad0525db4828b87426a98d5c39d4fbcb` makes the
  lightweight air-gap bundle manifest validator reject malformed top-level
  identity and provenance metadata. The manifest must have an exact top-level
  schema, `HexDNS Airgap` product identity, canonical matching
  `productVersion`/`bundleVersion`, a UTC build timestamp, and exact Git
  provenance.
- The expected-red focused regression showed the validator accepted extra
  top-level fields, wrong product identity, malformed product versions,
  bundle-version drift, invalid build timestamps, extra Git fields, uppercase
  Git commit IDs, and non-boolean dirty flags. After the fix, those manifests
  fail closed before a bundle can pass lightweight validation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_IDENTITY_METADATA_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging metadata hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest validates runtime metadata

- Source commit `d790517d25166d3d3c36b14ba74faed038e1a344` makes the
  lightweight air-gap bundle manifest validator reject malformed runtime
  metadata: build-host identity, supported install modes, required runtime
  tools, component labels, warnings, required ports, and minimum resources.
- The expected-red focused regression showed the validator accepted build-host
  drift, empty or duplicate runtime lists, non-string component entries,
  duplicate warnings, empty/boolean/out-of-range/duplicate ports, and missing,
  boolean, or zero resource values. After the fix, those manifests fail closed
  before a bundle can pass lightweight validation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_RUNTIME_METADATA_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging metadata hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest validates build inputs

- Source commit `a053130898427f3564b14fcac386871a3d716d1f` makes the
  lightweight air-gap bundle manifest validator reject malformed `buildInputs`
  metadata. The manifest must carry exactly the builder image reference, image
  ID, and platform fields, with a non-floating canonical builder reference, an
  immutable lowercase SHA-256 image ID, and a Linux platform string.
- The expected-red focused regression showed the validator accepted missing and
  extra builder fields, `golang:latest`, untagged `golang`, uppercase digest
  text, boolean image IDs, and non-Linux platforms. After the fix, those
  manifests fail closed before a bundle can pass lightweight validation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_BUILD_INPUTS_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging metadata hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-29 — Air-gap manifest validates release image references

- Source commit `c81a8f50ca225af13fb2159575c608ab8c790719` makes the
  lightweight air-gap bundle manifest validator reject malformed
  `releaseImages` metadata. Manager and console image references must be
  canonical tagged references whose tag exactly matches the manifest
  `productVersion`.
- The expected-red focused regression showed the validator accepted floating
  `latest` tags, missing tags, numeric references, padded references, wrong
  product-version tags, and digest-form references. After the fix, those
  manifests fail closed before a bundle can pass lightweight validation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLE_IMAGE_REFERENCE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 and HDNS-S005 remain In Progress: this is bounded release
  packaging metadata hardening only, not approved package mirror archives,
  package checksum/signature custody, legal-complete SBOM/license evidence,
  full transitive dependency inventory, approved vulnerability scanning/triage,
  production signed bundle custody, clean-target offline import,
  public-egress-denial execution, UAT, release, or GA.

## 2026-07-28 — Restore preflight rejects artifact name/path drift

- Source commit `91fc6fcbc07ef874fae4d9b53eea58f763bdf641` makes restore
  planning and restore archive rehearsal reject backup manifest artifacts whose
  `name` and `path` fields disagree when both are present.
- The expected-red focused regression showed `PlanRestore` left
  `verify-manifest` planned for conflicting artifact identity, and restore
  rehearsal succeeded while ignoring the conflicting `name`. After the fix,
  contradictory artifact identity fails closed as invalid manifest metadata.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_ARTIFACT_NAME_PATH_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded
  non-destructive restore preflight hardening only, not PostgreSQL/WAL PITR
  restore, destructive isolated restore target execution, recovery epoch
  assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
  rejection after restored database state, forward recovery generation,
  production custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Restore preflight requires canonical artifact paths

- Source commit `0e344b3667b1c05c1630ef288214b708ca00f4ba` makes restore
  planning and restore archive rehearsal reject backup manifest artifact paths
  that need trimming or normalization before archive matching.
- The expected-red focused regression showed `PlanRestore` left
  `verify-manifest` planned for a padded manifest artifact path, and restore
  rehearsal succeeded after internally cleaning the same path. After the fix,
  manifest artifact paths must already match exact canonical archive names.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_ARTIFACT_PATH_CANONICAL_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded
  non-destructive restore preflight hardening only, not PostgreSQL/WAL PITR
  restore, destructive isolated restore target execution, recovery epoch
  assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
  rejection after restored database state, forward recovery generation,
  production custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Restore preflight rejects negative artifact sizes

- Source commit `1fbbbe49d17e8112c98f300132a04b527859441c` makes restore
  planning and restore archive rehearsal reject backup manifest artifacts whose
  `sizeBytes` metadata is negative.
- The expected-red focused regression showed `PlanRestore` left
  `verify-manifest` planned for `sizeBytes=-1`, and restore rehearsal succeeded
  because the negative size bypassed the artifact size comparison. After the
  fix, malformed artifact size metadata blocks the plan and fails rehearsal
  before any non-destructive restore can be reported as verified.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_ARTIFACT_SIZE_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded
  non-destructive restore preflight hardening only, not PostgreSQL/WAL PITR
  restore, destructive isolated restore target execution, recovery epoch
  assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
  rejection after restored database state, forward recovery generation,
  production custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Restore preflight validates backup manifest identity

- Source commit `687c848ee75de91240921e3ba55de8b32095b8e5` makes restore
  planning and restore archive rehearsal validate top-level backup manifest
  identity before treating manifest verification as ready.
- The expected-red focused regression showed `PlanRestore` left
  `verify-manifest` planned for malformed product, productVersion,
  backupNumber, createdAt, kind, and encryptionStatus fields, and showed
  restore rehearsal succeeded with `product="AegisDNS Airgap"`. After the fix,
  malformed identity blocks the plan and rehearsal fails with database
  replacement still explicitly blocked.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_MANIFEST_IDENTITY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 and HDNS-S005 remain In Progress: this is bounded
  non-destructive restore preflight hardening only, not PostgreSQL/WAL PITR
  restore, destructive isolated restore target execution, recovery epoch
  assignment, post-restore Manager/PowerDNS reconciliation, stale-writer
  rejection after restored database state, forward recovery generation,
  production custody, clean-target HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Manager heartbeat ties rollback status to rollback posture

- Source commit `265dd13b555373d156a6d4d13c9c1e10b01e7417` makes Manager
  heartbeat ingestion reject production rollback action statuses unless the
  same heartbeat metadata proves guarded apply, automatic rollback, and
  rollback execution posture.
- The expected-red focused regression showed Manager accepted and stored a
  production heartbeat with `rollbackStatus="succeeded"` while
  `autoRollbackEnabled=false`. After the fix, production rollback success,
  failure, and recovery claims require `applyEnabled=true`,
  `autoRollbackEnabled=true`, and `allowRollbackEnabled=true`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/MANAGER_HEARTBEAT_ROLLBACK_STATUS_POSTURE_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Manager
  heartbeat status/posture truth hardening only, not live production Agent mTLS
  reconnect proof, external signing-key custody or rotation, CA rollover,
  production service manager or rollback drill behavior, clean-target
  HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Agent heartbeat reports rollback execution posture

- Source commit `91e162774b1a8ed140e1dacc3db486dabcfd73e1` makes Agent
  heartbeat and diagnostics metadata report `allowRollbackEnabled` beside
  `autoRollbackEnabled`.
- The expected-red focused regressions showed Agent heartbeat metadata omitted
  the rollback execution gate, and Manager accepted production
  `autoRollbackEnabled=true` without `allowRollbackEnabled=true`, mutating node
  health. After the fix, production automatic rollback posture must prove both
  guarded apply and rollback execution.
- Manager OpenAPI documents the closed-schema field, and the HexShield
  integration-candidate manifest is repinned to source commit
  `91e162774b1a8ed140e1dacc3db486dabcfd73e1`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_HEARTBEAT_ROLLBACK_EXECUTION_POSTURE_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent/Manager
  heartbeat posture and contract hardening only, not live production Agent mTLS
  reconnect proof, external signing-key custody or rotation, CA rollover,
  production service manager or rollback drill behavior, clean-target
  HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Agent production automatic rollback requires rollback enabled

- Source commit `159237d4acfc7fc5af971d7644d8c8f424256638` makes the Agent
  production runtime profile reject `autoRollbackOnHealthFailure=true` when
  `allowRollback=false`.
- The expected-red focused regression showed a production profile could claim
  automatic rollback while the runtime rollback gate would suppress rollback.
  After the fix, production automatic rollback requires both guarded apply and
  rollback execution enabled.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PRODUCTION_AUTO_ROLLBACK_CONSISTENCY_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  production-profile source-test hardening only, not live production Agent mTLS
  reconnect proof, external signing-key custody or rotation, CA rollover,
  production service manager or rollback drill behavior, clean-target
  HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Manager heartbeat requires complete production apply posture

- Source commit `a26743b8005a2da8a44f8148bac605c9476f4015` makes Manager
  heartbeat ingestion reject partial production guarded-apply posture.
- The expected-red focused regression showed production reload without
  `serviceController`, production apply without `healthGateEnabled`,
  production apply without `requireDNSProbeSuccess`, and production apply
  without `healthGateFailOnProbeError` were accepted and mutated node health.
  After the fix, those malformed production posture shapes fail closed with
  `AGENT_HEARTBEAT_INVALID`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/MANAGER_HEARTBEAT_PRODUCTION_POSTURE_COMPLETENESS_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Manager
  heartbeat posture validation hardening only, not live production Agent mTLS
  reconnect proof, external signing-key custody or rotation, CA rollover,
  production service manager or rollback drill behavior, clean-target
  HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Agent heartbeat reports guarded apply posture

- Source commit `9237db7677b9a3ac30dd42d7d569b76a58b1346c` makes Agent
  heartbeat metadata report guarded apply, service reload, service restart,
  health gate, automatic rollback, required DNS probe success, and probe-error
  fail-closed posture as non-secret booleans.
- Manager heartbeat ingestion now accepts the closed-schema fields and rejects
  production posture that reports service restart, service reload without
  guarded apply, automatic rollback without guarded apply, or production
  apply/zone-writer posture without the required health and DNS probe controls.
  Manager OpenAPI documents the same closed schema, and the HexShield
  integration-candidate manifest is repinned to the reviewed source commit
  because Manager OpenAPI is candidate material.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_HEARTBEAT_GUARDED_APPLY_POSTURE_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent/Manager
  heartbeat posture and contract hardening only, not live production Agent mTLS
  reconnect proof, external signing-key custody or rotation, CA rollover,
  production service manager or rollback drill behavior, clean-target
  HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Agent production automatic rollback requires guarded apply

- Source commit `2e0e482968a2f6e08b853e039956d8d29e30827c` makes the Agent
  production runtime profile reject `autoRollbackOnHealthFailure=true` unless
  `allowApply=true` is also active.
- The expected-red focused regression showed file config and environment
  override forms of automatic rollback were accepted while DNS apply and
  observation controls remained disabled. After the fix, automatic rollback is
  valid in production only inside the guarded production apply path with zone
  writer, signed/expiring desired state, fences, health gate, DNS probes,
  required probe success, and probe-error fail-closed behavior.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PRODUCTION_AUTO_ROLLBACK_APPLY_GATE_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  production-profile source-test hardening only, not live production Agent mTLS
  reconnect proof, external signing-key custody or rotation, CA rollover,
  production service manager or rollback drill behavior, clean-target
  HDNS-T0398, independent UAT, release, or GA.

## 2026-07-28 — Agent production reload requires guarded apply

- Source commit `241a2474729ed4e551c2e98a4cdd25cbb28f5b93` makes the Agent
  production runtime profile reject `allowServiceReload=true` unless
  `allowApply=true` is also active.
- The expected-red focused regression showed a production Agent could enable
  `serviceController=systemd` service reload while DNS apply and observation
  controls remained disabled. After the fix, systemd reload remains valid only
  inside the guarded production apply path with zone writer, signed/expiring
  desired state, fences, health gate, DNS probes, required probe success, and
  probe-error fail-closed behavior.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PRODUCTION_RELOAD_APPLY_GATE_CURRENT_EVIDENCE.md`.
  HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent
  production-profile source-test hardening only, not live production Agent mTLS
  reconnect proof, external signing-key custody or rotation, CA rollover,
  production service manager behavior, clean-target HDNS-T0398, independent
  UAT, release, or GA.

## 2026-07-28 — DNS-01 rejects expired progress replays

- Source commit `0676164ff586da427390ead6d641c041eb9430cc` makes ACME DNS-01
  `desired` and `queued` store replay paths require an active `expiresAt`
  deadline in addition to clean retained proof.
- The expected-red focused regression showed expired `desired` and `queued`
  rows were accepted as successful idempotent replays. After the fix,
  `MarkACMEDNS01ChallengeIntentDesired` and
  `MarkACMEDNS01ChallengeIntentQueued` return `ErrConflict` without mutation or
  audit for stale retained progress rows, in both SeedStore and PostgreSQL
  implementations.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_PROGRESS_REPLAY_EXPIRY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  proof-chain hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 validates requested proof transitions

- Source commit `6657f9cfd38b866d2d58c5fd1d0424c2d3a92fd4` makes ACME DNS-01
  requested intent proof require coherent `presentRequestedAt`/`expiresAt`
  ordering before the store exposes a retained row for desired-state compilation
  or advances it to `desired`.
- The expected-red focused regression showed malformed request timestamps and
  expiry-deadline-before-request rows were listed for compilation. After the
  fix, those rows are ignored for compilation and `MarkACMEDNS01ChallengeIntentDesired`
  returns `ErrConflict` without mutating or auditing the corrupted row.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_REQUESTED_PROOF_TRANSITION_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager store
  proof-chain hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 validates present replay request-time proof

- Source commit `5af5b4893a026ce4fc5d6bc71db941c8729b4736` makes ACME DNS-01
  same-key present replay validation require coherent retained
  `presentRequestedAt`/`expiresAt` proof before SeedStore, PostgreSQL or the API
  treats the row as still pending Agent publication.
- The expected-red focused regression showed malformed request timestamps and
  expiry-deadline-before-request rows replayed as `202 Accepted`. After the fix,
  those proof shapes return `ACME_DNS01_INTENT_REPLAY_NOT_PENDING`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_PRESENT_REPLAY_REQUEST_TIME_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager
  API/store replay proof hardening only, not production DNS/VIP proof,
  production independent observer evidence, clean-target HDNS-T0398, external
  acceptance, UAT, release, or GA.

## 2026-07-28 — DNS-01 validates present replay ACK proof

- Source commit `9eddb85e795e97f7a31450f2f7ce21f9a638dee9` makes ACME DNS-01
  same-key present replay validation require clean Agent acknowledgement proof
  before the API treats retained `agent_acknowledged` rows as still pending
  Agent publication.
- The expected-red focused regression showed malformed and request-before-ACK
  timestamps were accepted by the API replay predicate. After the fix, the
  predicate rejects those corrupt proof shapes while preserving valid pending
  replay behavior.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_PRESENT_REPLAY_ACK_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  replay proof hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 masks ambiguous proof markers

- Source commit `620806d9d93ba1dcfa5d82f76d7cd1a8b9ad8e5b` makes ACME DNS-01
  retained `ambiguous` status projection always use the marker-masking path.
- The expected-red focused regression showed ambiguous rows could still expose
  retained `desiredGeneration` or `deliveryID` markers. After the fix,
  ambiguous rows suppress delivery markers while continuing to report ambiguous
  state.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_AMBIGUOUS_PROOF_MARKER_STATUS_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status-truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 validates failed progress proof fragments

- Source commit `97af8ae4f2b7fa4e9be53b072c62550f458f222e` makes ACME DNS-01
  failed status projection require clean terminal progress proof before
  trusting retained terminal failure state.
- The expected-red focused regression showed failed rows with malformed delivery
  fragments projected `failed` and exposed `desiredGeneration` or `deliveryID`.
  After the fix, those rows project as `ambiguous` and suppress delivery markers
  while coherent terminal failure proof still projects `failed`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_FAILED_PROGRESS_FRAGMENT_STATUS_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status-truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 validates expired progress proof fragments

- Source commit `30418f3de8257d839b79b12efd76cd1a8cd960c6` makes ACME DNS-01
  expired status projection require clean pending-progress proof before
  trusting retained terminal expiry state.
- The expected-red focused regression showed expired rows with malformed
  delivery fragments projected `expired` and exposed `desiredGeneration` or
  `deliveryID`. After the fix, those rows project as `ambiguous` and suppress
  delivery markers while coherent expired pending progress still projects
  `expired`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_EXPIRED_PROGRESS_FRAGMENT_STATUS_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status-truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 masks requested delivery proof fragments

- Source commit `9e5a4e5a38fdf67fac3a7c1bb68abddc7ed59796` makes ACME DNS-01
  status projection treat retained `desiredGeneration` or `deliveryID` on a
  `requested` intent as future delivery proof fragments.
- The expected-red focused regression showed `requested` rows with delivery
  fragments projected normal `intent_recorded` progress and exposed the
  retained markers. After the fix, these rows project as `ambiguous` and
  suppress delivery markers.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_REQUESTED_DELIVERY_FRAGMENT_STATUS_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status-truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 masks cleanup generation proof fragments

- Source commit `117a819a5406e4df673de3e8cc195e6c785b56be` makes ACME DNS-01
  status projection treat retained `cleanupGeneration` as a future cleanup
  proof marker until `cleanup_desired` proof exists.
- The expected-red focused regression showed `observed` and
  `cleanup_requested` retained rows with future cleanup generation projected
  normal progress and exposed `cleanupGeneration`. After the fix, these rows
  project as `ambiguous` and suppress cleanup-generation/delivery markers.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANUP_GENERATION_FRAGMENT_STATUS_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status-truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 validates cleanup generation order

- Source commit `d4d5e65cbb76a0cd62ec3a5708fb82d5988ee939` makes ACME DNS-01
  cleanup proof require `cleanupGeneration` to be newer than the retained
  present `desiredGeneration`.
- The expected-red focused regression showed cleanup compile and cleanup delivery
  could accept stale cleanup generation proof. After the fix, stale cleanup
  generation compile returns conflict, cleanup delivery no-ops without audit, and
  status projection treats stale cleanup-delivered proof as `ambiguous`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_CLEANUP_GENERATION_ORDER_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API/store
  proof-chain hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 validates Agent acknowledgement request order

- Source commit `464c9f9e80063bc5f67876e2e0c2b8b03f61e059` makes ACME DNS-01
  retained Agent acknowledgement proof require `agentAcknowledgedAt` to be
  canonical and not earlier than `PresentRequestedAt`.
- The expected-red focused regression showed an Agent acknowledgement dated
  before the present request was trusted as authoritative observation proof and
  advanced store state. After the fix, status projects this retained row as
  `ambiguous`, and the store leaves the corrupted pending row unchanged with no
  observation audit.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_AGENT_ACK_REQUEST_ORDER_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API/store
  proof-chain hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 validates retained proof timestamp order

- Source commit `4014f66221e67cff72f1a4c6afad3f42cbfe6b2c` makes ACME DNS-01 retained present and cleanup
  proof-chain validation reject timestamps that move backward after Agent
  publication.
- The expected-red focused regression showed reversed `observedAt`,
  `cleanupRequestedAt`, `cleanupDeliveredAt`, and `cleanedAt` values were
  trusted as authoritative present/cleanup proof and advanced store state. After
  the fix, status projects these retained rows as `ambiguous`, and store
  transitions leave corrupted rows unchanged without success audit mutation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_PROOF_TIMESTAMP_ORDER_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API/store
  proof-chain hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates Agent publication timestamp order

- Source commit `e614acf977f1ae1319a5b18f40ff79135ec8baa9` makes ACME DNS-01 Agent-publication proof reject
  retained `observationPendingAt` values earlier than `agentAcknowledgedAt`.
- The expected-red focused regression showed out-of-order publication timestamps
  were trusted as authoritative observation proof, and the store advanced a
  corrupted pending row to `observed`. After the fix, status projects the proof
  as `ambiguous`, and the store leaves the retained pending row unchanged with
  no observation audit.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_AGENT_PUBLICATION_TIMESTAMP_ORDER_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API/store
  proof-chain hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained expiry deadline proof

- Source commit `ce0cba3d769b153f0bdc21a28ac48776fdb5592e` makes ACME DNS-01 status and store expiry
  handling require retained `expiresAt` proof to be canonical and later than
  `presentRequestedAt`.
- The expected-red focused regression showed a retained deadline-before-request
  row was converted to `expired`, exposed `expiresAt`, and returned an expired
  store row. After the fix, the same proof projects as `ambiguous`, suppresses
  the contradictory public deadline, leaves the retained intent unchanged, and
  avoids `acme_dns01.intent.expired` audit mutation.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_EXPIRY_DEADLINE_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API/store
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained lifecycle timestamp order

- Source commit `bff95c4ec3b5f6387e8132a1675ed78ca4e72159` makes ACME DNS-01
  status projection validate retained lifecycle timestamp order before reporting
  normal lifecycle progress.
- The expected-red focused regression showed a retained intent with
  `createdAt=2099-01-01T00:00:00Z` and an earlier `updatedAt` was converted to
  `expired` and exposed the impossible `createdAt` value. After the fix, this
  proof projects as `ambiguous`, suppresses contradictory lifecycle timestamps,
  and skips expiry mutation rather than writing `acme_dns01.intent.expired`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_LIFECYCLE_ORDER_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained lifecycle metadata

- Source commit `81c710f14695dd7280568790e96855e775531032` makes ACME DNS-01
  status projection validate retained `CreatedAt` and `UpdatedAt` lifecycle
  metadata before reporting normal lifecycle progress.
- The expected-red focused regression showed malformed retained lifecycle
  metadata projected normal `intent_recorded` progress, while expired retained
  intents with malformed lifecycle metadata were converted to expired lifecycle
  evidence. After the fix, malformed lifecycle metadata projects as
  `ambiguous`, and status polling skips expiry mutation when retained challenge
  identity, value fingerprint, owner, identity metadata, request-time proof, or
  lifecycle metadata is corrupt.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_LIFECYCLE_METADATA_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained request timestamp

- Source commit `c5cef7d7203d5464f38516911a654313189a6494` makes ACME DNS-01
  status projection validate retained `PresentRequestedAt` proof before
  reporting normal lifecycle progress.
- The expected-red focused regression showed malformed retained
  `PresentRequestedAt` projected normal `intent_recorded` progress, while an
  expired retained intent with malformed request-time proof was converted to
  expired lifecycle evidence. After the fix, malformed request-time proof
  projects as `ambiguous`, and status polling skips expiry mutation when
  retained challenge identity, value fingerprint, owner, identity metadata, or
  request-time proof is corrupt.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_REQUEST_TIMESTAMP_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained identity metadata

- Source commit `9c407b1cf7cf62556411b75bb81f6ed98521c43a` makes ACME DNS-01
  status projection validate retained requester, idempotency, certificate
  request, and correlation metadata before reporting normal lifecycle progress.
- The expected-red focused regression showed malformed retained requester,
  certificate request, idempotency, and correlation metadata projected normal
  `intent_recorded` progress, while an expired retained requester with a
  control character was converted to expired lifecycle evidence. After the fix,
  malformed visible identity metadata projects as `ambiguous`, and status
  polling skips expiry mutation when retained challenge identity, value
  fingerprint, owner, or identity metadata proof is corrupt.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_IDENTITY_METADATA_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained owner proof

- Source commit `9a28d27b067b0cd5d2ffe1fe67b643d590d3f40a` makes ACME DNS-01
  status projection validate retained intent owner proof before reporting
  normal lifecycle progress.
- The expected-red focused regression showed an expired retained `requested`
  intent with `Owner=manual_operator` was converted to `expired`, while a
  retained `requested` intent with the same malformed owner projected normal
  `intent_recorded` progress. After the fix, retained owners must match the
  canonical ACME automation owner; mismatches project as `ambiguous`, and
  status polling skips expiry mutation when retained challenge identity,
  value fingerprint or owner proof is corrupt.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_OWNER_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained value fingerprint

- Source commit `0fb6378e3d39c73ec04c1ed1ef407eb0b2e3ec91` makes ACME DNS-01
  status projection validate retained DNS-01 value fingerprint proof before
  reporting normal lifecycle progress.
- The expected-red focused regression showed an expired retained `requested`
  intent with `ValueFingerprint=not-a-sha256` returned HTTP 409 through the
  expiry mutation path, while a retained `requested` intent with the same
  malformed fingerprint projected normal `intent_recorded` progress. After the
  fix, malformed retained fingerprints project as `ambiguous`, suppress proof
  markers through the existing ambiguous path, and status polling skips expiry
  mutation when retained challenge identity or value fingerprint proof is
  corrupt.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_VALUE_FINGERPRINT_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status validates retained challenge identity

- Current worktree makes ACME DNS-01 status projection validate retained
  challenge identity before reporting normal lifecycle progress.
- The expected-red focused regression showed a retained `requested` intent with
  `_acme-challenge.app.other.corp.internal.` previously returned
  `intent_recorded` and exposed that out-of-zone challenge identity. After the
  fix, retained challenge FQDNs must be exact lowercase canonical `_acme-challenge`
  names under the intent zone; malformed or out-of-zone identities project as
  `ambiguous` and suppress challenge FQDN/record name fields.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_CHALLENGE_IDENTITY_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — DNS-01 status rejects invalid retained TTL proof

- Current worktree makes ACME DNS-01 status projection treat an out-of-range
  retained intent TTL as contradictory durable proof instead of returning
  normal pending Agent-publication status with a TTL outside the documented
  30-300 second DNS-01 range.
- The expected-red focused regression showed a retained `requested` intent with
  TTL `301` previously returned `intent_recorded` and exposed `TTL:301`. After
  the fix, the same retained row projects as `ambiguous`, proof markers remain
  masked through the existing ambiguous path, and the response uses the bounded
  default DNS-01 TTL.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_STATUS_TTL_PROOF_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0018 and HDNS-S005 remain In Progress: this is bounded Manager API
  status truth hardening only, not production DNS/VIP proof, production
  independent observer evidence, clean-target HDNS-T0398, external acceptance,
  UAT, release, or GA.

## 2026-07-28 — Forward recovery requires marker proof

- Current worktree makes marker-aware Agent writer forward recovery require the
  expected candidate authority marker before committing a newer generation by
  read-only observation.
- The expected-red regression showed `DurableFenceStore` previously accepted
  marker-aware forward recovery when no backend marker was present. After the
  fix, missing marker proof is rejected before backend read or mutation, while
  an exact candidate marker plus matching RRset/SOA readback still recovers;
  the zone-writer runtime forward-recovery test now sets up marker-bearing
  observed state and `make test-agent` passes.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ZONE_WRITER_FORWARD_RECOVERY_MARKER_PROOF_CURRENT_EVIDENCE.md`.
  HDNS-B0011 remains In Progress: this is bounded local writer-fence hardening
  only, not PowerDNS-native CAS leasing, split-brain-proof multi-host authority
  evidence, production observer/VIP proof, independent UAT, release, or GA.

## 2026-07-28 — Package-list placeholders fail closed

- Current worktree makes offline bundle metadata verification require and
  semantically validate `packages/package-list.rpm.txt`,
  `packages/package-list.deb.txt`, and the bundled package verifier copied
  from `scripts/airgap/verify-packages.sh`.
- After the fix, bundle metadata and the standalone
  `verify-artifact-versions.py package-lists` command reject stale package-list
  source metadata, overclaiming archive/list completeness, missing baseline
  package names, and invalid package entries. The bundled
  `scripts/airgap/verify-packages.sh` also checks the offline placeholder
  metadata.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_PACKAGE_LIST_PLACEHOLDER_SEMANTIC_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 remains In Progress: this is package-list placeholder validation
  hardening only, not a complete approved package mirror, package archive
  custody, clean-target offline import, release, or GA evidence.

## 2026-07-28 — License and package placeholders fail closed

- Current worktree makes offline bundle metadata verification semantically
  validate `licenses/LICENSES_SUMMARY.md`, `licenses/OSS_NOTICES.md`, and
  `packages/README.md` instead of only requiring their paths.
- After the fix, bundle metadata rejects stale source metadata and placeholders
  that claim legal, notice, source-offer, or package mirror completion; the same
  checks are available through `verify-artifact-versions.py
  license-placeholders` and `verify-artifact-versions.py package-placeholder`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_LICENSE_PACKAGE_PLACEHOLDER_SEMANTIC_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 remains In Progress: this is placeholder validation hardening
  only, not legal-complete SBOM/license evidence, full transitive dependency
  inventory, approved vulnerability scanning/triage, production signed bundle,
  clean-target offline import, release, or GA evidence.

## 2026-07-28 — SBOM placeholder semantics fail closed

- Current worktree makes offline bundle metadata verification semantically
  validate `sbom/sbom-placeholder.json` instead of only requiring its path.
- The expected-red regression first showed stale or overclaiming SBOM
  placeholder content was accepted. After the fix, bundle metadata rejects stale
  source metadata and placeholders that claim completion, and the same check is
  available through `verify-artifact-versions.py sbom-placeholder`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_SBOM_PLACEHOLDER_SEMANTIC_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 remains In Progress: this is placeholder validation hardening
  only, not legal-complete SBOM evidence, full transitive dependency inventory,
  production vulnerability scanning, signed production bundle, clean-target
  offline import, release, or GA evidence.

## 2026-07-28 — Vulnerability report verifier has standalone CLI

- Current worktree exposes the existing vulnerability-report placeholder
  semantic verifier through
  `scripts/airgap/verify-artifact-versions.py vulnerability-report`.
- The expected-red regression first showed the subcommand was missing. After
  the fix, the standalone CLI accepts a valid placeholder and rejects stale
  source-commit metadata; adjacent bundle metadata regressions still pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_VULNERABILITY_REPORT_CLI_CURRENT_EVIDENCE.md`.
  HDNS-B0007 remains In Progress: this is release-validator surface hardening
  only, not real vulnerability scanning, legal-complete SBOM/license evidence,
  signed production bundle, clean-target offline import, release, or GA
  evidence.

## 2026-07-28 — Dev offline bundle uses canonical compliance placeholders

- Current worktree aligns the developer offline bundle smoke path with the
  compliance artifact layout required by bundle verification: license summary,
  OSS notices, package placeholder, SBOM placeholder, advisory manifest, and
  vulnerability-report placeholder.
- The expected-red static regression first showed
  `create-dev-offline-bundle.sh` did not emit those canonical paths. After the
  fix, the focused regression, full version/artifact validator class, shell
  syntax check, and `make airgap-bundle-smoke` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_DEV_BUNDLE_COMPLIANCE_PLACEHOLDERS_CURRENT_EVIDENCE.md`.
  HDNS-B0007 remains In Progress: this is dev smoke bundle layout hardening
  only, not legal-complete SBOM/license evidence, production vulnerability
  scanning, signed GA bundle, clean-target offline import, release, or GA
  evidence.

## 2026-07-28 — Air-gap bundle requires compliance placeholder artifacts

- Current worktree hardens offline bundle verification by making license
  summaries, OSS notices, package mirror placeholder, SBOM placeholder, advisory
  manifest, and vulnerability-report placeholder required bundle artifacts.
- The expected-red validator test first showed a bundle without those
  compliance placeholders was accepted. After the fix, focused and full
  version/artifact validator tests pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_COMPLIANCE_PLACEHOLDER_ARTIFACT_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0007 remains In Progress: this is fail-closed placeholder-artifact
  validation only, not legal-complete SBOM/license evidence, production
  vulnerability scanning, signed GA bundle, clean-target offline import,
  release, or GA evidence.

## 2026-07-28 — Restore metadata rejects prefixed sensitive fields

- Current worktree hardens non-destructive restore rehearsal by treating
  prefixed audit and DNSSEC recovery metadata fields such as
  `previousApiToken` and `kskPrivateKey` as sensitive custody material instead
  of relying only on exact field-name matches.
- The focused restore metadata regression passes after the fix. The DNSSEC
  expected-red check first showed restore rehearsal incorrectly succeeded with
  a prefixed private-key field.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_METADATA_PREFIX_FIELD_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 remains In Progress: this is recovery-metadata preflight hardening
  only, not PostgreSQL WAL/PITR, destructive database replacement, isolated
  restore-target proof, post-restore reconciliation, production DR, release, or
  GA evidence.

## 2026-07-28 — Restore signing metadata rejects alternate private-key PEM labels

- Current worktree hardens non-destructive restore rehearsal by treating PEM
  private-key labels with algorithm or implementation qualifiers, such as
  `BEGIN RSA PRIVATE KEY`, as private signing-key custody material even when
  embedded under nominally public signing metadata fields.
- The expected-red focused test first showed restore rehearsal incorrectly
  succeeded with the alternate private-key marker. After the fix, the focused
  regression, full Dockerized backup package regression, and Dockerized
  Manager backup/restore/support API subset pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_SIGNING_METADATA_PEM_GUARD_CURRENT_EVIDENCE.md`.
  HDNS-B0014 remains In Progress: this is recovery-metadata preflight hardening
  only, not PostgreSQL WAL/PITR, destructive database replacement, isolated
  restore-target proof, post-restore reconciliation, production DR, release or
  GA evidence.

## 2026-07-21 — Zone-writer pending fence and exact recovery

- Added a writer-local durable fence state file for `hexdns-zone-writer`.
  The gateway now persists a per-zone pending fence before backend mutation,
  records committed success for idempotent result replay, and leaves ambiguous
  backend outcomes quarantined unless the same request can be recovered through
  exact PowerDNS read-back.
- Focused writer tests cover restart-persistent success replay, stale/conflict
  rejection, unresolved-fence exact recovery, and unresolved-fence quarantine
  without blind backend replay. The VM3 optional `zone-writer` profile now
  mounts separate socket and writer-only state volumes.
- B0011 remains In Progress. This is local writer fencing and exact read-back
  recovery only; there is still no renewable PowerDNS-enforced lease,
  cross-node promotion/epoch transition, independent observer, rollback-
  resistant state, or production UAT.

## 2026-07-21 — Explicit writer process packaging foundation

- Added `services/agent/cmd/hexdns-zone-writer` and
  `services/agent/Dockerfile.writer`. The process reads runtime-only
  PowerDNS/TLS credentials, requires HTTPS unless an explicit lab override is
  set, runs as non-root, handles SIGINT/SIGTERM, and removes only its own
  mode-bounded Unix socket.
- Added no-clobber listener tests and command configuration tests. The image
  and command are not wired into the Agent or on-prem Compose profile yet;
  durable fencing, credentials rotation, rollback and production UAT remain
  open.

## 2026-07-21 — PowerDNS backend behind the writer boundary

- Added `services/agent/internal/writer/powerdns_backend.go`. The backend is
  isolated behind the privileged writer interface, sends complete PowerDNS
  `REPLACE` RRsets, performs exact GET read-back, captures the observed SOA
  serial, and supports validated HTTPS CA/client-certificate configuration.
- Focused tests cover the HTTP API key/request shape, complete-RRset
  verification, SOA serial capture and HTTP/TLS configuration rejection.
- This is not yet a production gateway: the Agent does not instantiate it,
  durable idempotency/fencing and rollback are absent, and no service unit or
  on-prem deployment wiring has been added.

## 2026-07-21 — Writer socket server protocol foundation

- Added `services/agent/internal/writer/unix_socket_server.go` with a
  serialized Unix-socket server that validates signed-window requests before
  dispatch and exposes only a narrow backend interface. Backend errors are
  redacted to generic protocol/rejection responses.
- Added an end-to-end disposable socket test proving replace dispatch, read,
  exact RRset read-back verification and clean context cancellation.
- This still does not provide a PowerDNS backend, credential custody,
  authoritative serial allocation, service reload, independent observation or
  rollback. The server is not enabled by the Agent runtime.

## 2026-07-21 — Bounded Unix-socket writer transport client

- Added `services/agent/internal/writer/unix_socket.go` as the unprivileged
  Agent-side transport for a future local writer gateway. It validates the
  endpoint, rejects symlinks/non-sockets, applies context/deadline and response
  bounds, validates writer windows before send, and does not expose gateway
  error text or hold PowerDNS credentials.
- A disposable socket test covers replace/read framing and endpoint symlink
  rejection. This is transport plumbing only: no gateway server, PowerDNS
  mutation, SOA allocation, independent read-back, reload, lease, promotion or
  rollback is enabled.

## 2026-07-21 — Agent binds RRset payloads to the writer contract

- Added `services/agent/cmd/hexdns-agent/zone_writer.go`, a pure conversion
  boundary from complete desired-state RRsets to the existing node-local
  writer request. It requires exactly one matching signed fence per zone,
  binds generation/hash/window metadata, canonicalizes RRsets and carries no
  PowerDNS credential or network behavior.
- `verifyDesiredState` now validates that binding before returning the explicit
  no-gateway failure. A malformed or fence-mismatched payload cannot reach a
  future writer call, while the current renderer-only Agent still cannot
  acknowledge serving state.
- Focused Agent tests pass. The gateway process, PowerDNS mutation,
  independent read-back, lease/promotion, activation and rollback remain
  unimplemented.

## 2026-07-21 — Complete zone RRset transport remains fail-closed

- Added an opt-in `zoneRecordSets` desired-state projection spanning the
  Manager model, seed/PostgreSQL stores, migration 043, signed envelope and
  Agent enrollment types. Manager derives it only for managed internal zones
  when signed/expiring `auth-primary` delivery fences are required.
- The Agent deliberately rejects a non-empty RRset payload until the
  privileged local writer gateway exists. This is transport/persistence
  groundwork, not PowerDNS publication, and keeps the renderer-only path from
  reporting a DNS mutation it cannot execute or verify.
- Added configuration, migration, persistence-cloning and fail-closed Agent
  tests. Dockerized `make fmt-check`, `make test-manager`, and `make test-agent`
  pass. Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_DESIRED_STATE_RRSET_TRANSPORT_20260721_EVIDENCE.md`.
- HDNS-B0011/B0012 remain In Progress: the gateway, PowerDNS write/read-back,
  serial ownership, lease/promotion, independent observation, activation and
  rollback are still open.

## 2026-07-21 — Agent zone-writer contract foundation

- Added `services/agent/internal/writer/contract.go` and focused tests. The
  contract is a complete-RRset replacement boundary with deterministic
  canonicalization, duplicate/scope/value validation, bounded TTL and payload
  sizes, explicit delivery/idempotency identity, zone/recovery epochs, fencing
  token and an expiry window. Exact read-back is required before a caller can
  treat a replacement as converged.
- Added a disabled-by-default Agent `zoneWriterEnabled`/absolute local socket
  configuration guard. The Agent contract intentionally has no PowerDNS API key
  or database credential; a future privileged loopback/Unix-socket gateway must
  own that custody.
- Dockerized `make fmt-check` and `make test-agent` pass, including all Agent
  packages and the new writer/config tests. Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_ZONE_WRITER_CONTRACT_20260721_EVIDENCE.md`.
- This is a partial B0011/B0012 architecture slice. It does not claim that the
  desired-state payload, gateway process, PowerDNS write/read-back, renewable
  lease, promotion/epoch transition, independent observation, rollback, or
  production/GA acceptance is implemented.

## 2026-07-21 — Certificate ownership and BFF session boundary at 7efce05

- Commit `7efce05` adds `docs/operations/CERTIFICATE_LIFECYCLE.md` and links
  it from the identity runbook. The runbook distinguishes application/workload
  certificates (SecureCommKit/HexShield or approved site PKI), Agent identity
  certificates (the opt-in Manager/Agent renewal path), and Manager/BFF/DNS
  transport certificates (externally issued files with bounded reload support).
- It records the supported application rotation sequence: SecureCommKit or
  HexShield keeps the private key, calls HexDNS only for scoped DNS-01 TXT
  present/check/cleanup, installs the issued certificate at the application,
  and performs the application reload/overlap check. A DNS A/AAAA update is not
  certificate issuance or rotation.
- The same runbook records the current browser boundary: the BFF returns only
  an opaque HttpOnly/Secure/SameSite cookie and retains Manager/Keycloak tokens
  server-side. `npm run test:bff --prefix hexdns-console` passed `108/108`;
  `make docs-check tracker-check` passed documents `38/38`, tracker `545`
  rows, traceability `386/386`, and validator self-tests `141/141`.
- This is documentation and bounded contract evidence only. Production CA
  issuance, revocation, rollover, multi-replica reload, independent UAT, and
  clean-target `HDNS-T0398` remain open; no certificate lifecycle or DNS
  serving claim is promoted to production-ready.

## 2026-07-21 — API workflow rollback evidence truthfulness at b36b774

- Commit `9370cb7` corrected the API-mode workflow page: when Manager does not
  report a rollback execution plan, the console now displays an explicit
  informational boundary instead of a static snapshot/transfer/secondary
  procedure. The detailed five-step rollback content remains scoped to mock
  mode. `compliance-evidence-truth.spec.ts` rejects the unsupported claims.
- The authorized Dockerized frontend aggregate `t0395-a20b6aa8-82554` passed
  PostgreSQL BFF custody `16/16`, BFF/OIDC/TLS `108/108`, builds, scans, lint
  (`196` files, zero errors, `16` warnings), and browser/API/mock contracts
  `146/146` with zero skipped, flaky, or unexpected results. Exact source
  stability and cleanup passed; retained JSON SHA-256 is
  `75b3824f7b3dcb781c98a770c67c9edf33485c5584b667d54de7e0047e8ddd5b`.
- `make docs-check tracker-check` passed documents `38/38`, tracker `545`
  rows, traceability `386/386`, and validator self-tests `141/141`. This is
  bounded same-daemon ARM64 evidence; Manager/Agent rollback execution,
  asynchronous ACME outbox, Agent-only PowerDNS writing, independent UAT,
  clean-target `HDNS-T0398`, production PKI/failover, release provenance and
  GA remain open.
- At current committed source `bc53ee7`, Dockerized Manager and Agent Go
  suites passed; strict contract checks passed OpenAPI route parity `191/191`,
  version consistency `13/13`, and Compose rendering `11/11` with the known
  non-strict hardening baseline of `364` findings and zero validation errors.

## 2026-07-20 — Current B0038 password-reset principal QA at a3ecbef

- `make lab-password-reset-principal-qa` passed at current committed source
  `a3ecbefa850206d7c483335506224cc87215643f` in isolated project
  `hexdns_b0038_a3ecbefe_1784531345_38961` across all 41 migrations. A
  security-scoped API token was denied with `403` before target/body access;
  the original target login remained `200`, the attempted machine replacement
  login was `401`, deliberate human reset was `200`, original-after-reset was
  `401`, exact replacement login was `200`, and existing/parallel sessions
  were revoked with `401`.
- Persisted state was `users=1|tokens=1|denial_audits=1|reset_audits=1`,
  sensitive output exposure was false, and exact labeled cleanup passed.
  Retained JSON is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-a3ecbefe-1784531345-38961.json`
  with SHA-256
  `75fc8f49991825fab9b182d9132d784076ef350af4eb4254e1f3ff5592c35fb0` and
  source fingerprint
  `e459ac82197363220b6db6dd0e3a5d87ba0e05dc1e1ea39c44e607b3dbe52c45`.
- This refresh is same-daemon ARM64 evidence only. Independent
  security-administrator UAT, production recovery, clean-target `HDNS-T0398`,
  release provenance, and GA remain open. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/LOCAL_PASSWORD_RESET_PRINCIPAL_QA_CURRENT_A3ECBEF_EVIDENCE.md`.

## 2026-07-20 — Current frontend quality and CI at c1b00733

- Authorized `make frontend-quality-image && make frontend-quality-all` passed
  run `t0395-c1b00733-17086`: PostgreSQL BFF custody `16/16`, BFF/OIDC/TLS
  `108/108`, builds/scans, lint with zero errors, and browser/API/mock contracts
  `144/144` with zero skipped, flaky, or unexpected tests. Retained evidence
  SHA-256 is `d97eecb522794879b54a2da63c0d8aca2e81ec35bcf62997a6d6755fa0e166f0`.
- `make ci` passed validators `140/140`, OpenAPI `191/191`, Dockerized
  Manager/Agent, PowerDNS/Unbound/dnsdist, workflow, secure Agent, service
  health, HA DNS, scheduler `61/61` across `41` migrations, security phases,
  and exact cleanup. Retained scheduler evidence SHA-256 is
  `8f4f3f4706a4dda9b7fb5e27cf0f2fc7f2db12371c00bf3ba5cac223fa1898be`.
- Broad UAT was explicitly skipped; same-daemon ARM64, amd64 Unbound
  emulation, unavailable optional SBOM plugin, clean-target `HDNS-T0398`,
  independent egress/UAT, production PKI/failover, release provenance, and GA
  remain open. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_C1B00733_EVIDENCE.md`
  and `CI_CURRENT_C1B00733_EVIDENCE.md`.

## 2026-07-20 — ACME DNS-01 authorization scope normalization at de12d0e

- Commit `de12d0e` makes ACME DNS-01 authorization use the same canonical zone
  scope parser as capability projection and API-token creation. Legacy
  case/whitespace/no-dot spellings authorize the normalized zone; different,
  malformed, and wildcard scopes remain denied.
- Dockerized `make test-manager` and `make fmt-check` passed. The correction
  does not broaden the narrow `_acme-challenge` TXT boundary or change the
  SecureCommKit/HexShield certificate-ownership boundary.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_AUTHORIZATION_SCOPE_NORMALIZATION_DE12D0E_EVIDENCE.md`.
  The separated SecureCommKit/cert-manager lane, workload certificate
  lifecycle, independent UAT, production PKI, failover/PITR, release/GA and
  clean-target `HDNS-T0398` remain open.

## 2026-07-20 — ACME DNS-01 token-scope canonicalization at 1dc78c8

- Commit `1dc78c8` makes API-token creation use the same case-insensitive,
  canonical ACME DNS-01 zone-scope parser as the capabilities projection.
  Equivalent spellings are persisted once as `dns01:zone:<zone>.`; malformed
  and wildcard scopes remain rejected.
- Dockerized `make test-manager` and `make fmt-check` passed. The correction
  preserves Manager role authorization and the existing narrow ACME
  `_acme-challenge` TXT boundary.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_TOKEN_SCOPE_CANONICALIZATION_1DC78C_EVIDENCE.md`.
  The separated SecureCommKit/cert-manager lane, workload certificate
  lifecycle, independent UAT, production PKI, failover/PITR, release/GA and
  clean-target `HDNS-T0398` remain open.

## 2026-07-20 — Current frontend quality and CI at 1dc78c8

- Authorized `make frontend-quality-image && make frontend-quality-all` passed
  run `t0395-1dc78c85-99617`: BFF custody `16/16`, BFF/OIDC/TLS `108/108`,
  browser/API/mock `144/144`, zero lint errors, builds/scans and exact cleanup.
  Retained evidence SHA-256 is
  `debc4f9fa6ef8f7dcf17a5b4bf5f35938b8b2eb267665fac43f574eb2d3858e7`.
- `make ci` then passed validators, OpenAPI, Dockerized Manager/Agent, DNS,
  workflow, secure-Agent, service-health, HA DNS, scheduler `61/61` across 41
  migrations, security phases and exact cleanup. Retained scheduler evidence
  SHA-256 is
  `e660376f66b2c08f2fde53e3c5165b42cae1c0ebd4fea0d3d06f6054ac2f9502`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_1DC78C8_EVIDENCE.md`
  and `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_1DC78C8_EVIDENCE.md`.
  Broad UAT, clean-target `HDNS-T0398`, independent egress, production PKI and
  certificate lifecycle, failover/PITR, release provenance and GA remain open.

## 2026-07-20 — ACME DNS-01 capability-scope hardening at f8ff679

- Commit `f8ff679` canonicalizes the Manager ACME DNS-01 capability projection.
  Case/whitespace variants are normalized to `dns01:zone:<zone>.`, malformed
  and wildcard scopes are omitted, and duplicate canonical scopes are removed.
  Authorization and the narrow `_acme-challenge` TXT boundary are unchanged.
- Dockerized `make test-manager` and `make fmt-check` passed. The authorized
  frontend aggregate passed BFF custody `16/16`, BFF/OIDC/TLS `108/108`, and
  browser/API/mock contracts `144/144` with zero skipped, flaky, or unexpected
  tests. The current Docker-first `make ci` gate passed its static, Manager,
  Agent, DNS, workflow, HA, security, and scheduler QA phases (`61/61` across
  41 migrations) with exact cleanup.
- Current evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_SCOPE_CANONICALIZATION_F8FF679_EVIDENCE.md`.
  Same-daemon ARM64, broad UAT, production PKI/certificate lifecycle,
  independent DNS observation, failover/PITR, release/GA, and clean-target
  `HDNS-T0398` remain open.

## 2026-07-20 — Current Docker-first CI at 0bf0e84

- `make ci` passed at current source `0bf0e8438a969dc01d1ad7e57db2e0a6f468098f`
  with docs/tracker/traceability, validator `140/140`, OpenAPI `191/191`,
  version/Compose, Dockerized Manager and Agent suites, API fixtures,
  PowerDNS/Unbound/dnsdist, governed workflow, secure-Agent, service-health,
  HA DNS, scheduler QA `61/61` across 41 migrations, redaction, audit,
  compliance, identity, security hardening, and high-confidence secret scan
  all passing.
- Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-0bf0e843-1784523041-66263.json`
  with SHA-256
  `f394ca4f36b3d376a8748465202e26ba4a2f488fed1848ba336302ddcc89f1c0`.
  CI teardown reported zero labeled containers, volumes, and networks.
- Broad browser UAT was explicitly skipped; linux/amd64 Unbound emulation,
  optional SBOM-plugin availability, clean-target `HDNS-T0398`, independent
  egress/UAT, production PKI/failover, release provenance, and GA remain open.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_0BF0E84_EVIDENCE.md`.

## 2026-07-20 — Current frontend quality after role-matrix cold-start correction at 7fb0d5c

- The authorized `make frontend-quality-image` and `make frontend-quality-all`
  sequence passed at committed source
  `7fb0d5c16c2ca4f16b34473b7c4294b768b0a0b3`.
- PostgreSQL BFF custody passed `16/16`, BFF/OIDC/TLS passed `108/108`, and
  browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. Build, client/SSR, artifact/browser-secret scans, and lint
  passed (196 files, 0 errors, 16 warnings).
- The prior role-matrix cold hydration timeout was corrected by a bounded
  test-scoped hydration budget; the marker and authorization assertions remain
  fail-closed. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-7fb0d5c1-59704.json`
  with SHA-256
  `67c1d695431177ea32523cf1b0fc5f0a7c86e512c99f51788847b898d85de720`.
- Same-daemon ARM64 evidence only. Broad UAT, clean-target `HDNS-T0398`,
  independent egress/role UAT, production identity/PKI lifecycle,
  failover/PITR, release provenance, and GA remain open.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_7FB0D5C_EVIDENCE.md`.

## 2026-07-20 — Current Docker-first CI at f9a865f

- `make ci` passed at committed source
  `f9a865f22169fcb6b30a2d3ee8d155cdbe33930e`.
- Dockerized Manager and Agent suites, API fixtures, PowerDNS/Unbound/dnsdist,
  governed workflow, secure-Agent, service-health, HA DNS, scheduler QA
  `61/61` across `41` migrations, redaction, audit, compliance, identity,
  security hardening, and secret scan all passed. Validator and OpenAPI checks
  passed `140/140` and `191/191` respectively.
- Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-f9a865f2-1784520399-49168.json`
  with SHA-256
  `d8a47dcde55d9034b50636215fd0b680d31adaa7e19ea9724393436e37276f80`.
  CI teardown reported zero labeled containers, volumes, and networks.
- Broad browser UAT was explicitly skipped. Known ARM64-host Unbound
  emulation and optional SBOM-plugin warnings remain; clean-target
  `HDNS-T0398`, independent UAT/egress, production PKI/failover, release
  provenance, and GA remain open.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_F9A865F_EVIDENCE.md`.

## 2026-07-20 — Current Dockerized security gate at 140d594

- `make test-security` passed at committed source
  `140d5948535c1990b7cb0162b06b68e35f6854a5` across
  log redaction, security hardening, audit integrity, compliance, identity,
  and high-confidence secret scanning.
- The follow-up repository-supported `make lab-down` removed the shared lab
  containers and network; pre-existing named lab volumes were retained by
  design.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/SECURITY_GATE_CURRENT_140D594_EVIDENCE.md`.
  Production MFA/identity HA, trusted time, certificate/secret lifecycle,
  independent UAT, clean-target `HDNS-T0398`, release provenance, and GA remain
  open.

## 2026-07-20 — Current live Keycloak/BFF custody smoke at 9605423

- `make live-oidc-smoke` passed at committed source
  `9605423b24d92d1ff873f97a7a2b22f4ae59afad` as run
  `b0008-live-oidc-9605423b-36556`.
- Browser bearer headers, localStorage token entries, and sessionStorage token
  entries were all zero. The cookie was `__Host-hexdns_session` with
  `HttpOnly`, `Secure`, `SameSite=Strict`, and maximum age `121` seconds.
- Keycloak PKCE/discovery/JWKS, authentication assurance, refresh rotation,
  same-identity step-up, stale-action denial, Manager mTLS, encrypted
  PostgreSQL custody, logout cleanup, and exact fixture cleanup passed.
- Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-9605423b-36556.json`
  with SHA-256
  `b36563f726953c8de71472033b056c4fdb8d53075eea3265182c14c7b9be8089`.
  Production identity/certificate lifecycle, multi-replica continuity,
  independent UAT, clean-target `HDNS-T0398`, release provenance, and GA remain
  open.

## 2026-07-20 — Current Agent secure smoke at 3904356

- The supported `make lab-up`, `make lab-agent-secure-smoke`, and
  `make lab-down` sequence passed at committed source
  `3904356df2fa42ce527a497f00237608668a4bc5`.
- Agent enrollment, pinned signed desired-state verification, sanitized
  dead-letter/retry handling, node-authenticated lease renewal, desired-config
  verification, health-gated reporting, and run-owned container/network
  teardown passed. The known linux/amd64 Unbound emulation warning on the
  ARM64 daemon remains documented.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_SECURE_SMOKE_CURRENT_3904356_EVIDENCE.md`.
  Production mTLS/CA rollover, workload certificate lifecycle, PowerDNS writer
  fencing, independent observation, failover, clean-target `HDNS-T0398`,
  independent UAT, release, and GA remain open.

## 2026-07-20 — Current request-detail contract at 60cbccc

- `make lab-e2e-full-contract` passed at committed source
  `60cbccc450b6f6c0a198a3093bed3a7b57ea1006`: the isolated Dockerized
  frontend contract passed `144/144` with zero skipped, flaky, or unexpected
  tests, and PostgreSQL BFF custody passed `16/16`.
- The request-detail contract passed loading, sanitized terminal Manager API
  failure/retry, and successful-collection unknown-ID states. Non-loaded states
  exposed no approval/rejection/rollback controls and made zero decision calls.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/REQUEST_DETAIL_CURRENT_60CBCCC_EVIDENCE.md`.
  This remains same-daemon current-source evidence; independent live-role UAT,
  clean-target `HDNS-T0398`, production acceptance, release, and GA remain open.

## 2026-07-20 — Current-head zone change-set/provider-fence QA at 495617ce

- `make lab-zone-change-set-qa` passed at committed source
  `495617ce3457e8a6bb527051fa82992387777202` against fresh PostgreSQL.
- The run passed populated migrations `031` through `037` with legacy-033
  repair, one-winner/one-stale change-set concurrency, provider-fence ambiguity
  quarantine, exact-success read-only replay, exact-readback reconciliation
  release, monotonic node-bound delivery fences, stale metadata rejection,
  append-only change/provider/reconciliation ledgers, redacted audit, and exact
  zero-resource cleanup.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ZONE_CHANGE_SET_QA_CURRENT_495617CE_EVIDENCE.md`.
  This remains Manager/PostgreSQL and signed-delivery-foundation evidence;
  Agent-only PowerDNS writing, renewable PowerDNS writer fencing, independent
  observation, forward recovery, failover/PITR, production UAT, clean-target
  `HDNS-T0398`, release, and GA remain open.

## 2026-07-20 — Current-head live Keycloak/BFF custody smoke at 1309ce6

- `make live-oidc-smoke` passed at committed source
  `1309ce61324afd36f30f04680e768fee2c442530` as run
  `b0008-live-oidc-1309ce61-25452`.
- The run proved confidential Keycloak authorization-code/PKCE-S256,
  discovery/JWKS, authentication assurance, refresh rotation, same-identity
  step-up, logout/revocation, CA-validated Manager mTLS, encrypted PostgreSQL
  session custody, and least-privilege Manager relation denial.
- Browser bearer request headers, localStorage token entries, and
  sessionStorage token entries were all zero. The cookie was
  `__Host-hexdns_session` with `HttpOnly`, `Secure`, `SameSite=Strict`, and a
  maximum observed age of 121 seconds. Exact cleanup passed.
- Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-1309ce61-25452.json`
  with SHA-256
  `9795d6222b048b4682643ef8465fc8b069a01871028d89c62cf3964fa00bf328`.
  Same-daemon ARM64 evidence remains limited to the fixture; production IdP
  MFA/recovery, multi-replica continuity, certificate/CA lifecycle, broad UAT,
  clean-target `HDNS-T0398`, release provenance, and GA remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LIVE_KEYCLOAK_CURRENT_1309CE6_EVIDENCE.md`

## 2026-07-20 — Current-head frontend quality aggregate passed at c1f5187

- The authorized `make frontend-quality-image` and
  `make frontend-quality-all` commands passed at committed source
  `c1f5187ae11d351634b6f3fa2492163a6f92ec0d` as run
  `t0395-c1f5187a-22529`.
- PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS passed `108/108`; builds,
  artifact/browser-secret scans, and source stability passed; lint covered 196
  files with zero errors and 16 warnings; browser/API/mock contracts passed
  `144/144` with zero skipped, flaky, or unexpected tests.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-c1f5187a-22529.json`
  with SHA-256
  `051aba0df2ef97d4af56ea5983a0971bed5b22ffbd6c68adfad4be9900bd5e4c`.
  Exact isolated cleanup reported zero project/runner containers, networks,
  and volumes. This remains same-daemon ARM64 evidence; clean-target
  `HDNS-T0398`, broad UAT, production identity/PKI lifecycle, failover/PITR,
  release provenance, and GA remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_C1F5187_EVIDENCE.md`

## 2026-07-20 — Current-head Docker-first CI passed at 14324bd

- `make ci` passed at committed source
  `14324bd4f821d3c221a6a1a48e065144d910975b`. Documentation, tracker,
  traceability, `140/140` validators, OpenAPI `191/191`, version/Compose,
  Manager/Agent, DNS, governed workflow, secure-Agent, service-health, HA DNS,
  scheduler QA, redaction, audit, compliance, identity, and secret-scan gates
  all passed.
- Scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-14324bd4-1784516353-13472.json`
  with SHA-256
  `ff099c740622a1e7d1f89a4f2d2ea53522888d9ad951e18d94a1578dde186796`.
  The isolated CI project cleaned up to zero labeled containers, volumes, and
  networks.
- Broad browser UAT remained explicitly skipped. Known linux/amd64 Unbound
  emulation, the unavailable optional SBOM plugin, clean-target `HDNS-T0398`,
  independent egress/UAT, production PKI/failover, release provenance, and GA
  remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_14324BD_EVIDENCE.md`

## 2026-07-20 — Current-head API-token password-reset principal QA at ebecefa

- `make lab-password-reset-principal-qa` passed at committed source
  `ebecefa1615a4f80f57c2b487efd2c03d25fe0cf` in fresh PostgreSQL project
  `hexdns_b0038_ebecefa1_1784515342_7075` across 41 migrations.
- The machine credential was denied with `403` before body decoding and target
  lookup; its replacement password received `401`, while the original target
  login remained `200`. A deliberate human reset returned `200`, invalidated
  the original password, accepted the replacement only for the exact target,
  and revoked existing reset/parallel sessions.
- Persisted state was `users=1|tokens=1|denial_audits=1|reset_audits=1`; no
  password, bearer, hash, or other sensitive output was observed. Exact
  container/network/volume cleanup passed.
- Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-ebecefa1-1784515342-7075.json`
  with SHA-256
  `44744c55c863245b7321bb0f1f2ad437078cacbe4b094bae668be584509ef9d3`.
- This refresh confirms the existing B0038 source correction; it does not
  close independent security-administrator UAT, production recovery, clean
  ARM64 target `HDNS-T0398`, release provenance, or GA.

## 2026-07-20 — Current-head live Keycloak/BFF custody smoke at c4ce801

- `make live-oidc-smoke` passed at committed source
  `c4ce80165a0a667c9a63ab357a494e74fff927a1` as run
  `b0008-live-oidc-c4ce8016-4605`.
- The run proved confidential Keycloak authorization-code/PKCE-S256,
  discovery/JWKS, authentication assurance, refresh rotation, same-identity
  step-up, logout/revocation, CA-validated Manager mTLS, encrypted PostgreSQL
  session custody, and least-privilege Manager relation denial.
- Browser bearer request headers, localStorage token entries, and sessionStorage
  token entries were all zero. The browser cookie was
  `__Host-hexdns_session` with `HttpOnly`, `Secure`, `SameSite=Strict`, and a
  maximum observed age of 121 seconds.
- Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-c4ce8016-4605.json`
  with SHA-256
  `246a1bcb6e2619c520eec8ecde2ccb2b31008b25f07e0af06951f0e166c84d34`.
  Exact cleanup passed.

This is same-daemon ARM64 BFF/identity evidence. Production IdP MFA and
subject-linking/recovery, multi-replica identity continuity, provider outage and
key rotation, production PKI/certificate lifecycle, trusted time, independent
role UAT, clean-target `HDNS-T0398`, release provenance, and GA remain open.

## 2026-07-20 — Current-head frontend quality aggregate at c3e5bea

- The authorized `make frontend-quality-image` and `make frontend-quality-all`
  commands passed at committed source `c3e5bea3bfef6377d0163834144f0ed91fc47299`.
- The missing ARM64 PostgreSQL fixture was restored only from the retained
  local archive
  `.hexdns-airgap-work/frontend-quality-image-bundle-b72c9dc/images/postgres.tar`
  (archive SHA-256
  `ee9afc3e979cadb6dd61daff2050e57d15a269d7d460c2fff0a35d9c69421372`).
  The loaded `postgres:16-alpine` image was independently verified as
  `linux/arm64`, ID
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  before approval.
- Aggregate run `t0395-c3e5bea3-1688` passed PostgreSQL BFF custody 16/16,
  BFF/OIDC/TLS 108/108, client/SSR builds, artifact/browser-secret scans,
  lint across 196 files with zero errors and 16 warnings, and 144/144
  browser/API/mock contracts with zero skipped, flaky, or unexpected tests.
  Exact isolated cleanup reported zero project/runner containers, networks,
  and volumes; source remained unchanged.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-c3e5bea3-1688.json`
  with SHA-256
  `0becb1658a8aeb2fb0d9d065b21075dd2f73cc2d0e08c68f7ce94227adb0d1bd`.

This is same-daemon ARM64 contract evidence. Broad `make test-uat` remains
guarded, and clean-target `HDNS-T0398`, independent egress/role UAT,
production PKI/certificate lifecycle, failover/PITR, release provenance, and
GA remain open.

## 2026-07-20 — Current architecture/developer guide retained at 67d435d

- Added a current-source learning guide covering the repository map, console/BFF
  custody, Manager/Agent paths, Manager and PowerDNS database ownership,
  governed record-change flow, Unbound/dnsdist runtime, certificate ownership
  and rotation, trust boundaries, security classifications, production gaps,
  technology roadmap, code-reading order, safe exercises, glossary and open
  questions.
- The guide explicitly distinguishes the implemented Manager-to-PowerDNS
  compatibility/provider path from the target Agent-only hidden-primary writer;
  it does not claim workload certificate issuance or production PKI/CA rollover.
- `make docs-check`, `make tracker-check`, traceability, 140 validator tests and
  `git diff --check` passed before commit. The tracker remains at 545 rows with
  zero Ready tasks.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/HEXDNS_ARCHITECTURE_GUIDE_CURRENT_A708FFF.md`

## 2026-07-20 — Current-source Docker-first CI passed after scanner-safe correction at 2f3beb6

- `make ci` passed at source
  `2f3beb637f854871fa89377cc3ad9f6dd073eda8`. The gate passed
  documentation/tracker/traceability/OpenAPI/version/Compose checks, the
  validator suite `140/140`, Dockerized Manager and Agent tests, API fixtures,
  PowerDNS/Unbound/dnsdist paths, governed workflow, secure-Agent,
  service-health, HA DNS, scheduler QA `61/61` across 41 migrations,
  log-redaction, security-hardening, audit-integrity, compliance, identity,
  and the high-confidence secret scan.
- The scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-2f3beb63-1784497167-11700.json`
  with SHA-256
  `fdfc9665c158ff6d741c764f991549934e8f7c53c95262bee809d4f5a4ef5905`.
  The run reported source fingerprint
  `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387` and
  exact cleanup of zero containers, volumes, and networks.
- The preceding CI attempt exposed a source-scanner false positive caused by
  literal credential-shaped regex fragments in the smoke scripts. Commit
  `16aed0c` made those patterns scanner-safe without weakening runtime
  detection, and `2f3beb6` bound the corrected script hashes in execution
  state. The final current-source run passed `make secret-scan`.
- Broad browser UAT remains explicitly skipped by the repository gate. The
  shared ARM64 daemon still emits the linux/amd64 Unbound emulation warning;
  Compose hardening reports 364 baseline findings and the optional Docker SBOM
  CLI plugin is unavailable. Clean-target `HDNS-T0398`, independent egress,
  production PKI/failover, broad UAT, release provenance, and GA remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_2F3BEB6_EVIDENCE.md`

## 2026-07-20 — Current frontend quality aggregate passed at b772d9a

- `make frontend-quality-image` and `make frontend-quality-all` passed at
  source `b772d9ad68906d930920fba0468d9eeaf8390c1a` as run
  `t0395-b772d9ad-85213`.
- PostgreSQL BFF custody passed 16/16; BFF/OIDC/TLS passed 108/108; browser,
  API, and mock contracts passed 144/144 with zero skipped, flaky, or
  unexpected tests. Builds, artifact/browser-secret scans, source stability,
  and cleanup passed. Lint covered 196 files with zero errors and 16 warnings.
- This remains same-daemon linux/arm64 evidence. Clean-target `HDNS-T0398`,
  independent egress, broad UAT, production identity/PKI lifecycle,
  failover, release provenance, and GA remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_B772D9A_EVIDENCE.md`
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-b772d9ad-85213.json`

## 2026-07-20 — Support and observability redaction smokes corrected and passed at a8a896c

- The support-bundle and observability smokes were rejecting legitimate
  `hexdns_node_*` Prometheus metric names as if they were leaked credentials.
  Commit `a8a896c` narrows both checks to high-confidence credential-shaped
  values, private keys, bearer assignments, and secret assignments.
- `make observability-smoke` passed, including metrics, operations status and
  diagnostics, active alerts, and an acceptance run. `make support-bundle-smoke`
  passed sanitized archive creation, manifest redaction policy, archive
  existence, and secret inspection.
- `make lab-down` removed the lab containers and network while preserving the
  named lab data volumes. No archive was copied into the repository.
- This closes only the test false positive. Same-daemon ARM64 limitations,
  independent production redaction review, production PKI/certificate
  lifecycle, broad UAT, and clean-target `HDNS-T0398` remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/SUPPORT_OBSERVABILITY_CURRENT_A8A896C_EVIDENCE.md`

## 2026-07-20 — Current non-destructive DR/backup drill passed at 587ef57

- `make lab-dr-drill` passed backup creation, checksum/archive verification,
  sanitized archive inspection, restore-plan generation, and the default
  `RESTORE_DISABLED` execution guard.
- No restore execution, named-volume deletion, DNS serving change, or
  production data mutation was performed. Supported `make lab-down` removed
  lab containers and the network; four named `lab_*` data volumes were
  intentionally preserved by teardown.
- The lab emitted the known linux/amd64 Unbound emulation warning on ARM64.
  This is backup/restore planning evidence only; pgBackRest/WAL/PITR,
  encrypted production custody, destructive restore, failover, independent DR,
  clean-target ARM64 qualification, release, and GA remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/DR_DRILL_CURRENT_587EF57_EVIDENCE.md`
- `/tmp/hexdns-dr-backup.out` and `/tmp/hexdns-dr-restore.out` (transient run output)

## 2026-07-20 — Current Docker-first CI passed at c715a3c

- `make ci` passed documentation/tracker/traceability/OpenAPI/version/Compose
  checks, 140/140 validator tests, Dockerized Manager and Agent tests,
  PowerDNS/Unbound/dnsdist paths, governed workflow, secure-Agent,
  service-health, HA DNS, scheduler QA 61/61 across 41 migrations,
  log-redaction, audit-integrity, compliance, identity, security-hardening,
  and secret scanning.
- Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-c715a3c1-1784493351-65441.json`
  with SHA-256 `c2420d303bcd69cce842f0f93c93bbdda5699106a5e35734ca383d59c55d762c`.
- Exact isolated CI cleanup passed with zero labeled containers, volumes, and
  networks. Broad browser UAT was explicitly skipped by the repository gate;
  known linux/amd64 Unbound emulation, Compose hardening warnings, and the
  unavailable optional Docker SBOM CLI plugin remain recorded limitations.
- Clean-target `HDNS-T0398`, independent egress/UAT, production PKI/failover,
  release provenance, and GA remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_C715A3C_EVIDENCE.md`
- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-c715a3c1-1784493351-65441.json`

## 2026-07-20 — Current live Keycloak/BFF custody smoke passed at 65b8cd2

- `make live-oidc-smoke` passed as `b0008-live-oidc-65b8cd22-56594`.
- The run proved confidential Keycloak authorization-code/PKCE-S256,
  discovery/JWKS and authentication assurance, refresh rotation, same-identity
  step-up with deliberate retry, required Manager mTLS, encrypted PostgreSQL
  session custody, logout/revocation, retained-refresh rejection, zero browser
  bearer headers, zero localStorage/sessionStorage token material, and a
  Secure/HttpOnly/SameSite=Strict session cookie bounded to 121 seconds.
- Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-65b8cd22-56594.json`
  with SHA-256 `b7c1b38074d0c25c4f58b63ce14eff3a0c07d6f77164ef50f303d88c1df331dd`.
- This is same-daemon ARM64 fixture evidence. Production IdP MFA, certificate
  issuance/revocation and CA rollover, multi-replica/failover, trusted time,
  independent identity UAT, clean-target ARM64 qualification, release, and GA
  remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LIVE_KEYCLOAK_CURRENT_65B8CD2_EVIDENCE.md`
- `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-65b8cd22-56594.json`

## 2026-07-20 — Current frontend quality aggregate refreshed at 9c75a5a

- `make frontend-quality-image` initially failed closed because the approved
  local PostgreSQL fixture was absent. The fixture was restored from the
  retained local ARM64 bundle archive without network access, then the image
  approval/build and `make frontend-quality-all` passed.
- Run `t0395-9c75a5a1-51439` passed BFF PostgreSQL custody 16/16, BFF/OIDC/TLS
  108/108, browser/API/mock 144/144 with zero skipped/flaky/unexpected tests,
  builds, scans, lint (196 files, 0 errors, 16 warnings), and exact cleanup.
- Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-9c75a5a1-51439.json`
  with SHA-256 `a0c448a151b3c56fca1ae13b505557e18ca7f30d95dc9774d1f34ecefedf55a6`.
  This remains same-daemon ARM64 evidence; clean-target `HDNS-T0398`, broad
  UAT, independent egress, production PKI/failover, release provenance, and
  GA remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_9C75A5A_EVIDENCE.md`
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-9c75a5a1-51439.json`

## 2026-07-20 — ARM64 frontend image bundle prepared and verified

- The existing retained bundle was preserved. A new source-bound bundle was
  exported to `.hexdns-airgap-work/frontend-quality-image-bundle-b72c9dc` and
  verified with manifest SHA-256
  `683a747ea3e756bab7762d0e3d0f588164eb8c7d9a1e8e83a495754e902cf14d`.
- The manifest contains all five required `linux/arm64` image roles and binds
  to source `902d3177df4f58dfcb4bb62d5eb7a25b61995d50`.
- This is unsigned local artifact preparation only. Clean-target import,
  independent egress attestation, and `HDNS-T0398` qualification remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_BUNDLE_B72C9DC_EVIDENCE.md`
- `.hexdns-airgap-work/frontend-quality-image-bundle-b72c9dc/manifest.json`

## 2026-07-20 — Current-head frontend quality aggregate

- `make frontend-quality-image` and `make frontend-quality-all` passed at
  source `b72c9dc83b0de28cf22a69377dac54902a5442df` as run
  `t0395-b72c9dc8-34859`.
- Fresh PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS passed `108/108`;
  browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. Client/SSR builds, browser artifact/secret scans, lint,
  source stability, and exact cleanup passed.
- The run used the shared `linux/arm64` Docker daemon. It does not close clean-
  target `HDNS-T0398`, independent egress, broad browser UAT, production
  identity/PKI lifecycle, failover, release, or GA acceptance.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_B72C9DC_EVIDENCE.md`
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-b72c9dc8-34859.json`

## 2026-07-20 — Current-head Docker-first CI

- `make ci` passed at commit
  `20b18666dcf9d56a0352e9a63989b3a61519a821`.
- Static planning/contract checks passed; validator suite was `140/140`.
  Dockerized Manager/Agent tests, API fixtures, PowerDNS/Unbound/dnsdist,
  workflow, secure-Agent, service-health, HA DNS, audit, compliance, identity,
  and secret scans passed. Scheduler QA passed `61/61` across `41` migrations.
- CI teardown verified zero labeled containers, volumes, and networks.
- Broad browser UAT was skipped by the repository's explicit gate. The shared
  ARM64 run retains the known linux/amd64 Unbound emulation warning and does not
  close clean-target `HDNS-T0398`, independent UAT, production PKI/failover,
  release, or GA acceptance.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_20B1866_EVIDENCE.md`
- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-20b18666-1784490208-23489.json`

## 2026-07-20 — Current-source B0038 password-reset principal QA

- `make lab-password-reset-principal-qa` passed at source
  `077ddf8bc800252b03ad993f2308cb02281e4059` in fresh PostgreSQL project
  `hexdns_b0038_077ddf8b_1784488937_8739` across 41 migrations.
- Machine reset was denied (`403`); the original password remained valid;
  machine replacement login was denied (`401`); deliberate human reset and
  replacement login passed (`200`); existing and parallel sessions were
  revoked (`401`); state and audit counts were `1|1|1|1`; sensitive output was
  absent; exact cleanup passed.
- This is current-source same-daemon security QA, not independent role UAT,
  production recovery, clean-target `HDNS-T0398`, or release/GA evidence.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/LOCAL_PASSWORD_RESET_PRINCIPAL_QA_077DDF8_EVIDENCE.md`
- `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-077ddf8b-1784488937-8739.json`

## 2026-07-20 — Canonical tracker ID whitespace corrected

- Removed accidental leading whitespace from the canonical IDs `HDNS-B0008`
  and `HDNS-B0013`; no status, dependency, acceptance criterion, or runtime
  behavior changed.
- `make tracker-check` passed with `545` rows, `0` Ready rows, traceability
  `386/386`, and the validator suite `140/140`.

Evidence:

- `docs/planning/HEXDNS_DELIVERY_TRACKER.csv`
- `make tracker-check`

## 2026-07-20 — Current-head frontend quality aggregate refreshed at ea1dcc5

- `make frontend-quality-all` passed at exact HEAD
  `ea1dcc5c42d13b7b781358a5a0987a3f0a851705` as run
  `t0395-ea1dcc5c-96681`.
- Fresh PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS passed `108/108`;
  browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. Builds, scans, lint, source stability, and exact cleanup
  also passed.
- `make test-uat` was run at this exact HEAD and exited `2` with the explicit
  repository message that broad Dockerized browser UAT remains unfinished.
  The bounded contract is retained as contract evidence, not broad UAT.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_EA1DCC5_EVIDENCE.md`
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-ea1dcc5c-96681.json`
- `Makefile:112-114`

## 2026-07-20 — Broad browser UAT gate rechecked at current HEAD

- `make test-uat` was rerun at current HEAD
  `ae3c0c26e58bf4b30f9d0980411b901789b60f30` and exited `2` with the
  repository's explicit blocked message that broad Dockerized browser UAT
  remains unfinished.
- The bounded `make frontend-quality-contract` and aggregate evidence remain
  valid contract evidence; neither is relabeled as broad UAT.

Evidence:

- `Makefile:112-114`
- `docs/planning/CODEX_EXECUTION_STATE.yaml`

## 2026-07-20 — Current-source frontend quality aggregate at 462f86d

- `make frontend-quality-all` passed at source
  `462f86d706ef4c34342a971c0432ba3b8c45df80` as run
  `t0395-462f86d7-86709`.
- Fresh PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS passed `108/108`;
  browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. Builds, scans, lint, source stability, and exact cleanup
  also passed.
- This current-source refresh verifies the browser bearer-free BFF boundary,
  including the opaque-session browser cases. It remains same-daemon ARM64
  evidence and does not close clean-target `HDNS-T0398`, broad UAT,
  independent egress, production PKI/failover, release, or GA acceptance.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_462F86D_EVIDENCE.md`
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-462f86d7-86709.json`

## 2026-07-20 — Broad browser UAT remains explicitly blocked at current HEAD

- `make test-uat` was run at current HEAD `d36a067bdc47faf9ca6ad426f96e566ff1df50a3`
  and exited `2` with the repository's explicit blocked message that broad
  Dockerized browser UAT remains unfinished.
- The bounded `make frontend-quality-contract` path remains the supported
  contract evidence; this gate is not bypassed or relabeled as UAT.

Evidence:

- `Makefile:112-114`
- `docs/planning/CODEX_EXECUTION_STATE.yaml`

## 2026-07-20 — Current-source Docker-first CI aggregate at 2082848

- The canonical `make ci` command passed at committed source
  `20828482746c54c1a3594d7dcbc3ef14ef4c1e27`.
- Static documentation/tracker/traceability/OpenAPI/version/Compose checks,
  validator suite `140/140`, Dockerized Manager and Agent tests, API
  fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure-Agent,
  service-health, HA DNS, scheduler QA `61/61` across `41` migrations,
  security smokes, and high-confidence secret scanning passed.
- The isolated CI project was torn down with zero containers, volumes, or
  networks. Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-20828482-1784485717-67456.json`
  (SHA-256
  `28dc331172e3857de817a694449087162da49ae1de7dfc6385bbdc22336a3c05`).
- `make ci` explicitly skipped broad browser UAT because the repository
  `test-uat` target remains a deliberate blocked gate. This is same-daemon
  Linux ARM64 evidence and does not close clean-target `HDNS-T0398`,
  independent egress, production PKI/failover, release, or GA acceptance.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_2082848_EVIDENCE.md`
- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-20828482-1784485717-67456.json`

## 2026-07-19 — Current-source frontend quality aggregate at 63c0236

- The full approved `make frontend-quality-all` aggregate passed at source
  `63c0236532dfb1472c627ccacbc0a50879e82722` as run
  `t0395-63c02365-58471`.
- Fresh PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS passed `108/108`;
  browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. Builds, scans, lint, source stability, and exact cleanup
  also passed.
- This refresh confirms the server-side token custody and browser bearer-free
  contract at the current source. It is same-daemon ARM64 evidence only and
  does not close clean-target T0398, broad UAT, production PKI, failover,
  release, or GA acceptance.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_63C0236_EVIDENCE.md`
- `.hexdns-airgap-work/frontend-quality-evidence/t0395-63c02365-58471.json`

## 2026-07-19 — Confirm the broad UAT gate remains explicit

- `make test-uat` was run at the current documentation-only checkpoint and
  exited `2` with the repository's deliberate message that broad Dockerized
  browser UAT remains unfinished.
- The bounded `make frontend-quality-contract` result remains the supported
  contract evidence; this gate is not bypassed or relabeled as UAT.

Evidence:

- `Makefile:112-114`
- `docs/planning/CODEX_EXECUTION_STATE.yaml`

## 2026-07-19 — Synchronize the execution-state frontend evidence pointer

- Corrected the top-level execution-state pointer that still named the
  superseded `6f7f88` frontend run. It now points to the current supporting
  `t0395-797569dc-22192` evidence already recorded below and in the canonical
  sprint-09 evidence file.
- This is documentation-only synchronization. It changes no runtime behavior,
  tracker status, qualification boundary, or production-readiness claim.

Evidence:

- `docs/planning/CODEX_EXECUTION_STATE.yaml`
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_797569D_EVIDENCE.md`

## 2026-07-19 — Current-source Docker-first CI aggregate

- The canonical `make ci` command passed at committed source `1c751e7`. Static
  documentation/tracker/traceability/OpenAPI/version/Compose validation passed,
  the validator suite passed `140/140`, and Dockerized Manager and Agent Go
  tests passed.
- API fixtures, PowerDNS, Unbound, dnsdist, governed workflow, secure-Agent,
  service-health, HA DNS, and scheduler QA passed. Scheduler QA was `61/61`
  across `41` migrations, including database CAS races, timeout and PostgreSQL
  failure recovery, durable scheduling, lease recovery, and workflow-outbox
  startup recovery.
- Log-redaction, security-hardening, audit-integrity, compliance, identity,
  and high-confidence secret scanning passed. The isolated CI project was
  removed with zero containers, volumes, or networks, and the candidate source
  fingerprint remained stable.
- Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1c751e7c-1784482942-33370.json`
  (SHA-256
  `65530d0eae9d11ddb9e1169a734982829135105f4e7d364d04508ff1a563b4af`).
- The `make ci` wrapper explicitly skipped broad browser UAT because the
  repository's `test-uat` target remains a deliberate blocked gate. This run
  is same-daemon ARM64 evidence and does not close clean-target `HDNS-T0398`,
  independent egress attestation, broad UAT, production PKI/failover, release,
  or GA acceptance. The known AMD64 Unbound emulation warning remains.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_1C751E7_EVIDENCE.md`

## 2026-07-19 — Current-source frontend quality aggregate after cold-route correction

- The first committed-source `make frontend-quality-all` attempt correctly
  exposed one bounded cold `/secure-dns` page-health timeout: the assertion
  passed on retry, but the aggregate failed closed on the flaky result. Commit
  `dc47248` gives the guarded topology/DNSSEC/secure-DNS mutation contract an
  explicit 120-second total budget for the first ARM64 Vite transform; route
  health, heading, hydration, mutation, and secret assertions are unchanged.
- After rebuilding the exact approved source-bound images, the final
  `make frontend-quality-image && make frontend-quality-all` passed BFF
  PostgreSQL custody `16/16`, BFF/OIDC/TLS `108/108`, and browser/API/mock
  contracts `144/144` with zero skipped, flaky, or unexpected results. Client
  and SSR builds, artifact/browser-secret scans, lint (196 files, zero errors,
  16 warnings), source stability, version parity, and exact cleanup passed.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-797569dc-22192.json`
  (SHA-256
  `070c268387860e52005063fe9fd41c5dab74e96aefc5e74443ba47f3b8c9ed60`), with
  source `797569dc819e516eecf8f5f060ee23bcb29d6792`, source fingerprint
  `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387`, and
  quality image `sha256:8671b155f9aca46ffe41a495a63a81f992d51e412c610c4d141db08f6ed15059`.
- This is same-daemon ARM64 evidence. It does not close clean-target
  qualification `HDNS-T0398`, independent egress-denial evidence, independent
  QA/UAT, production identity/PKI lifecycle, multi-replica/failover, or
  release/GA acceptance.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_797569D_EVIDENCE.md`

## 2026-07-19 — Align the packaged Agent image with the production profile

- Follow-up commit `0263e53f8a68d5e47d9d77b9ef19c50f819e257f` sets
  `HEXDNS_AGENT_RUNTIME_PROFILE=production` in `services/agent/Dockerfile`.
  The packaged image therefore cannot silently fall back to the lab profile;
  it still fails closed until the operator-provisioned mTLS and signing
  material is present.
- The on-prem signed-state static contract, Dockerized Agent tests,
  formatting, vet/lint, and diff hygiene passed. The full regression evidence
  immediately preceding this image-only default change remains valid for
  runtime source `ec9bfa9` and is retained in the production-profile evidence
  record. No live certificate issuance, mTLS reconnect, or production
  acceptance claim is made.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PRODUCTION_RUNTIME_PROFILE_EC9BFA9_EVIDENCE.md`

## 2026-07-19 — Add an explicit Agent production runtime profile

- Commit `ec9bfa9ecf360380ec44ee4b3a7e531f5c529f6f` adds
  `HEXDNS_AGENT_RUNTIME_PROFILE` with `lab` as the compatibility default and
  `production` as a fail-closed profile. Production requires an HTTPS Manager
  URL, `authMode=mtls`, `requireMTLS=true`, desired-state signature
  verification, expiry enforcement, and `allowInsecureHTTP=false`; unknown
  profiles are rejected. Diagnostics report the selected profile without
  exposing secrets.
- The VM3 on-prem Compose profile and `.env.example` select `production`.
  Lab compatibility fixtures remain unchanged and do not inherit this profile.
  The operator-provisioned public verification key is still required by the
  existing trust-anchor guards; no key auto-generation or live mTLS claim was
  introduced.
- Expected-red Dockerized configuration coverage failed before the profile
  implementation and passed afterward. Dockerized `make test-agent`,
  `make fmt-check`, `make lint`, the on-prem signed-state static contract,
  Compose rendering, and diff hygiene passed.
- After `make lab-up`, the clean Docker regression passed Manager/Agent
  packages, API fixtures, PowerDNS/Unbound/dnsdist, provider read-back,
  governed workflow, secure-Agent, service-health, HA DNS, and scheduler QA
  `61/61` across `41` migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-ec9bfa9e-1784478928-8896.json`
  (SHA-256
  `704476b7ad3e32c73ead6dff9aa509cb4f098613d4f5a1cd78aa76d9aa5ab811`), with
  `sourceUnchanged=true`, `dirtyState=false`, and zero resources after
  teardown. The known pinned linux/amd64 Unbound emulation warning remains on
  the ARM64 host.
- This closes only the explicit startup-policy gap. Live production mTLS,
  certificate issuance/renewal/revocation/CA rollover, reconnect-before-
  retirement, PowerDNS writer fencing, independent observation, UAT, GA, and
  clean-target ARM64 qualification `HDNS-T0398` remain open. Workload
  certificate lifecycle remains SecureCommKit/HexShield/site-PKI scope.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PRODUCTION_RUNTIME_PROFILE_EC9BFA9_EVIDENCE.md`

## 2026-07-19 — Make lease-window regression evidence portable and rerun full regression

- Commits `7d9917326f419d954505b3228ee5d7461758c6b4` and
  `4ffdf2566da71c71f826f06884319e2e531a7ee5` normalize Go RFC3339 fractional
  seconds before the Python lease comparisons in the service-health and
  secure-Agent smoke harnesses. The assertions still require the authoritative
  five-minute window and an advancing renewal; this fixes a test-harness
  portability defect rather than changing runtime behavior.
- The clean runtime-source regression then passed Manager/Agent packages, API
  fixtures, PowerDNS/Unbound/dnsdist, Manager provider read-back, governed
  workflow, secure-Agent delivery, service-health restart/idempotency, HA DNS,
  and scheduler QA `61/61` across 41 migrations. Retained scheduler evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-4ffdf256-1784477717-97982.json`
  (SHA-256 `f7a7812cc888265bbe8d11419e7c8fa2f1b91d76571ce06e9395ca41072dd574`).
  The retained JSON reports zero failed scenarios, source stability, and zero
  containers/networks/volumes after teardown; it also records `dirtyState=true`
  because only these documentation files were pending while the run executed.
- The known pinned linux/amd64 Unbound emulation warning on the ARM64 host is
  unchanged. This evidence does not close production mTLS/reconnect, CA
  rollover, workload certificate lifecycle, PowerDNS writer fencing,
  independent DNS observation, failover/PITR, broad UAT, or `HDNS-T0398`.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_DESIRED_STATE_TRUST_ANCHOR_RUNTIME_C45883F_EVIDENCE.md`

## 2026-07-19 — Revalidate the Agent signing trust anchor at delivery time

- Commit `c45883f02f3fdd193eebd5ecd749a37ca7aaf104` extends the prior startup
  trust-key guard into every desired-state signature verification. The Agent
  now rejects a missing, unreadable, symlinked, non-regular, empty, or larger
  than 16 KiB configured Ed25519 public-key file before reading it.
- Expected-red Docker coverage failed before the implementation because a
  runtime symlink replacement was accepted, then passed after the guard.
  Dockerized `make test-agent`, `make fmt-check`, and `make lint` passed. The
  corrected lab sequence (`make lab-up`, then `make lab-agent-secure-smoke`,
  then `make lab-down`) passed signed delivery and health-gated reporting with
  exact teardown.
- This closes only a bounded B0013 trust-anchor revalidation gap. Production
  mTLS/reconnect, CA rollover, workload certificate lifecycle, PowerDNS writer
  fencing, independent DNS observation, and `HDNS-T0398` remain open.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_DESIRED_STATE_TRUST_ANCHOR_RUNTIME_C45883F_EVIDENCE.md`

## 2026-07-19 — Fail closed when the Agent trust anchor is unusable

- Commit `e84a4ae250d0796f2bcc3509018c284db2e665fa` makes the configured
  desired-state Ed25519 public key a startup invariant whenever signature
  verification is enabled. Missing, unreadable, symlinked, malformed, empty,
  oversized, or non-Ed25519 files are rejected before the Agent reports a
  usable configuration; error text does not disclose the path.
- Expected-red configuration coverage failed against the former behavior and
  passed after the guard. Dockerized `make test-agent`, `make fmt-check`, and
  the corrected lab sequence (`make lab-up`, then `make lab-agent-secure-smoke`,
  then `make lab-down`) passed. The secure smoke proved enrollment, pinned signed
  desired-state verification, node-authenticated lease renewal, and
  health-gated reporting with exact teardown. `make lint` passed for the same
  source contents.
- This is a bounded Agent trust-anchor hardening slice. It does not close live
  Manager mTLS/reconnect, CA rollover, workload/application certificate
  lifecycle, PowerDNS writer fencing, independent observation, or the clean
  target ARM64 blocker `HDNS-T0398`.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_DESIRED_STATE_TRUST_ANCHOR_STARTUP_E84A4AE_EVIDENCE.md`

## 2026-07-19 — Re-run frontend quality at the current committed source

- Dockerized `make frontend-quality-image && make frontend-quality-all` passed
  at commit `cc63198`. Fresh PostgreSQL BFF custody passed `16/16`, BFF/OIDC/TLS
  passed `108/108`, and browser/API/mock contracts passed `144/144` with zero
  skipped, flaky, or unexpected tests.
- Client and SSR builds, artifact/browser-secret scans, source stability, and
  exact cleanup passed. Lint covered 196 files with zero errors and 16 warnings.
  The run used the pinned `linux/arm64` Manager, PostgreSQL, quality, Bun, and
  Playwright image identities retained in the JSON evidence.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-cc63198f-66289.json`
  with SHA-256
  `eaf0e18e5c492ac465276271223ea63fcf759168a81aae979b3217e9149f67cc`.
- This confirms the current browser boundary but remains same-daemon evidence;
  it does not close clean-target `HDNS-T0398`, independent egress, provider
  MFA/identity operations, multi-replica/failover, or production certificate
  lifecycle acceptance.

Evidence:

- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_CC63198_EVIDENCE.md`

## 2026-07-19 — Revalidate live Keycloak BFF custody at current source

- Current committed source `1a80517` passed `make live-oidc-smoke` after the
  explicitly pinned Keycloak image was acquired. Run
  `b0008-live-oidc-1a805177-48414` passed confidential authorization-code /
  PKCE-S256, discovery/JWKS, authentication assurance, refresh rotation,
  same-identity action step-up, deliberate retry, logout/revocation, retained-
  refresh rejection, Manager mTLS, encrypted PostgreSQL custody, and exact
  cleanup.
- Browser assertions were bearer request headers `0`, localStorage `0`,
  sessionStorage `0`, and a `__Host-hexdns_session` cookie with HttpOnly,
  Secure, SameSite=Strict and a 121-second upper-bound lifetime. The Manager
  relation remained inaccessible to the BFF database role.
- Retained evidence SHA-256 is
  `6227d68be2d732b2efc49f0bfb25b2915459fbe7733739efe043d33faf5b5e10`.
  This strengthens current-source BFF evidence but does not close production
  provider MFA, independent UAT, multi-replica/failover, trusted-time,
  production certificate lifecycle, or `HDNS-T0398` clean-target qualification.
- Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LIVE_KEYCLOAK_CURRENT_SOURCE_1A80517_EVIDENCE.md`.

## 2026-07-19 — Re-run Manager, Agent, and security gates at current source

- Dockerized `make test-manager`, `make test-agent`, and `make test-security`
  passed. Manager and Agent Go package suites were green; security passed
  log-redaction, isolated hardening, audit-integrity, compliance, identity,
  and high-confidence secret-scan phases.
- The security lab resources were removed with `make lab-down`; no DNS state
  or tracked product files were changed by these checks.
- This is current-source same-daemon evidence only. It does not convert the
  remaining production PKI, independent UAT, failover/DR, or `HDNS-T0398`
  requirements into Done status.

## 2026-07-19 — Re-run the full lab regression at current source

- After the live-identity and package/security gates, Dockerized
  `make lab-up`, `make test-regression`, and `make lab-down` passed the
  Manager/Agent suites, API fixtures, PowerDNS/Unbound/dnsdist paths, provider
  read-back, governed workflow, secure-Agent, service-health, HA DNS, and the
  durable workflow scheduler QA lane.
- Scheduler QA passed `61/61` scenarios across `41` migrations, including
  strict request-body and byte-level negatives, authentication/RBAC and
  idempotency precedence, due-query/conflict handling, PostgreSQL CAS races,
  timeout and in-flight recovery, durable automatic scheduling, expired-lease
  recovery, migration backfill, and workflow-outbox startup recovery.
- Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1a805177-1784472723-57186.json`
  with SHA-256
  `84bae1e31c433822019966aec1aad69d7342ac5a201b17b5c0e9f19ce18ae0ac`.
  Manager, PostgreSQL, and QA-client image digests are retained in that JSON;
  the source fingerprint is
  `3f2e32814ca98505cc67fb79bb1860ab152fb0b8a92a862d47061189685123a3`.
- Exact teardown left zero containers, volumes, and networks for the isolated
  scheduler project and `make lab-down` removed the shared lab resources. The
  known pinned `linux/amd64` Unbound image emitted host ARM64 emulation
  warnings; this remains same-daemon evidence and does not clear clean-target
  qualification `HDNS-T0398`.
- The run remains bounded lab/mock-provider evidence. It does not prove
  production PKI or identity lifecycle, Agent-only PowerDNS writer fencing,
  independent DNS observation, failover/PITR, broad UAT, or release/GA
  acceptance.

Evidence:

- `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1a805177-1784472723-57186.json`
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_LIVE_KEYCLOAK_CURRENT_SOURCE_1A80517_EVIDENCE.md`

## 2026-07-19 — Block browser bearer-header forwarding at the shared API client

- Commit `60610c5` adds a fail-closed browser boundary in
  `hexdns-console/src/lib/api/client.ts`: `apiRequest()` removes any caller-
  supplied `Authorization` header before sending a same-origin BFF request.
  This prevents application code from reintroducing bearer-token forwarding;
  API mode continues to use only the opaque BFF session cookie.
- Focused `bun test src/lib/api/client.test.ts` passed 17/17, including the
  new browser `Bearer`-header regression. The committed-source Docker quality
  run `t0395-60610c5-42188` passed PostgreSQL BFF custody 16/16, BFF/OIDC/TLS
  108/108, browser/API/mock contracts 144/144, builds/scans, lint (196 files,
  0 errors, 16 warnings), source stability, and exact cleanup. Evidence
  SHA-256 is `067c079624f0f4d0f212730fade3ae071af4e0a1168c584d97f3357277285619`.
- This is a bounded browser-client hardening slice. It does not close
  production IdP/MFA acceptance, independent UAT, multi-replica/failover
  evidence, workload certificate lifecycle, or the clean-target ARM64 blocker
  `HDNS-T0398`.
- Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BROWSER_AUTHORIZATION_HEADER_GUARD_60610C5_EVIDENCE.md`.

## 2026-07-19 — Clarify application versus HexDNS transport certificate rotation

- The operator runbook now separates five certificate purposes: application/workload
  certificates remain owned by the approved site CA, SecureCommKit, or HexShield;
  the BFF browser-facing pair and BFF-to-Manager client bundle are deployed under
  `HEXDNS_CONSOLE_TLS_DIR`; the Manager server certificate and client-CA trust pool
  are deployed under `HEXDNS_MANAGER_TLS_DIR`; and Agent node identity renewal is
  a separate opt-in Manager/Agent path.
- The runbook records the supported `admin-console`/`manager-api` `SIGHUP` reload
  command and explicitly states that HexDNS DNS-01 only publishes temporary
  `_acme-challenge` TXT proof. It never stores or rotates the application private
  key or certificate.
- This is an operations/documentation clarification at the current source. It does
  not claim production CA issuance, revocation, CA rollover, trusted time, rolling
  multi-replica acceptance, or independent UAT.
- Evidence: `docs/operations/IDENTITY_INTEGRATION.md`,
  `deploy/onprem/docker-compose.vm1-management.yml`,
  `deploy/onprem/images/console-server.mjs`,
  `services/manager-api/cmd/hexdns-manager/main.go`.

## 2026-07-19 — Purge stale mock role when entering API mode

- Commit `cb55196` extends the browser credential cleanup boundary. API mode
  now removes legacy bearer keys and any stale `hexdns.demoRole` value from
  both browser storage areas during authentication recovery and transitions;
  mock mode retains only the non-sensitive role selector state required for the
  walkthrough.
- Focused `bun test src/lib/api/client.test.ts` passed 16/16. Dockerized
  Manager and Agent suites passed.
- Committed-source `make frontend-quality-image && make frontend-quality-all`
  passed run `t0395-cb551968-20159`: BFF custody 16/16, BFF/OIDC/TLS 108/108,
  browser/API/mock contracts 144/144, zero skipped/flaky/unexpected results,
  lint 196 files with zero errors, builds/scans, source stability, and exact
  cleanup. Evidence SHA-256 is
  `386d3ec2e744202982568a367d9f6dd3264f11636bb9d876e7ff9868f417d401`.
- The browser still holds only the opaque session cookie in API mode; Manager
  and Keycloak tokens remain BFF/server-side. This does not close production
  identity lifecycle, independent UAT, or `HDNS-T0398` clean-target ARM64
  qualification.
- Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_API_MODE_MOCK_STORAGE_CLEANUP_IMPLEMENTATION.md`.

## 2026-07-19 — Keep the HA transfer API key out of child argv

- Commit `828aba4` hardens `scripts/dev/lib/lab-ha-transfer.sh` so PowerDNS
  API requests use mode-0600 header/body files and pass only file references
  to curl. Temporary files are removed after each request and API wait probe.
- Expected-red static coverage failed on the former direct `-H
  "X-API-Key: ..."` arguments. The corrected validator, Bash syntax check,
  whitespace check, and fake-curl fixture pass; the fixture confirms the key
  is in the header file and absent from curl argv.
- The real `make lab-up && make lab-tsig-transfer-smoke && make lab-down` run
  also passed authenticated TSIG transfer and no-key/wrong-key AXFR denial,
  with exact teardown. The known pinned amd64 Unbound-on-ARM64 warning
  remains and does not count as clean-target ARM64 qualification.
- This is lab-tooling hardening only; production PowerDNS key custody,
  transfer-key rotation, writer fencing, and the broader T0470 secret-
  delivery task remain open.
- Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/HA_TRANSFER_SECRET_ARG_HARDENING_828ABA4_EVIDENCE.md`.

## 2026-07-19 — Keep the PowerDNS health-check key out of child argv

- Commit `379f567` hardens `deploy/onprem/scripts/health-check.sh` so the
  PowerDNS API key is supplied to curl through stdin (`--header @-`) rather
  than embedded in the child-process argument vector. Existing HTTPS CA and
  optional client-certificate/key checks remain enforced.
- Expected-red static coverage failed on the previous header-argument form.
  The corrected validator, POSIX shell syntax check, on-prem TLS contract,
  whitespace check, and a fake-curl argv/stdin fixture pass. The fixture
  confirms that the key is absent from curl argv and present only in stdin.
- This is a bounded helper hardening slice; production PKI lifecycle,
  PowerDNS writer fencing, and the broader T0470 secret-delivery task remain
  open.
- Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ONPREM_HEALTHCHECK_SECRET_ARG_HARDENING_379F567_EVIDENCE.md`.

## 2026-07-19 — Keep on-prem registration credentials out of child argv

- Commit `8a89110` hardens `deploy/onprem/scripts/register-domain.sh` so
  bootstrap/login request bodies are sent from mode-0600 temporary files,
  bootstrap/login JSON is assembled from stdin rather than password argv, and
  the bearer header is supplied from a temporary header file.
- Expected-red coverage failed on the prior `curl --data "$body"`, bearer
  header, and password-argument patterns. The corrected static test passes,
  shell syntax passes, and a fake-curl end-to-end fixture confirms that neither
  the fixture password nor bearer appears in captured curl argv.
- Full `make quality-self-test` passes `137/137`. This is a bounded helper
  hardening slice; the broader T0470 secret-delivery task, production PKI
  lifecycle, and product/GA acceptance remain open.
- Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ONPREM_REGISTRATION_SECRET_ARG_HARDENING_8A89110_EVIDENCE.md`.

## 2026-07-19 — Retain successful manual workflow execution responses

- Commit `5e87176` adds a durable idempotency lookup for manual workflow
  execution retries. When the same authenticated request repeats a successful
  terminal execution with the same key and change-request path, the Manager
  returns the retained `ChangeRequest` response without another provider call.
- Cross-request key reuse and pending, failed, or ambiguous executions remain
  conflict-only. The scheduler compatibility path remains conflict-only so a
  batch scan cannot turn a completed item into a second dispatch.
- The expected-red focused test first returned
  `INVALID_CHANGE_REQUEST_STATE`; after implementation the focused test,
  complete Manager suite, and Manager/Agent lint passed in Docker.
- The exact current frontend/Manager fixture images were rebuilt and approved;
  `make frontend-quality-all` passed `144/144` browser/API/mock tests with zero
  skipped, flaky, or unexpected results. The full lab regression then passed
  DNS/provider, workflow, secure-Agent, service-health, HA DNS, and scheduler
  QA `61/61` across `41` migrations with exact teardown. The only lab warning
  is the known ARM64 host emulation of the pinned `linux/amd64` Unbound image.
- Retained frontend evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-7cab1e56-51341.json`
  (SHA-256
  `ac48c26e7d56144e9bf410e114971c3cc5fd76b2c2b834c8398e6811f9b75013`); retained
  scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-7cab1e56-1784434906-53135.json`
  (SHA-256
  `4d965bc746760530f6d34cbe55a1d4c3348ec0ead5a26e77295692533f03e520`).
- This closes only the bounded manual-success replay gap. Approval/rejection
  replay, scheduler response retention, browser reconciliation, provider
  fencing, independent DNS observation, and production/GA acceptance remain
  open.
- Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/WORKFLOW_SUCCESS_REPLAY_5E87176_EVIDENCE.md`.

## 2026-07-19 — Strict command-controller active-status interpretation

- Commit `18dde3e` closes the command-controller counterpart to the strict
  systemd status gate. A configured status command must emit exactly `active`
  (case-insensitive after trimming); any other successful output becomes a
  failed redacted result. This prevents exit-code-only or contradictory status
  output from claiming that a promoted DNS configuration is being served.
- The expected-red Dockerized Agent suite failed on the two new cases before
  the implementation, then `make test-agent`, `make test`, and `make lint`
  passed at the exact committed source. The command-status contract is now
  recorded in ADR-0011.
- The current-source supported lab regression also passed DNS/provider,
  workflow, secure-Agent, service-health, HA DNS, and scheduler QA `61/61`
  across `41` migrations with exact teardown. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-7d9b2cd1-1784432514-40615.json`
  (SHA-256
  `e8f78f421e1d834396c36545da2590d1d777bdb9363ea4bb94a129582970b306`).
- This remains a bounded false-success prevention control. Effective daemon
  read-back, independent DNS observation, writer fencing, production mTLS and
  certificate lifecycle, UAT, and production/GA acceptance remain open.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_COMMAND_STATUS_HEALTH_GATE_18DDE3E_EVIDENCE.md`.

## 2026-07-19 — Strict systemd active-status interpretation

- Commit `76aa423` makes the explicit Agent systemd controller accept only an
  `active` service state; non-active output fails closed and is redacted. The
  no-op and disabled systemd defaults remain unchanged.
- Dockerized Agent, full Manager/Agent, lint, and the supported lab regression
  sequence pass, including scheduler QA `61/61` across `41` migrations.
- This prevents false-positive service health but does not prove effective
  daemon-path read-back, independent DNS observation, writer fencing, mTLS or
  certificate lifecycle. B0012 and production/GA remain open.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_SYSTEMD_STATUS_HEALTH_GATE_76AA423_EVIDENCE.md`.

## 2026-07-19 — Agent service activation health-gate correction

- Commit `e2cc774` makes an explicitly enabled Agent service boundary fail
  closed when reload or status results are skipped or otherwise unsuccessful;
  the no-op/lab default remains compatible.
- Focused Agent tests, full Manager/Agent tests, `make lint`, the supported lab
  regression sequence, and the complete security sequence pass. Scheduler QA
  remains `61/61` across `41` migrations, with exact teardown.
- This is a false-success prevention boundary, not proof of effective daemon
  activation/read-back, independent DNS observation, production mTLS, or
  certificate lifecycle. B0012 remains In Progress and production/GA remain
  NO-GO / UNVERIFIED.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_SERVICE_ACTIVATION_HEALTH_GATE_E2CC774_EVIDENCE.md`.

## 2026-07-19 — Current-head frontend quality aggregate

- `make frontend-quality-image` and `make frontend-quality-all` passed at
  `c40c5fd`: BFF PostgreSQL custody 16/16, BFF/OIDC/TLS 108/108, builds and
  scans pass, lint has zero errors across 196 files, and browser/API/mock
  contracts pass 144/144 with zero skipped, flaky, or unexpected tests.
- Retained JSON evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-c40c5fd2-8422.json`
  (SHA-256
  `3a23c1301b35e7418bd62ba0726a4ab3cc88c5414776e95d5b9316cadec6a02b`).
- Exact cleanup and source-stability checks passed. This remains same-daemon
  evidence; T0398 clean-target/egress qualification, production PKI lifecycle,
  broad role UAT and GA acceptance remain open.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_C40C5FD_EVIDENCE.md`.

## 2026-07-19 — Current-head regression and security gates

- The supported Docker-first sequence passed at `0ab6903`: Manager and Agent
  suites, API fixtures, DNS/provider/workflow paths, secure-Agent and
  service-health restart paths, two-site HA DNS, and scheduler QA `61/61` across
  `41` migrations.
- `make test-security` also passed log redaction, security hardening, audit
  integrity, compliance, identity, and high-confidence secret scanning. Exact
  lab teardown passed and `docker ps -aq` was empty afterward.
- This current-head evidence does not close production PKI/certificate
  lifecycle, Agent-only writer fencing, independent DNS observation,
  failover/PITR, role UAT, or T0398 clean-target qualification.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CURRENT_HEAD_REGRESSION_SECURITY_0AB6903_EVIDENCE.md`.

## 2026-07-19 — Independent clean-lab frontend contract evidence

- `make lab-e2e-full-contract` passed at committed source `27c8a32` on the
  native Docker Desktop `linux/aarch64` daemon: fresh PostgreSQL BFF custody
  16/16, exact Dockerized frontend browser/API/mock contracts 144/144, and the
  request-detail loading/API-failure/unknown-ID contract 3/3.
- The workflow verified version parity for `0.22.0-rc3`, removed its project
  containers and network, and left `docker ps -aq` empty. No source files were
  changed by the run.
- This is independent project-scoped QA, not `HDNS-T0398` clean-target proof:
  the shared daemon was already populated and no external egress-denial
  attestation was available. Production/UAT/GA acceptance remains open.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CLEAN_LAB_27C8A32_EVIDENCE.md`.

## 2026-07-19 — Current ARM64 frontend quality evidence

- The native Docker Desktop `linux/aarch64` daemon completed the current-source
  frontend quality aggregate at `4849faa` as run `t0395-4849faa3-85108`.
- BFF PostgreSQL custody passed 16/16; BFF/OIDC/TLS passed 108/108; build,
  lint, artifact/browser-secret scans passed; browser/API/mock contracts passed
  144/144 with zero skipped, flaky, or unexpected tests; exact cleanup passed.
- The current five-image `linux/arm64` bundle exported and verified with
  manifest SHA-256 `8cbb7a6bff9aa3530b1281034416911eb4086ce87c419dc0c5f16d182a6ec509`.
- T0398 remains Blocked: the available shared target is not initially empty and
  no externally issued egress-denial attestation was supplied. This is not
  equivalent to clean-target import/execution or independent air-gap evidence.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_4849FAA_EVIDENCE.md`.

## 2026-07-19 — Required on-prem per-zone delivery fences

- Manager now supports `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES`. The policy
  is backward-compatible and disabled by default for lab/developer profiles,
  while the on-prem VM1 profile enables it alongside signed and expiring
  desired-state envelopes.
- For every auth-primary desired state with managed internal zones, Manager
  derives the complete canonical zone scope, binds each fence to the current
  zone generation/hash, allocates the durable monotonic token, and only then
  signs and persists the envelope. Topology-generated desired state uses the
  same path; partial explicit scopes are rejected.
- Manager config/API tests, full Dockerized Manager tests, formatting, Compose,
  static on-prem signing, docs/tracker/contracts, secret scan, and diff hygiene
  pass. This is a durable control-channel anti-replay boundary, not a
  PowerDNS-enforced writer lease, promotion protocol, independent observation,
  forward-recovery generation, live UAT, or production acceptance.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ONPREM_ZONE_DELIVERY_FENCE_IMPLEMENTATION.md`.

## 2026-07-19 — On-prem signed desired-state profile alignment

- The VM1 Manager Compose profile now enables signed, expiring Agent
  desired-state envelopes, mounts the operator-provisioned signing pair
  read-only only on VM1, and disables development key auto-create.
- VM3 already required mTLS, signature verification, expiry enforcement, and
  the matching public key. The `.env.example` and on-prem runbook now explain
  that only the public key crosses to VM3 and that missing/malformed Manager
  signing material must stop startup.
- The dedicated static contract and Compose render pass. This closes a
  configuration mismatch; it does not prove live key provisioning, signed
  mTLS delivery, key custody/rotation, multi-replica rollout, independent UAT,
  or production acceptance. SecureCommKit/HexShield/site PKI remains the
  external authority for workload certificate issuance and rotation.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ONPREM_SIGNED_DESIRED_STATE_IMPLEMENTATION.md`.

## 2026-07-19 — Agent preflight Manager TLS trust boundary

- The Agent preflight Manager reachability check now uses the same configured
  CA and client identity boundary as the operational Manager client. Explicit
  mTLS profiles fail before network probing when the enrolled CA, certificate,
  or key is missing; `auto` retains its documented HTTPS compatibility fallback
  when no state-directory identity exists.
- The trusted HTTPS and missing-mTLS negative cases pass in the complete
  Dockerized `make test-agent` suite. This is a preflight correctness boundary,
  not live production mTLS, certificate issuance, renewal, revocation, CA
  rollover, trusted-time, or multi-replica evidence. SecureCommKit/HexShield or
  the approved site trust plane still owns workload certificate lifecycle.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PREFLIGHT_MANAGER_TLS_IMPLEMENTATION.md`.

## 2026-07-19 — Certificate-validating on-prem health probes

- The on-prem `health-check.sh` probe no longer uses `curl --insecure` for the
  console or silently falls back to insecure Manager TLS. HTTPS probes require
  a CA file (or the mounted role-specific `ca.crt`) and fail the individual
  check when trust material is missing.
- The PowerDNS probe now honors `HEXDNS_POWERDNS_API_URL`, validates HTTPS with
  `HEXDNS_POWERDNS_CA_FILE` or the mounted PowerDNS CA, and sends a configured
  client certificate/key pair only when a complete pair is present. Empty or
  placeholder API keys produce an explicit warning and a skipped probe.
- The shell contract uses positional curl arguments, avoiding reparsing of
  certificate paths or host overrides. `scripts/quality/tests/test_onprem_health_check.py`
  passes POSIX syntax and static no-bypass checks. Live on-prem endpoint/UAT
  evidence remains open; this change introduces no ARM64 dependency and does
  not issue, install, revoke, or rotate certificates.
- Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ONPREM_HEALTH_CHECK_TLS_IMPLEMENTATION.md`.

## 2026-07-19 — Manager outbound PowerDNS TLS bundle reload

- Commit `9d0e2c6` adds a Manager PowerDNS provider reload boundary. For an
  HTTPS PowerDNS endpoint, `SIGHUP` rebuilds the outbound CA/client
  certificate/private-key transport and atomically swaps it only after the
  complete bundle validates; malformed or unreadable replacements retain the
  last valid client. HTTP providers remain a no-op.
- SecureCommKit/HexShield/site PKI remains the authority for issuance,
  staging, revocation and overlap policy. HexDNS only activates staged
  artifacts; this change does not claim certificate issuance or production PKI
  lifecycle completion.
- Focused DNS/Manager tests, complete `make test-manager`, and the exact
  Dockerized frontend aggregate pass. Aggregate evidence
  `t0395-9d0e2c6d-47622` records BFF custody `16/16`, BFF/OIDC/TLS `108/108`,
  lint 196 files with zero errors and 16 warnings, and browser/API/mock
  contracts `144/144` with zero skipped, flaky, or unexpected outcomes.
  Retained evidence SHA-256 is
  `2d63160a1c3bc5a5bcb9a654a2ef10f9a5647bcf25a65c39259dd1bc4ee3617d`; source
  fingerprint is
  `b969d788429b1c78e63d62a55191bb58238095cede8f9de7284f799a4a1ac6e5`.
- The aggregate ran on the existing same-daemon Linux/ARM64 target. Clean
  target qualification `T0398`, independent egress attestation, production
  PKI lifecycle, multi-replica continuity, UAT and GA acceptance remain open.

## 2026-07-19 — Manager client-CA trust reload

- Commit `81d5605` adds a Manager client-CA trust-pool reloader. New TLS
  handshakes receive the atomically swapped `x509.CertPool` after a valid PEM
  replacement; malformed or unreadable replacements retain the prior pool.
- The Manager handles this trust reload independently from its server
  certificate reload on `SIGHUP`. Focused client-CA/server-certificate tests
  and the complete Dockerized Manager command package pass.
- This improves the operational rotation boundary but does not make HexDNS a
  CA. SecureCommKit/HexShield/site PKI still owns issuance, revocation and
  overlap policy; production CA rollover, trusted time, multi-replica rollout,
  independent UAT and GA remain open.
- The exact committed-source frontend aggregate then passed: PostgreSQL BFF
  custody 16/16, BFF/OIDC/TLS 108/108, lint 196 files with zero errors and 16
  warnings, and browser/API/mock contracts 144/144 with zero skipped, flaky, or
  unexpected tests. Retained evidence SHA-256 is
  `36f17708ffccecd0568c3d5c6e9be12b5c6401a30986302253047d8fa83cfe2b` for
  source `d25efeaa077ca8fe616d540eb56bdf14d69f88eb`.

## 2026-07-19 — Secret-scan traversal gate correction

- Commit `90a9df6` prunes paths already excluded by the source-only secret scan
  before traversal (`.git`, generated air-gap output, dependency trees, and
  build output). Detection patterns and approved-placeholder exceptions are
  unchanged.
- `bash -n scripts/dev/secret-scan.sh && make secret-scan` passes with no
  high-confidence findings.

## 2026-07-19 — Current-source DNSSEC and secure-DNS foundation smokes

- `make lab-dnssec-smoke` passed with honest `not_signed` PowerDNS status;
  signing was not claimed active.
- `make lab-secure-dns-smoke` passed classic DNS and external-refusal checks,
  reported DoT/DoH as planned, and DoQ as documented unsupported.
- These are disabled-by-default foundation checks. Online signing/rollover,
  secure-DNS certificate serving, DoQ, independent client verification, UAT,
  and production acceptance remain open.

## 2026-07-19 — Current-source AXFR and TSIG transfer smoke

- `make lab-zone-replication-smoke` passed initial AXFR and a primary update
  converged to the secondary with SOA serial advancement.
- `make lab-tsig-transfer-smoke` passed correct-key transfer and confirmed
  no-key and wrong-key AXFR attempts did not expose zone records.
- `make lab-ixfr-smoke` returned `IXFR_PROVEN` for an IXFR-style request at the
  updated SOA serial.
- `make lab-down` removed the HA transfer containers and network. These are
  laboratory transfer/authentication results; IXFR failure convergence,
  production TSIG custody/rotation, promotion fencing, DNSSEC, UAT, and
  production acceptance remain open.

## 2026-07-19 — Current-source HA DNS smoke

- `make lab-ha-smoke` passed both site-A and site-B authoritative/resolver/edge
  paths over UDP and TCP and returned Manager topology-health and
  replication-status responses using isolated primary/secondary databases.
- `make lab-down` removed the HA and base lab containers and network. The
  expected linux/amd64 Unbound-on-linux/arm64 warning was emitted.
- This remains bounded topology evidence: production failover SLO, fenced
  promotion, hidden-primary query exclusion, failure-time AXFR/IXFR
  convergence, Manager/database failover, DNSSEC rollover, UAT, and production
  acceptance remain open.

## 2026-07-19 — Current-source governed workflow smoke

- After the documented `make lab-up` prerequisite, `make lab-workflow-smoke`
  passed separated change-request decision handling, decision-key reuse denial,
  approved workflow execution, dnsdist A-record read-back, and strict external
  recursion refusal.
- `make lab-down` removed the lab containers and network. This smoke remains
  bounded lab evidence and does not prove Agent-only publication, serving-side
  multi-RRset atomicity, durable generic response replay, writer fencing,
  independent observation, HA/failover, UAT, or production acceptance.

## 2026-07-19 — Current-source authoritative/recursive/edge DNS smoke

- After the documented `make lab-up` prerequisite, `make lab-dns-smoke` passed
  direct PowerDNS SOA/A checks, Unbound stub resolution, dnsdist UDP/TCP
  routing, strict external recursion refusal, and Manager PowerDNS-provider
  create/read/delete with authoritative read-back.
- `make lab-down` removed the lab containers and network. The expected
  linux/amd64 Unbound-on-linux/arm64 warning was emitted; this is not
  clean-target ARM64 evidence.
- This proves the current lab data path only. Authenticated AXFR/IXFR,
  DNSSEC, Agent-only writer ownership, multi-RRset serving atomicity,
  independent observation, HA/failover, UAT, and production acceptance remain
  open.

## 2026-07-19 — B0012/B0013 current-source service-health smoke

- After the documented `make lab-up` prerequisite,
  `make lab-service-health-smoke` passed against the current source. The run
  verified migration backfill, desired-state signing-key pinning, Agent
  enrollment, Manager restart with an active claim, configuration promotion,
  retained-delivery idempotency, and fail-closed handling of unissued or
  mismatched apply-result reports.
- `make lab-down` removed the lab containers and network. The expected
  linux/amd64 Unbound-on-linux/arm64 warning was emitted during startup; this
  is not clean-target ARM64 evidence.
- This strengthens current-source restart and delivery-ledger evidence only. It
  does not prove effective PowerDNS/Unbound/dnsdist reload, an independent DNS
  answer, production mTLS reconnect, writer fencing, rollback resistance, UAT,
  or production acceptance.

## 2026-07-19 — B0012/B0013 current-source secure-Agent smoke

- After the documented `make lab-up` prerequisite, `make lab-agent-secure-smoke`
  passed against fresh migration-complete PostgreSQL at the current source.
  The run enrolled an Agent, pinned the Manager desired-state verification key,
  exercised sanitized dead-letter inventory and controlled retry, renewed a
  node-authenticated desired-state lease, and processed a signed desired state
  through health-gated promotion/reporting.
- `make lab-down` removed the lab containers and network successfully. The four
  documented persistent lab database volumes remain by design. The lab emitted
  the expected Unbound linux/amd64-on-arm64 compatibility warning; this is not
  clean-target ARM64 evidence.
- This smoke confirms transport/signing/lease and local health-gate behavior;
  it does not prove production mTLS reconnect, effective DNS-daemon reload,
  independent DNS-client observation, writer fencing, or production/UAT.

## 2026-07-19 — B0012 state-volume disk-capacity correction

- Commit `865ca47` makes Agent preflight measure free space on the configured
  `StateDir` filesystem rather than assuming the process working directory is
  the persistence volume. Before first enrollment, the probe walks to the
  nearest existing ancestor; symlink path components are rejected without
  following them. The generic health endpoint probe remains unchanged.
- Focused tests cover an existing state path, an uncreated state path, and a
  symlinked path. Dockerized `make test-agent`, full `make test`, `make lint`,
  formatting and diff hygiene pass.
- This closes only the path-selection correctness gap in the local disk
  policy. Effective daemon activation, serving continuity, independent DNS
  observation, rollback fencing, UAT and production acceptance remain open
  under B0012.

## 2026-07-19 — B0038 current-source isolated QA refresh

- The current clean checkpoint `684b8a0` passed `make
  lab-password-reset-principal-qa` against fresh PostgreSQL. Run
  `b0038-684b8a07-1784411460-79434` applied all 41 migrations and verified
  machine reset denial `403`, original-login continuity `200`, attempted
  machine replacement login `401`, deliberate human reset `200`, old-password
  denial `401`, replacement login `200`, session revocation `401` for both
  existing sessions, redacted output, and exact cleanup.
- Persisted state was `1|1|1|1`; no browser surface or sensitive output was
  used. Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-684b8a07-1784411460-79434.json`
  with SHA-256
  `204eba919a6e3b083a026cd534482a1e47b6c2bb24d8bb79b6fd06f8e9feecce`.
- This strengthens source/QA evidence for B0038 but does not claim
  independent security-administrator UAT, clean-target `HDNS-T0398`, or
  production/release/GA acceptance.

## 2026-07-19 — B0038 current-head principal-boundary QA refresh

- `make lab-password-reset-principal-qa` passed at source
  `63b569bf7721910d7b7ab57247e21db0aba9263c` using fresh PostgreSQL and all 41
  migrations. Machine reset denial `403`, original-login continuity `200`,
  machine replacement-login denial `401`, deliberate human reset `200`,
  old-password denial `401`, replacement login `200`, machine inventory `200`,
  both existing-session revocations `401`, redacted audit, no sensitive output,
  persisted state `1|1|1|1`, and exact cleanup all passed.
- Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-63b569bf-1784462530-86197.json`
  with SHA-256
  `0395e6686a83ddc8a7b553cdf3851b7b0395db4b6c066302a8037a8a9ce9f201`;
  source fingerprint is
  `f85de339d5343bbd8e8192f8aace1e9f887b0e920f5c440c6f26776955456ec7`.
- This is current same-daemon ARM64 evidence. It does not close independent
  security-administrator UAT, production recovery ceremony, clean-target
  `HDNS-T0398`, or release/GA acceptance.

## 2026-07-19 — Agent preflight bounded-slice regression

- The committed Agent preflight custody and disk-capacity corrections pass the
  full repository Go regression (`make test`, Manager and Agent suites) and
  `make lint` (Manager and Agent vet). `git diff --check` and the worktree
  cleanliness check also pass.
- This regression confirms the current source remains internally consistent;
  it does not add independent DNS-client observation, live daemon reload or
  production/UAT evidence. The secure BFF browser boundary remains unchanged:
  an opaque secure session cookie is browser-visible while OAuth tokens remain
  server-side.

## 2026-07-19 — B0012 Agent preflight disk-capacity policy

- Commit `33e03f2` replaces the Agent disk-capacity preflight placeholder with
  a 1 GiB minimum-free-space policy aligned to the existing Prometheus
  `hexdns_disk_free_bytes` alert. Below-threshold space fails closed; an
  unavailable filesystem probe is reported as an explicit warning.
- Boundary tests prove the exact 1 GiB pass threshold and below-threshold
  failure. Dockerized `make test-agent`, Go 1.22 formatting and diff hygiene
  pass.
- This is a bounded filesystem-capacity check. It does not close the broader
  B0012 service activation, serving continuity, independent DNS observation,
  recovery or production/UAT gaps.

## 2026-07-19 — B0012 Agent preflight data-directory custody

- Commit `e0136cd` makes the Agent `data_dir_writable` preflight validate
  existing path components before and after `MkdirAll`, rejecting symlinked or
  non-directory components before creating its temporary probe file. This
  keeps preflight aligned with the state writer's fail-closed path boundary.
- Focused tests prove a symlinked state directory is rejected without writing
  through to the real target, while a new directory receives and cleans up the
  probe. Dockerized `make test-agent`, Go 1.22 formatting and diff hygiene
  pass.
- This is local preflight custody only. Disk-capacity policy, privileged race
  resistance, effective DNS service activation, independent serving
  observation, UAT and production acceptance remain open under B0012.

## 2026-07-19 — B0013 Agent persisted-state file custody hardening

- Commit `a58d0bc` makes Agent state loading reject symbolic links and other
  non-regular `state.json` paths before JSON parsing. The existing atomic save
  path already replaces a symlink without following it; the read path now has
  the same fail-closed file boundary.
- Dockerized `make test-agent` passes every Agent package, including the new
  symlink rejection regression. `make fmt-check` and diff hygiene pass.
- The authorized current-source frontend aggregate
  `t0395-53c74d04-63298` passes PostgreSQL BFF custody `16/16`, build/lint/
  artifact scans, and browser/API/mock contracts `144/144` with zero
  skipped/flaky/unexpected outcomes. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-53c74d04-63298.json`
  (SHA-256
  `c37ae0e4d6a7485550e5cec4c16d13623c462c3e66d970931083ed8c8fb0c578`).
- Manager image is
  `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`;
  frontend-quality image is
  `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`;
  source fingerprint is
  `7022f9cf35ae4a53cf8eb46387103ac2519f803f939ff297a8ae1df6459cb52a`.
- This remains same-daemon ARM64 evidence only; clean-target `HDNS-T0398`,
  independent egress attestation and broader production/UAT acceptance remain
  open.
- This is local state-file custody hardening only. Mandatory production mTLS,
  desired-state signing/expiry, privileged rollback resistance, PowerDNS writer
  fencing, promotion/epoch transitions, live reconnect and independent UAT
  remain open under B0013/B0011.

## 2026-07-19 — B0013 Agent state-directory custody hardening

- Commit `fefd6bc` extends the Agent state boundary to the configured
  directory. `Load` and `Save` now reject a symlink or regular file at the
  directory path before state access; the atomic file replacement path remains
  unchanged.
- New regressions prove symlinked state directories and non-directory paths
  fail closed without reading or writing outside the configured boundary.
  Dockerized `make test-agent`, Dockerized formatting and diff hygiene pass.
- This remains a local file-custody correction. It does not close mandatory
  production mTLS/signing/expiry, privileged rollback resistance, PowerDNS
  writer fencing, promotion/epoch transitions, live reconnect or independent
  UAT under B0013/B0011.

## 2026-07-19 — B0013 Agent state-path ancestor custody hardening

- Commit `0c35964` makes state-directory validation walk every existing path
  component with `Lstat`, rejecting symlinked ancestors before `Load` or `Save`
  can access the configured state path.
- Added a regression for a symlinked parent directory. Dockerized
  `make test-agent` and diff hygiene pass; the prior exact-source frontend
  aggregate remains valid because this slice changes Agent-only code.
- This is still local file-custody hardening. Mandatory production
  mTLS/signing/expiry, rollback resistance, PowerDNS fencing, promotion/epoch
  transitions, live reconnect and independent UAT remain open.
- At exact committed source `4ae0045`, the authorized current-source
  frontend aggregate `t0395-4ae00451-73072` passes PostgreSQL BFF custody
  `16/16` and browser/API/mock contracts `144/144` with zero skipped, flaky or
  unexpected outcomes; builds, lint, artifact scans and exact cleanup pass.
  Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-4ae00451-73072.json`
  (SHA-256
  `2677ee64fe7c462fa5aa1669333058e01b4c0052f8369a4190ec32705ba86661`).
  This remains same-daemon ARM64 evidence and does not close clean-target
  `HDNS-T0398` or independent egress attestation.

## 2026-07-18 — B0008 file-backed OIDC client-secret rotation

- Commit `4e19d26` adds a server-side `clientSecretProvider`. The on-prem BFF
  validates the private OIDC secret file at startup and resolves it again for
  every token and revocation request, so an atomic mode-`0600` file replacement
  can take effect during an approved old/new provider overlap window.
- Added fail-closed coverage for unavailable secret reads and rotation
  coverage across authorization-code exchange, refresh, and server-side
  revocation. Focused OIDC coverage passes 30/30.
- The Dockerized frontend aggregate at the same source passes BFF/OIDC
  104/104, PostgreSQL custody 16/16, and browser/API/mock contracts 144/144
  with zero skipped, flaky, or unexpected tests; builds, lint, scans and exact
  cleanup pass. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-4e19d267-47531.json`
  (SHA-256
  `9816e3e22d9080c53f2572baee696a8dbf66283ebd48831927c316ed119c2e49`).
- This is same-daemon linux/arm64 evidence only; the clean-target ARM64 and
  independent egress-attestation gate T0398 remains deferred.
- Dockerized `make test-manager` also passes every Manager package at this
  source, including API, identity, storage, migration, security and workflow
  suites.
- This does not change the browser boundary: the browser still receives only
  the opaque HttpOnly/Secure/SameSite session cookie; Keycloak access and
  refresh tokens and the client secret remain server-side.
- This is not application-certificate rotation. Workload certificates remain
  a SecureCommKit/HexShield or site-CA responsibility; BFF/Manager mTLS
  bundles remain startup-loaded and require the documented overlap plus
  rolling-restart procedure.

## 2026-07-18 — B0038 password-change session invalidation

- Commit `86693d4` now revokes every unrevoked Manager session for a user when
  the local password is changed, recording `password_changed`. The SeedStore
  and PostgreSQL paths perform this in the password-update transaction, so a
  committed password cannot leave an older bearer session active. The browser
  BFF boundary is unchanged: Keycloak/Manager tokens remain server-side and
  the browser retains only its opaque secure session cookie.
- Added Manager API, SeedStore and fresh-PostgreSQL integration coverage for
  revoking both the initiating and parallel pre-existing sessions. The
  migration set is unchanged because `auth_sessions.revoked_reason` already
  exists in migration 002.
- Dockerized `make test-manager` passed all Manager packages. The current
  source `make lab-password-reset-principal-qa` run
  `b0038-86693d45-1784395881-40393` passed all 41 migrations, machine and
  human principal checks, `resetSessionRevokedStatus=401`,
  `parallelResetSessionRevokedStatus=401`, persistence, redaction and exact
  cleanup. Evidence:
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-86693d45-1784395881-40393.json`
  (SHA-256
  `de5dae7f83db951d92454004564be8bff367cc5ec27f875af71f63579ae60e72`).
- Authorized `make frontend-quality-image && make frontend-quality-all`
  passed at `t0395-86693d45-39878`: BFF/OIDC 102/102, PostgreSQL custody
  16/16, browser/API/mock contracts 144/144, zero skipped/flaky/unexpected,
  build/lint/scans and exact cleanup. Evidence:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-86693d45-39878.json`
  (SHA-256
  `0d5fe34d35cb14467b284a80f85b5f810a548bf02da0ab2e2bf919180911b466`).
- B0038 remains In Progress for independent role UAT and broader production
  acceptance; T0398 remains the sole formal blocker because clean-target
  ARM64 and independent egress attestations are still unavailable.

## 2026-07-18 — BFF secure-cookie origin guard

- `hexdns-console/server/bff-session.mjs` now rejects `secureCookies=false`
  for any HTTPS public origin. The insecure cookie profile remains available
  only to the explicit HTTP development BFF, while production HTTPS wiring
  fails closed before a session is issued.
- Added a regression in `bff-session.test.mjs`; the host Node run passed 65/65.
- Dockerized `make frontend-quality-image && make frontend-quality-all` then
  passed at source `dca320c2`: BFF/OIDC=102/102, PostgreSQL BFF custody=16/16,
  API/mock browser contracts=144/144, zero skipped/flaky/unexpected, build,
  lint, scans and exact cleanup all passed. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-dca320c2-30164.json`
  (SHA-256
  `4ceeb3a697306453fa48da48a6c555762419e7e6ca5371c5ebbf7e4ac68589a2`).
  This is same-daemon ARM64 evidence and does not close T0398 clean-target
  qualification or product/release/GA readiness.

## 2026-07-18 — committed-source Manager regression verification

- Re-ran Dockerized `make test-manager` against committed source `09788d8`.
  Every Manager package passed, including the scoped live-zone API-token and
  unknown-role fail-closed regressions, provider/RRset preservation, workflow,
  identity, storage and migration coverage.
- This is regression evidence for the current source. It does not close the
  independent custom-role/live-role UAT or production acceptance required by
  `HDNS-B0009`; product, release, production and GA remain `NO-GO / UNVERIFIED`.

## 2026-07-18 — security smoke isolation and cleanup correction

- `scripts/dev/security-hardening-smoke.sh` now rejects ambient Compose project
  overrides, uses a generated project name, and guarantees teardown through a
  scoped resource cleanup fallback. This prevents a passing security smoke
  from leaving Manager/PostgreSQL/PowerDNS containers or volumes behind for
  later gates.
- `make security-hardening-smoke` passed at source `1861098`; the Docker daemon
  was empty after the run. The full `make test-security` target then passed
  log-redaction, security-hardening, audit-integrity, compliance, identity and
  secret-scan phases; `make lab-down` removed the shared lab afterward.
  `make quality-self-test`, formatting, and diff hygiene also passed. This is
  operational harness evidence only; it does not close B0008's production
  Keycloak, failover, MFA, or independent identity-acceptance gaps.

## 2026-07-18 — B0009 scoped live-object authorization regression

- Added `TestScopedAPITokenAuthorizesLiveZoneReadButNotMutation` and
  `TestUnknownRoleFailsClosedForLiveZoneAccess` to the Manager API suite. A
  Platform Admin-owned API token narrowed to `zones:read` now proves the
  canonical `/auth/me` actor projection, list and detail access to a persisted
  zone, denial of `POST /api/v1/zones` before request handling, and a
  permission-specific redacted audit event. An authenticated unknown role now
  receives an empty permission projection and generic forbidden live-zone
  access.
- Dockerized `make test-manager` passed all Manager packages at source
  `614db93`. This strengthens backend live-object regression coverage, but does
  not satisfy the independent custom-role lifecycle, browser real-role UAT, or
  production acceptance required by `HDNS-B0009`; the task remains In Progress
  and product/release/GA remain NO-GO / UNVERIFIED.

## 2026-07-18 — B0009 current lab smoke and bounded permissions evidence

- `make lab-e2e-smoke` passed at source
  `94bab827720f9db822f3488d5518697758fdc8ce`: real Manager API critical
  coverage 11/11, mock role-visibility coverage 7/7, and mock aggregate
  coverage 21/22 with one intentional version-parity skip. The lab used the
  existing BFF cookie flow, and cleanup removed the lab resources.
- This is current non-regression evidence for the permissions projection and
  browser/session boundary. The role matrix in this smoke is mock-mode, so it
  does not satisfy the independent custom-role/live-object review or real-role
  UAT required by `HDNS-B0009`; the task remains In Progress and product,
  release, and GA remain NO-GO / UNVERIFIED.

## 2026-07-18 — B0015 durable scheduler current-source acceptance

- Refreshed the supported current-source acceptance after the scheduler QA
  harness rejected a stale local fixture approval. `make frontend-quality-image`
  reacquired the repository-pinned PostgreSQL fixture and built Manager image
  `sha256:8a3091c8b48584beb32c400dff7066e0d0fa5adafc3bc8cd88946c95a75d684f`
  plus quality image
  `sha256:63534bdb265176ce67e629d75887a17a28295ce2e8441eaf89f48df6e2f032be`.
- `make lab-workflow-schedule-qa` passed 61/61 scenarios across 41 migrations
  at source fingerprint
  `91fb25052cc307c946d30a722667b499dc09c2f8b3f95bb9301f3e4d05b90da2`.
  Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-52f544b4-1784390844-84963.json`
  with SHA-256
  `2b0269cf6915a55c4f4d389fd9d901695910d91a559dee72bee0836c4a307381`.
- `make lab-workflow-scheduler-uat` passed the manual browser phase and the
  automatic-after-restart phase (1/1 each) against fresh PostgreSQL and
  PowerDNS. Browser workflow mutations remained bearer-free and localStorage
  contained no token material. Retained evidence is
  `.hexdns-airgap-work/workflow-scheduler-uat-evidence/t0372-52f544b4-1784390623-84315.json`
  with SHA-256
  `011607b9e6e089744abd2275cb97374b59b5253af2e1d763b4c57f22eda837e7`.
- `HDNS-B0015` is now Done at bounded scheduler QA/UAT scope. This does not
  claim an independent DNS-client answer, Agent-only writer cutover,
  production alerting/failover, retained HTTP response replay, clean-target
  ARM64 qualification, or product/release/GA readiness.

## 2026-07-18 — T0445 runtime evidence boundary correction and current-source qualification

- The source metadata classifier now validates runtime evidence labels against
  the finite `observed`, `stale`, `historical`, `unverified`, and `foundation`
  set. An unknown response value fails closed to `Unverified`; it cannot become
  `Observed` merely because a timestamp is present. The focused browser
  contract covers this boundary in both API and mock projects.
- At source `34612b0269889998fd25ab4eececddb895a019f8`, the authorized Docker
  frontend quality aggregate passed BFF/OIDC 101/101, build/lint/scans, and
  144/144 API/mock browser contracts with zero skipped, flaky, or unexpected
  tests. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-34612b02-73662.json`
  (SHA-256
  `4fc20607b543f5280c8e0918a4b3aab9aaf2c04eea13598aa014e560c9770a42`), and
  the frontend quality image is
  `sha256:0e8b9262b2f19f8fade9ec6da48bbaaeaa15004143e6029c39a56dc4487295a2`.
- The full Docker-first lab regression then passed all Manager/Agent, API,
  DNS, workflow, secure-Agent, service-health, HA, and scheduler layers;
  scheduler QA passed 61/61 across 41 migrations. Retained scheduler evidence
  is `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-34612b02-1784390088-75407.json`
  (SHA-256
  `35ca4ada0e2763f8a352172555f7f139da41df0bd91989267d93b2914b7d690d`).
- `make lab-down` removed the project resources. This remains same-daemon
  linux/arm64 evidence with amd64 Unbound emulation; clean-target import,
  independent egress attestation, broad UAT, and production proof remain open.
  `HDNS-T0398` remains Blocked and product/release/GA remain NO-GO / UNVERIFIED.

## 2026-07-18 — Current frontend quality and stable regression qualification

- Authorized `make frontend-quality-image` built the current linux/arm64
  Manager and pinned frontend quality images. `make frontend-quality-all`
  passed BFF/OIDC 101/101, build/lint (194 files, zero errors), artifact and
  secret scans, and 144/144 API/mock browser contracts with zero skipped,
  flaky, or unexpected tests. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-c8206376-60781.json`
  with SHA-256
  `6d2a9be3b8603489c5dab0b0e4a6d9b8f9b984c294a6c20aeb854a4cf1130512`.
- After `make lab-up`, the full Docker-first `make test-regression` passed
  Manager/Agent, API, DNS, workflow, secure Agent, service-health, HA and
  scheduler layers. Scheduler QA passed 61/61 scenarios across 41 migrations;
  retained evidence SHA-256 is
  `b85ed1c871a9a8bbfd358774ab40ecfc5ae98dadf7352512feeef8ce7851b6c4`.
  `make lab-down` removed the project resources.
- This clears the local current-image fixture gate but is same-daemon evidence
  with linux/arm64 emulation for the amd64 Unbound fixture. `HDNS-T0398`
  remains Blocked pending clean-target import, independent egress-denial
  attestation, and independent QA/UAT. Production, release, and GA remain
  NO-GO / UNVERIFIED. The BFF browser-bearer-free and server-side Keycloak
  custody boundary remains verified.

## 2026-07-18 — ACME/provider record idempotency fence correction

- The durable compatibility provider fence now receives an operation/RRset-
  scoped idempotency key for record mutations. Exact successful retries return
  the retained verified read-back and do not redispatch PowerDNS; long keys are
  bounded by the existing SHA-256 key policy.
- This also fixes stale ACME cleanup with one request key across multiple
  challenge owners: each RRset receives a distinct durable reservation while
  the caller's audit/correlation key remains unchanged.
- Fail-first reproduced two provider upserts for an exact ACME retry. The
  corrected focused ACME/provider-fence tests, full Dockerized Manager suite,
  security suite, DNS/workflow/Agent/service-health/HA regression layers pass.
  The regression stopped before frontend assertions at the known
  `HDNS-T0398` fixture-approval gate; no browser result is promoted.
- `HDNS-B0018` remains In Progress: durable asynchronous ACME generation/
  outbox, Agent-only writer cutover, independent authoritative observation,
  UAT and production proof remain open. Application/workload certificate
  lifecycle remains SecureCommKit/HexShield/site PKI scope.

## 2026-07-18 — Agent plain-HTTP compatibility boundary

- Agent configuration now rejects a plain `http://` Manager URL unless the
  disposable-lab compatibility flag `allowInsecureHTTP=true` or
  `HEXDNS_AGENT_ALLOW_INSECURE_HTTP=true` is explicitly set. The default is
  false; HTTPS/mTLS remains the on-prem VM3 profile.
- The three HTTP-based lab Agent/service-health fixtures now declare that
  compatibility flag explicitly, and Agent diagnostics exposes its effective
  value. This makes the lab exception visible without presenting bearer/HTTP
  transport as a production security path.
- `make test-agent`, the Dockerized secure-Agent smoke after `make lab-up`,
  and shell syntax checks passed for this correction. No production mTLS,
  reconnect, CA rollover, or workload-certificate lifecycle claim is added.
- Application/workload certificate issuance and rotation remain owned by
  SecureCommKit/HexShield/site PKI; HexDNS ACME DNS-01 publishes temporary TXT
  proof only. Agent node certificates remain a separate Agent/Manager PKI
  lifecycle. `HDNS-B0013` remains In Progress, `HDNS-T0398` remains the sole
  formal Blocked row, and product/release/production/GA remain NO-GO /
  UNVERIFIED.

## 2026-07-18 — Manager→PowerDNS API TLS transport boundary

- The Manager PowerDNS provider now supports an explicitly configured HTTPS
  API endpoint with CA validation, TLS 1.2 minimum, optional server-name
  override, and an optional client certificate/key pair for mTLS. CA material
  and client identity are loaded at startup; incomplete pairs, unreadable or
  malformed files, and TLS settings on an HTTP URL fail closed. No
  `InsecureSkipVerify` path was added, and injected custom HTTP clients are
  rejected whenever an HTTPS URL or TLS setting is configured so
  test/dependency injection cannot bypass the transport policy.
- The on-prem VM1 template exposes the TLS paths and mounts the operator
  supplied directory read-only. The default lab/on-prem URL remains HTTP so
  existing disposable fixtures do not silently claim TLS evidence. Operators
  must configure the PowerDNS listener, trust chain, and certificate files
  together before enabling HTTPS/mTLS.
- Focused Manager DNS/config tests, Dockerized formatting, Compose rendering,
  contract checks, and secret scanning passed for this slice. This is source
  and configuration evidence for the Manager client boundary only; no live
  PowerDNS TLS listener, certificate issuance, renewal, revocation, or
  end-to-end mTLS run is claimed.
- Application/workload certificate issuance and rotation remain owned by the
  approved site trust plane, SecureCommKit, or HexShield. HexDNS's ACME
  DNS-01 integration publishes temporary TXT proof; it does not rotate the
  application certificate. Agent node-identity rotation remains a separate,
  opt-in Agent/Manager PKI path under `HDNS-B0013`.
- `HDNS-B0018` and `HDNS-B0013` remain In Progress. Clean-target ARM64
  qualification `HDNS-T0398` remains the sole formal Blocked row. Product,
  release, production, and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-18 — B0013 secure-Agent smoke and generation-pointer QA refresh

- `make lab-agent-secure-smoke` initially found a stale harness assertion that
  required flat `node-cert.pem` and `manager-ca.pem` files. The current Agent
  deliberately stores the validated pair as a mode-0600 immutable generation
  and atomically activates it through `node-identity.current`; the local key
  remains `node-key.pem`. The smoke now validates the pointer basename and its
  resolved generation bundle, while retaining the legacy split-file fallback.
- The corrected disposable smoke passed enrollment, Manager signing-key pin,
  signed desired-state processing, health-gated promotion/reporting, lease
  renewal, sanitized dead-letter retry, certificate fingerprint reporting and
  certificate renewal. The lab intentionally uses `authMode=auto` over HTTP;
  this is not production mTLS handshake/reconnect or SecureCommKit/HexShield
  workload-certificate lifecycle evidence. `make test-agent` also passed all
  Agent packages.
- This closes a QA-contract mismatch only. `HDNS-B0013` remains In Progress:
  mandatory production mTLS/signing/expiry, live reconnect, CA/key custody and
  rollover, durable anti-replay/fencing, independent QA/UAT and production
  acceptance remain open. Product/release/GA remain NO-GO / UNVERIFIED.

## 2026-07-18 — B0015 current-source scheduler QA refresh

- `make lab-workflow-schedule-qa` passed after rebuilding the source-bound
  frontend/Manager fixture with `make frontend-quality-image`. The fresh
  PostgreSQL run `t0370-8a67e4c3-1784382591-14994` passed all `61` scenarios:
  strict schedule/bodyless mutation contracts, authentication/RBAC and
  idempotency precedence, row-lock cancellation, database-loss recovery,
  schedule/unschedule and execution compare-and-set races, global execution-key
  collisions, disabled and enabled scheduler behavior, automatic due execution,
  expired-claim recovery, stale outbox startup recovery, audit/log redaction,
  and exact zero-resource cleanup across 41 migrations.
- Current-source evidence uses fingerprint
  `bae5c99f17d952525f3ecc234a00300c2ead992b627deeb54af29bc35521dcde`, Manager
  image `sha256:f31a678ea20ecb3d32db350f6234989df7b4bbb41cc1e38404a593429b9f8eff`,
  PostgreSQL image
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  QA image `sha256:ba31780258c2d360e9f9f42ac77f01af72bf31391f596451e4db62163be7a105`,
  and retained evidence SHA-256
  `9d223a0bddf58c3232e8c1e5341e57a488e46040f58473359d7a43de84e3ab46`.
- This refresh confirms the durable scheduler boundary only. Provider/DNS
  publication, Agent-only writer fencing, independent QA/UAT, production
  failover and the clean-target ARM64 `HDNS-T0398` qualification remain open;
  `HDNS-B0015` remains In Progress and product/release/GA remain NO-GO /
  UNVERIFIED.

## 2026-07-18 — T0381/B0010 current migration-boundary QA refresh

- `make lab-record-publication-qa` passed against the current source with a
  fresh PostgreSQL Manager project: positive record CRUD, malformed input,
  authentication/authorization denials, duplicate conflict, pre-commit timeout
  no-mutation behavior, redacted audit checks, 41 migrations, and exact
  zero-resource cleanup all passed. The retained run was
  `t0381-f1865a5a-1784382113-7113` with source fingerprint
  `68e9de1493ba2dd71fbeda994d2e653489ac119e7e9994e9c022fc58e8c152a5`, and
  evidence SHA-256
  `32e53d795dfc14af35680b5e8bdaf3f4201763465b4202a3801fed122554e689`.
- `make lab-zone-change-set-qa` initially exposed a stale migration-contract
  expectation in
  `services/manager-api/internal/store/zone_change_set_postgres_integration_test.go`:
  the test stopped at migration 039 although the current schema also applies
  040 and 041. The test now compares the complete ordered 034–041 set. The
  rerun passed populated legacy migration repair, one-winner/one-stale change
  set concurrency, provider mutation fencing, exact idempotent reconciliation,
  monotonic node-bound delivery fences, redacted audit evidence, and cleanup.
- This is a test-contract synchronization, not a claim that the broader
  B0010/B0011 serving-state, Agent writer-fencing, independent observation, or
  forward-recovery work is complete. Those rows remain In Progress; the
  clean-target ARM64 `HDNS-T0398` qualification remains deferred/Blocked.

## 2026-07-18 — B0038 current-source QA rerun

- Rebuilt the source-bound linux/arm64 Manager and frontend-quality fixtures
  with `make frontend-quality-image`, then reran
  `make lab-password-reset-principal-qa`. The isolated fresh-PostgreSQL run
  `b0038-04ec2f8a-1784380987-98678` applied all 41 migrations and passed the
  machine-principal denial (`403`), original-login continuity (`200`),
  replacement-password denial (`401`), deliberate human reset (`200`), old
  password rejection (`401`), replacement login (`200`), machine inventory
  (`200`), redacted audit/log checks, and exact cleanup.
- Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-04ec2f8a-1784380987-98678.json`
  (SHA-256
  `41e5e26d2c842e868dd42551e13890eb6ee8be68be30a2a3c5cec2dd894da486`). This
  confirms the B0038 code path against fresh PostgreSQL at the current source;
  it does not promote same-daemon fixture evidence to the clean-target
  `HDNS-T0398` gate, and independent role UAT, broad recovery acceptance,
  production and GA remain open.
- The current-source `make frontend-quality-all` run
  `t0395-b3a92331-6052` also passed: fresh PostgreSQL BFF custody `16/16`,
  BFF/session/OIDC tests `101/101`, frontend API tests `24/24`, CSP/SSR tests
  `6/6`, builds, lint with zero errors, scans, and browser/API/mock contracts
  `144/144` with zero skipped/flaky/unexpected outcomes. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-b3a92331-6052.json`
  (SHA-256
  `4496bc7697cf4566d793c600067355789b3a7b8fb50b72f9f7b1646a07fd2f58`). The
  run is same-daemon `linux/arm64` evidence and does not close the clean-target
  `HDNS-T0398` blocker.

## 2026-07-18 — B0018 provider API boundary hardening checkpoint

- The on-prem VM3 PowerDNS HTTP API now defaults to `HEXDNS_MANAGEMENT_IP/32` rather than `0.0.0.0/0`. Approved HA or routed Manager deployments must set the explicit `HEXDNS_PDNS_WEBSERVER_ALLOW_FROM` CIDR list, and the runbook now calls out the matching host-firewall restriction. A regression validator and daemon-free Compose renders cover the default, management-address interpolation, and explicit override behavior.
- This is a bounded provider-boundary hardening slice; it does not make the Manager-to-PowerDNS link TLS-protected, establish PowerDNS writer fencing, or close the broader ACME/provider atomicity and independent-observation gaps. `HDNS-B0018`, production, release, UAT, and GA remain `In Progress` / `NO-GO / UNVERIFIED`.

## 2026-07-18 — B0018 stale ACME provider cleanup checkpoint

- ACME DNS-01 cleanup now reconciles the authoritative provider when Manager state is already absent. It reads the exact challenge owner/TXT RRset first, deletes stale provider state through the existing verified mutation ledger, and keeps already-absent provider state idempotently successful. A focused API test proves a stale provider TXT value is removed without reintroducing Manager state.
- The application certificate lifecycle remains outside HexDNS: SecureCommKit/HexShield or the approved site trust plane issues, installs, renews, and revokes workload certificates; HexDNS only publishes temporary DNS-01 proof. Durable ACME generation/outbox, Agent fencing, independent authoritative-query QA, UAT, and production evidence remain open under `HDNS-B0018`.

## 2026-07-18 — B0013 explicit Agent-overlap retirement checkpoint

- The Manager now exposes `POST /api/v1/nodes/{id}/certificates/revoke`, protected by `nodes:write` and a fresh human principal. It accepts only a SHA-256 fingerprint for a retained previous Agent certificate, refuses the active fingerprint, marks the matching live overlap revoked, and records a redacted audit event. SeedStore and PostgreSQL implementations are aligned; focused API/store tests prove machine-token denial, active-identity preservation, successful retirement, and fail-closed repeat/missing/active requests.
- OpenAPI route parity is now `191/191`. This closes the bounded control-plane retirement action only. It does not revoke workload/application certificates, rotate a CA, prove Agent reconnect, or establish production mTLS/PKI custody. SecureCommKit/HexShield remains the workload-certificate lifecycle owner.
- Heartbeat telemetry is now identity-bound at the API edge: bearer payloads and old-overlap TLS peers cannot rewrite the active node certificate fingerprint; only a TLS peer matching the current Manager identity is persisted. Focused API security tests pass for bearer-claim denial and old-overlap rollback prevention.
- The SeedStore and PostgreSQL heartbeat stores now retain reported certificate fields only as observation telemetry; they no longer update Manager-owned node certificate fingerprint or expiry metadata. Certificate renewal is the normal active-identity writer, with focused store coverage for this separation.
- Certificate fingerprint authentication now rejects an active certificate when its recorded expiry is past or malformed; PostgreSQL and SeedStore apply the same fail-closed rule while retaining legacy no-expiry compatibility. Retained overlap lookup remains independently bounded by expiry and revocation.
- `HDNS-B0013` remains **In Progress** and product, release, UAT and GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains the sole formal **Blocked** task and is deferred pending the clean ARM64 daemon/independent egress evidence.

## 2026-07-18 — B0013 generation-pointer identity activation

- The default Agent certificate path now stages the validated node certificate plus Manager CA chain as an immutable mode-0600 generation under `certs/node-identity-generations/` and atomically switches `certs/node-identity.current`. Readers validate the pointer, reject traversal and symlink targets, and preserve the prior pointer/generation during interrupted rotation recovery. A missing pointer remains compatible with the prior `certs/node-identity.pem` bundle; explicit direct-file paths remain journaled compatibility behavior.
- For HTTPS `mtls`/`auto` operation, the Agent now performs a bounded authenticated heartbeat with the newly active identity and restores the prior identity if that probe fails; HTTP/bearer lab mode skips the probe. Focused Agent tests cover generation round-trip, CA reuse from the active bundle, interrupted pointer recovery, malformed/traversal pointer rejection, symlink rejection, failed rotation preservation, and an HTTPS client-certificate reconnect probe. This closes local certificate/CA activation tearing and adds source-level reconnect protection for the current identity, not live production mTLS evidence, retirement/revocation, key rotation, CA rollover or production acceptance.
- The Manager renewal transaction now purges expired or explicitly revoked node-certificate overlap rows before retaining the previous fingerprint; the SeedStore mirrors this renewal-time cleanup. Focused store coverage proves expired rows are removed while active overlap remains. This is opportunistic cleanup only, not a scheduled revocation workflow or production lifecycle evidence.
- Manager startup now launches a bounded housekeeping worker that purges expired or explicitly revoked overlap metadata every `HEXDNS_NODE_CERT_OVERLAP_CLEANUP_INTERVAL_SECONDS` (default 900 seconds); Store and worker tests cover immediate execution, interval execution, cancellation, invalid inputs and active-row retention. This does not schedule renewal, revoke live identities, or provide CA rollover/production runtime evidence.

## 2026-07-18 — B0013 renewal supervision and frontend aggregate synchronization

- The latest Agent candidate is the current atomic-bundle slice. Renewal remains explicitly opt-in (`HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true`), uses bounded interval/expiry-window checks, retries failures without dropping the active identity, and now stores the node certificate plus Manager CA chain in one atomically replaced default bundle. Explicit direct-file paths retain journal recovery. Reconciliation and renewal state updates are serialized within the daemon. Generation-pointer activation, reconnect using the new identity, revocation/retirement, CA rollover and mandatory production mTLS remain open.
- Authorized same-daemon linux/arm64 `make frontend-quality-image && make frontend-quality-all` was rerun against exact source `4413235d` as `t0395-4413235d-48620`: BFF PostgreSQL custody `16/16`, BFF/session/OIDC `101/101`, SSR/CSP `24+6`, builds, lint, scans, and browser/API/mock contracts `144/144` all passed with zero skipped/flaky/unexpected results. Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4413235d-48620.json` (SHA-256 `9ebecfe67c573d6643485082e082eff1cb6d2b5082b38e05725d6a825ea28143`) with exact project cleanup and source stability. This remains same-daemon evidence and does not close `HDNS-T0398` clean-target qualification.
- Repository documentation, tracker, execution state and certificate-rotation evidence remain synchronized to the committed source. Product, release, UAT and GA remain `NO-GO / UNVERIFIED`; `HDNS-T0398` is the only formal blocked row and is deferred until the disposable ARM64 clean target and independent attestations are available.
- The packaged Agent image and on-prem VM3 profile now default to `authMode=mtls` with `HEXDNS_AGENT_REQUIRE_MTLS=true`; configuration and operational-client tests reject bearer/`auto` when this guard is enabled, and diagnostics report the posture. The lab secure-agent smoke remains explicitly `auto`/HTTP compatibility. This closes the insecure on-prem default but does not prove live mTLS handshake/reconnect or make signed desired-state/expiry enforcement mandatory.
- The same on-prem profile now requires `HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE=true` and `HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED=true`, with the Manager public verification key mounted read-only from `HEXDNS_AGENT_SIGNING_KEY_DIR`; absent or malformed key material fails closed when an envelope is verified. The private signing key remains outside VM 3. This is a fail-closed configuration boundary, not live key-custody, rotation, signed-delivery, or production acceptance evidence.
- Agent certificate/CA rotation now writes the default immutable certificate-plus-CA generation and atomically switches `certs/node-identity.current`; HTTPS `mtls`/`auto` renewal probes the new identity and restores the previous one if reconnect fails. Explicit direct-file paths write a mode-0600 journal containing the previous complete pair, and every Agent command recovers a stale journal before using TLS. Live production reconnect evidence, CA rollover, revocation and production evidence remain open.

## 2026-07-12 — Program initialization

- Verified repository root: `/Users/anuragkumar/Desktop/hexdns`.
- Verified baseline SHA: `dd8d64790f7b958670e44a11031c146f7dda704d`.
- Verified baseline describe: `v0.22.0-rc3-19-gdd8d647`.
- Verified the initial `main` worktree was clean.
- Created working branch `codex/hexdns-v1-architecture-maturity` as directed by the orchestrator prompt.
- Verified Docker CLI `29.5.3` and Docker Compose `v5.1.4` are installed.
- Docker daemon access is blocked by permission denial on the existing Docker API socket. No `sudo`, daemon reconfiguration, container startup, image pull, volume creation, or network creation was attempted.
- Began planning maturity loop `DOC-1`.
- Production implementation has not started and remains gated on `DOC-1`, `DOC-2`, `PLAN-1`, and `PLAN-2`.

### Current evidence classifications

| Finding | Classification | Evidence |
|---|---|---|
| Repository baseline matches the supplied prompt | `VERIFIED_RUNTIME` | Git read-only baseline commands |
| Docker CLI and Compose are installed | `VERIFIED_RUNTIME` | Version commands |
| Docker-dependent gates are currently unavailable | `VERIFIED_RUNTIME` | Docker API socket permission failure |
| Planning/architecture/quality directories were absent at baseline | `VERIFIED_CODE` | Repository file inventory |

## 2026-07-12 — Planning maturity review loop 1

- Created the current-state, target-state, DNS lifecycle, trust-boundary, migration/cutover, and supersession documents. These distinguish implemented behavior from proposed V1 behavior.
- Drafted ADRs `0020` through `0031` as `Proposed`; no ADR is represented as human-accepted.
- Created the delivery tracker/schema, sprint plan, risk register, quality strategy, QA/regression/UAT plan, Docker-first guide, recovery guide, decision log, and source register.
- The first independent DOC-1 review **failed**. It found stale current-SHA UAT claims, console/Manager/OpenAPI contract contradictions, misleading record/publication and approval/execution UI claims, incomplete route coverage, version drift, browser-token and permission-shape gaps, one-shot/optionally signed Agent behavior, header-only idempotency, non-atomic single-value provider execution, plan-only restore, manual scheduling, unsupported compliance UI claims, and lab-specific unsafe overrides. Formal-document remediation is in progress.
- The first DOC-2 review identified an unresolved partition-safe fencing mechanism. ADR-0024 and linked architecture/cutover/security documents were revised to specify non-overlapping signed leases, trusted-time/provider-request margins, an exclusive durable local writer lock, loopback/Unix-socket API isolation, hard-fence evidence, and transfer-identity rotation. Cross-role re-review remains pending.
- The initial tracker inventory preserved all `205` implementation checklist entries and all `33` backlog stories without inflating checked items to Done. Structural tracker validation passed, but traceability failed because most formal requirements lacked bounded acceptance mappings. Role-specific decomposition and RTM repair are in progress.
- Added standard-library document, tracker, traceability, route, version, and Compose validators plus required Make entry points. The exact current route/version deviations are baselined for planning and remain failures under strict Sprint 01/release checks.
- Daemon-free Compose rendering passed for ten maintained Compose combinations. Strict runtime hardening correctly fails; no Docker runtime, build, test, migration, QA, UAT, recovery, or security evidence has run.
- `ENV-DOCKER-001` remains the external blocker. No `sudo`, daemon/socket reconfiguration, service startup, image pull, volume/network creation, or unrelated-container action was attempted.

## 2026-07-12 — Independent content review and validator hardening loop

- DOC-1 independent content review now finds the canonical as-built/evidence/supersession material truthful for the source baseline. This is a content-review result, not product readiness.
- DOC-2 cross-role content review now finds ADRs `0020`–`0031` and the target/lifecycle/trust/cutover model usable as a **Proposed** design baseline. Human ADR acceptance, implementation and runtime proof remain pending.
- Resolved material architecture ambiguities: node-local-only break glass with no central Manager provider credential; one zone-scoped deployment generation plus RRset/zone hashes and no-op/`409` semantics; explicit PowerDNS partial-result handling and a P0 serving-atomicity gate; non-root typed service-activation gateways without Docker socket/raw provider key; a candidate PowerDNS online DNSSEC signer with an explicit experimental-PKCS#11 qualification gate; out-of-process canary verification; catalog-zone default denial; and correctly scoped zone/recovery epochs.
- Clarified certificate ownership. External SecureCommKit/ACME controller + CA/workload rotates application certificates while HexDNS only manages DNS-01 TXT. Current Agent renewal is manual and additionally lacks CSR identity binding, atomic cert/CA staging and reconnect-before-old-fingerprint retirement. Site CA operations own Manager/console/DoT/DoH certificates; production rotation/reload proof is absent.
- Tracker inventory reached `472` rows with all `205` legacy checklist and `33` backlog mappings plus P0 catalog and multi-RRset atomicity gates. The initial traceability checker reported 386/386 acceptance because it counted broad umbrella rows.
- Independent PLAN-2 negative review reproduced two false-greens: a Done row could depend on Backlog work, and generic `current_sha`/`result=pass` execution-state text could prove Done without per-layer evidence. Validator and negative-test remediation is active.
- Traceability now reports inventory separately from bounded executable acceptance. Current result is inventory/RTM `386/386`, bounded acceptance `121/386`, with `265` requirements still requiring focused mapping. PLAN-1 remains in progress; no rewording of umbrella rows is accepted as decomposition.
- Additional PLAN-2 remediation is active for content-hash worktree mutation detection, complete/fail-closed route registration discovery, deterministic Compose input/render inspection, exact check-only release-candidate validation, secret-safe Docker invocation and honest SKIP semantics.
- The working static evidence summary was changed back to remediation-in-progress. No DOC/PLAN gate is declared passed while execution state, tracker status and executable validators disagree.
- Production implementation has not started. `ENV-DOCKER-001` still blocks every Docker-dependent engineering/QA/regression/UAT/security/recovery stage.

## 2026-07-12 — Documentation-before-code gate passed

- Re-decomposed formal requirements into bounded acceptance work. The canonical tracker now contains `518` rows and separately proves `386/386` formal inventory, `386/386` RTM mapping, and `386/386` bounded acceptance coverage while preserving all `205` checklist and `33` backlog mappings.
- Reparented unresolved external decisions, threat-model completion, and the Docker access defect into their actual implementation/release slices so unresolved product/legal/runtime work cannot be mistaken for planning-loop work or silently disappear.
- Hardened tracker completion semantics: Done work cannot depend on unfinished work and requires the exact reviewed source SHA, accepted review, per-layer static results, reasoned N/A outcomes, and a task-relevant content-hashed artifact. Done aggregates require every child Done.
- Hardened daemon-free quality tooling: fail-closed route registration discovery, deterministic Compose rendering independent of ambient `.env`, reviewed-worktree content/index fingerprints, check-only release validation, secret-by-name Docker environment passing, and explicit PASS/FAIL/SKIP semantics.
- Pinned all `11` material planning/tooling files in the execution-state review manifest. `make docs-check`, `make tracker-check`, and `make contract-check` pass together; the validator suite passes `27/27`.
- The allow-known contract baseline is exact: `179` registered routes, `176` OpenAPI operations and `3` tracked route gaps; `7` version/packaging deviations remain tracked. Strict checks fail as designed for Sprint 01.
- All `10/10` maintained Compose topologies render daemon-free. Strict runtime hardening remains NO-GO with `341` findings; render success is not container/runtime evidence.
- DOC-1, DOC-2, PLAN-1 and PLAN-2 pass as planning/static loops. ADRs `0020`–`0031` remain `Proposed`, product implementation has not started, and production/GA remains NO-GO/UNVERIFIED.
- The exact next blocker is `HDNS-B0019` in `HDNS-S005` / Sprint 01. Legitimate non-sudo Docker daemon access is required before a bounded implementation task can enter Dockerized developer verification and independent clean-environment QA.

## 2026-07-12 — Docker access recovery and CI runtime checkpoint

- Docker API access recovered without changing host permissions; `docker info` reported server `29.5.3`.
- The first `make ci` execution passed all static checks and both Dockerized Manager/Agent Go unit suites, then failed because the integration aggregate assumed a pre-existing lab. Added `HDNS-B0020` and a focused regression for that exact failure.
- The bounded CI correction generates a unique Compose project/network, starts only the five base services with a bounded wait, serializes shared-database smoke aggregates, derives the Agent container network, and attempts project-scoped container/network/volume teardown on every exit.
- The isolated rerun passed static checks, both Go unit suites, authoritative PowerDNS queries, the Unbound path, dnsdist UDP/TCP and recursion-denial checks, and the Manager-to-PowerDNS `lab-dns-smoke` path.
- The next `lab-workflow-smoke` failed before product assertions because Docker Desktop/containerd could not read a PostgreSQL image blob. The EXIT cleanup then failed writing containerd's metadata BoltDB. A scoped stop command returned success, but subsequent daemon inventory still reported the project running, so Docker state is inconsistent.
- No global prune, daemon restart, Docker Desktop reconfiguration, socket change or unrelated-project action was attempted. Project `hexdns_ci_dd8d6479_50326` is recorded for authorized host repair and project-only cleanup.
- `HDNS-B0019` remains Blocked for Docker storage reliability; `HDNS-B0020` remains Blocked until the corrected CI lifecycle completes from a healthy daemon. No product task, full CI, regression, security, UAT or production-readiness pass is claimed.

## 2026-07-12 — Docker project-only cleanup recheck

- Re-read the current orchestration prompt and verified the repository remains on branch `codex/hexdns-v1-architecture-maturity` at immutable product/source baseline `dd8d64790f7b958670e44a11031c146f7dda704d`; the preserved planning/tooling worktree remains dirty and no product/runtime path or migration was changed.
- A sandboxed Docker probe was permission-constrained, so a read-only host-side check was used before classifying host state. Docker server `29.5.3` responded.
- Label-filtered inventory found exactly seven containers, two volumes and one network under Compose project `hexdns_ci_dd8d6479_50326`; no unrelated project was selected.
- The authorized project-only `docker compose down --volumes --remove-orphans` retry began stopping those containers, then again failed removing them because containerd could not write `/var/lib/desktop-containerd/daemon/io.containerd.metadata.v1.bolt/meta.db` (`input/output error`).
- No global prune, unrelated-resource mutation, repeated cleanup loop or `make ci` rerun was attempted after the reproduced storage failure. Docker Desktop/containerd storage repair or restart remains an external host operation.
- `HDNS-B0019` and `HDNS-B0020` remain Blocked, there are no Ready task IDs, production implementation remains not started, and product/GA remains NO-GO/UNVERIFIED.

## 2026-07-13 — Docker recovery, CI lifecycle closure, and Sprint 01 entry

- Re-read the orchestration objective and preserved immutable product/source baseline `dd8d64790f7b958670e44a11031c146f7dda704d`. No product runtime package, migration, deployment configuration or API contract was modified during this CI-quality loop.
- An explicitly authorized `docker desktop restart` restored Docker Desktop/containerd storage. Project-only cleanup then removed the seven containers, two volumes and one network belonging to stale project `hexdns_ci_dd8d6479_50326`. No `sudo`, global prune, socket-permission weakening, daemon-wide data deletion or unrelated-project mutation was used.
- The first healthy full run exposed `HDNS-B0021`: the secret scanner matched assignment syntax inside a test regex, not a credential. The regex-equivalent `[=]` representation and an isolated temporary-root regression preserve detection of a synthetic assignment without printing its value; the scanner was not weakened or allowlisted.
- Independent review exposed `HDNS-B0022`: cleanup proof used running Compose containers only and suppressed query errors. The new fail-closed helper checks all project-labeled containers including stopped entries, volumes and networks. Its executable fake-Docker harness covers clean success plus query error and non-empty result for each resource class while withholding returned identifiers.
- A second executable lifecycle harness drives the real CI script through two clean synthetic runs plus fixed-port/startup, integration and security failures, and requires exact-project teardown with no global cleanup.
- Final reviewed default-CI project `hexdns_ci_dd8d6479_1783880750_9425` exited `0`. All 30 validator tests and the included Dockerized Manager/Agent unit, DNS/workflow/Agent integration, API/regression, service-health, HA, redaction, security-hardening, audit-integrity, compliance, identity and secret-scan layers passed. Browser UAT was explicitly `SKIP`.
- Independent inventory after the final run found zero project-labeled containers, volumes or networks and zero unrelated containers.
- Controlled fixed-port project `hexdns_ci_dd8d6479_1783881226_13538` failed nonzero when PowerDNS attempted to bind occupied loopback port 5300 after partial database startup. Its generated resources were empty afterward, while the unrelated port canary retained the same identity and running state.
- Controlled smoke project `hexdns_ci_dd8d6479_1783881324_14549` ran with inherited `-j8` and an invalid local Manager endpoint. Unit prerequisites inherited parallelism, integration explicitly forced `-j1`, the first DNS smoke failed nonzero before later aggregates, generated resources were empty afterward, and the unrelated smoke canary retained the same identity, running state and restart count. Both temporary canaries were intentionally removed after verification.
- Independent QA accepted `HDNS-B0019`, `HDNS-B0020`, `HDNS-B0021` and `HDNS-B0022` for their bounded scope. They are Done; `HDNS-S005` is In Progress; `HDNS-T0362` is the single Ready task.
- The conservative maturity score is now `11/40 (27.5%)`: one bounded Docker/runtime-quality point was earned. Three strict OpenAPI route gaps, seven version deviations, 341 runtime-hardening findings, browser UAT, recovery/PITR, strict RC and production/GA remain open. Product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-13 — Fixed-route contract closure and next task selection

- Selected `HDNS-T0362` from the sole Ready row and changed the focused route expectation first. It failed against the reviewed baseline with exactly three missing security operations: reset password, unlock user, and authentication/security event listing.
- Added additive OpenAPI path/schema/response definitions for those already-registered handlers and a focused Manager test covering authentication, permission, idempotency, strict JSON, weak password, not found, exact response redaction, password persistence, unlock-state clearing, audit filtering, secret absence, and controlled store-deadline failures. No handler, route registration, migration, database, DNS, certificate, or serving configuration changed.
- Independent security review initially rejected a JSON Schema character-count claim and two weak assertions. The correction describes the runtime 12-UTF-8-byte hashing floor without a false `minLength`, asserts the exact reduced user fields, seeds and verifies failed-attempt clearing, and proves all three documented 500 paths. Re-review accepted the scope; conflict is reasoned N/A because supported reset/unlock stores expose no conflict state.
- Strict and allow-known fixed-route checks now pass `179/179` with zero route deviations. The focused test, full Manager suite, API contract smoke, 30/30 validator cases, secret scan, and final exact-worktree default CI project `hexdns_ci_dd8d6479_1783884299_33405` passed. Browser UAT was explicitly skipped; the built-in helper and an independent exact-label inventory both reported zero project containers, volumes, or networks.
- `HDNS-B0004` and `HDNS-T0362` are Done with reviewed evidence. `HDNS-T0359` is the next dependency-qualified task and is selected In Progress. Seven version deviations, 341 runtime-hardening findings, broader body/frontend contract gaps, browser UAT, recovery/PITR, strict RC, and production/GA remain open.
- The conservative maturity score remains `11/40 (27.5%)`. Fixed-route contract closure does not by itself establish a new product/runtime capability; product/GA remains **NO-GO / UNVERIFIED**.
- Independent Dev review of `HDNS-T0359` confirmed there is no distinct handler/runtime implementation left: the routes, RBAC wrappers, handlers, audit calls, and supported stores pre-existed. The additive OpenAPI contract and executable route/handler regressions are the smallest non-duplicative change, so `HDNS-T0359` is Done with an explicit no-extra-runtime-change disposition. QA-specific task `HDNS-T0360` is selected In Progress.
- Independent QA accepted `HDNS-T0360` for the bounded public-router/contract scope. The focused test exercises router, authentication, RBAC, idempotency, strict decode, handlers, envelopes, store interface, redaction, audit filtering, unlock state, and controlled deadlines. Live PostgreSQL and browser are reasoned N/A because their code/journeys did not change; they are not claimed as passed. `HDNS-T0361` is selected for final regression disposition.
- Independent regression review accepted `HDNS-T0361`: the exact 176/179 baseline failure, corrected 179/179 invariant, focused/full suites, exact-worktree default CI, and zero-resource cleanup satisfy the bounded scope. Fixed-route tasks `HDNS-T0359` through `HDNS-T0362` are Done. Workflow/body test-path rows remain blocked by absent `FUTURE:` artifacts; the next valid Definition-of-Ready task is version-parity documentation row `HDNS-T0394`, now selected In Progress.

## 2026-07-13 — Version identity documentation contract closure

- `HDNS-T0394` re-verified root `VERSION=0.22.0-rc3` against eleven literal projections and the Manager-image structural gate. The allow-known checker passes with exactly seven tracked deviations and zero unexpected errors; strict version consistency still fails on those exact seven, while fixed routes remain 179/179.
- Two independent reviews initially rejected closure because the new contract was outside canonical validation and because bundle overrides/fallbacks, Agent reporting scope, checker gaps, the console-deviation count, deviation-removal policy, and requirement/path mappings were imprecise. The corrections added canonical coverage plus a removal guard and preserved every executable deviation.
- The corrected gate passes 38 canonical documents, 12 ADRs, 521 tracker rows, 386/386 traceability, 31/31 validator cases, secret scan, and `git diff --check`. UAT and recovery are reasoned N/A because this task changes documentation/validation only and mutates no binary, image, package, database, certificate, provider, or DNS serving state.
- Independent re-review accepted `HDNS-T0394` as a documentation-only prerequisite. It is Done; dependency-qualified Dev task `HDNS-T0390` is selected In Progress. Built artifacts, public API/UI output, browser UAT, bundle/image proof, and stable regression remain owned by `HDNS-T0390` through `HDNS-T0393`.
- The exact seven version deviations, 341 runtime-hardening findings, broader schema/frontend gaps, browser UAT, recovery/PITR, strict RC, and production/GA remain open. The maturity score remains `11/40 (27.5%)`; product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-13 — Version source parity closure

- `HDNS-T0390` replaced stale release literals with one fail-closed root identity contract across Manager, Agent, console package/Vite/shared labels, supported Make/on-prem/Docker inputs, and per-binary bundle build commands. Direct unsupported Go builds report `development`; supported release builds inject `0.22.0-rc3`.
- The strict checker now reports 13 source/packaging projections, zero known deviations, and zero errors. The former seven contradictions remain as a negative mutation fixture, while the active `version_mismatches` allowlist is empty.
- The validator suite passes 44/44, full Dockerized Manager and Agent suites pass, supported Make builds pass, console build passes, console lint has zero errors and 21 pre-existing warnings, and malformed/conflicting Vite inputs fail before compilation without logging their values.
- Independent code, QA, and security reviews accepted the bounded Dev result after comment/dead-token false passes, Make-function expansion, Docker byte/grammar drift, unsafe bundle deletion roots, ignored Vite env inputs, and reset ordering were corrected and negatively tested.
- A direct Manager image build did not reach Dockerfile execution because external `alpine:3.20` manifest resolution timed out. No built image, tag, OCI config/label, runtime binary, bundle artifact, public endpoint, or browser label is claimed.
- `HDNS-T0390` is Done; dependency-qualified Ops task `HDNS-T0393` is selected In Progress. T0391 still owns public/browser output and T0392 stable regression. The maturity score remains `11/40 (27.5%)`; browser UAT, 341 runtime-hardening findings, recovery/PITR, strict RC, production and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-13 — Version artifact parity closure

- The first T0393 inspection exposed a real false-green: two preserved bundles declared `0.22.0-rc3` and passed checksums, but hardened execution reported `0.22.0-rc1` Manager and Agent binaries. The checksum-only gate was not treated as semantic artifact proof.
- Added an external-trust-anchored semantic verifier and hardened the offline builder. It validates exact manifest/artifact/checksum/provenance schemas, canonical image references, root/image/bundle binding, source symlink/special-file boundaries, image tag/OCI/config/file/package/compiled projections, and independently unmasked Manager plus Agent executable output. Probes/builders are named, bounded, least-privilege, and cleanup-confirmed.
- Built and accepted local `linux/arm64` Manager image `sha256:4c541a...`, console image `sha256:d94044...`, and a 313-artifact bundle. The final manifest is `2a9a70be...`; Manager/Agent binaries are `aafc7c6c...` and `70226622...`; trusted and bundled verifier/wrapper hashes match. The pre/post build worktree fingerprint was identical at `10e8d75a...`, and final builder/probe inventories were empty.
- Exact-byte/Vite build conflicts, blank/malformed/conflicting Manager overrides, stale executable output, incomplete schema/provenance, malformed/floating references, root/ref conflicts, unsafe paths, symlinks/FIFO, timeouts, output bounds, candidate-controlled verifier substitution, and cleanup failure all reject. The focused suite passes 52/52 and strict source parity remains 13/13 with zero errors.
- Independent code, QA, and security reviewers accepted the bounded implementation and artifact set. The bundle is unsigned, dirty-worktree, local and single-architecture; authenticity, registry provenance, pinned third-party inventory, multi-architecture/cold-cache offline output, strict RC, production and GA are not claimed.
- `HDNS-T0393` is Done and `HDNS-T0391` is selected In Progress for public Manager/fleet/browser output. T0392 remains dependent stable regression. The maturity score stays `11/40 (27.5%)`; product/GA remains **NO-GO / UNVERIFIED**.

### Final bundle-documentation correction

- Final QA rejected that closure because the 313-artifact bundle embedded an earlier planning snapshot and superseded artifact counts. T0393 was reopened and T0391 returned to Backlog; the prior manifest `2a9a70be...` is retained only as superseded historical evidence.
- The builder now excludes `docs/planning/**` and `docs/release/evidence/**`. Bundled architecture/release text no longer contains self-referential artifact counts, hashes, review outcomes, or task disposition; the generated offline README states why those attestations remain external.
- A stricter disposition scan superseded an intermediate candidate after finding one remaining “Completed in T0393” phrase. The final corrected candidate contains 305 artifacts with manifest `60b243e5...`; Manager/Agent binary hashes remain `aafc7c6c...` and `70226622...`. The pre/post fingerprint is exactly `74cad13f...`, external-trust verification passes, no stale artifact/status/hash strings were found, and final evidence-label inventories are empty.
- Independent re-review is pending. Until it accepts the corrected candidate and canonical records are synchronized, T0393 remains In Progress and no T0391 execution or product/GA pass is claimed.
- Independent code, QA, and security re-reviews accepted final manifest `60b243e5...` at the bounded local `linux/arm64` scope. T0393 is Done and T0391 is selected In Progress; unsigned authenticity, registry provenance, multi-architecture/cold-cache output, public/browser proof, stable regression, strict RC, production, and GA remain open.

## 2026-07-13 — Public and browser version-parity candidate

- T0391 started from a real mismatch: maintained lab Manager and Agent paths used plain `go run` and reported `development`, while package/Vite/browser labels reported `0.22.0-rc3`; no exact Playwright assertion existed.
- Lab Manager launchers now validate exact mounted `VERSION` bytes/grammar and pass one quoted linker value; Agent smokes validate the root helper, inject the same value, and assert Manager persisted exact `agentVersion`. A focused negative test rejects missing, symlinked, malformed, multi-line, and shell-metacharacter inputs before Go executes.
- Added one isolated command, `make lab-version-parity-e2e`, which creates a unique project, securely enrolls a uniquely named root-versioned Agent over the explicitly non-mTLS lab HTTP bearer path, and runs real-API plus mock Playwright checks for public/authenticated Manager, login/sidebar/topbar/popover, raw node inventory, exact Fleet row, and zero mock API traffic.
- Final security review rejected the first candidate because a dash-leading `rg` expression made scanner exit 2 look like no match. A dedicated helper now uses an explicit pattern operand, distinguishes no-match from scan failure, and has isolated private-key, lab-password, bearer-token, and scanner-error negatives without canary disclosure.
- Superseding watchdog-matched project `hexdns_version_dd8d6479_25441_11929` enrolled Agent `version-agent-dd8d6479-3913`, passed 2 applicable browser cases with 2 opposite-project skips, completed the corrected artifact scan, preserved fingerprint `891d5a48...`, and independently left zero project or Agent resources. The console build/lint, 55/55 validators, strict 13/13 version check, and 10/10 Compose renders pass.
- Independent code, QA, and security reviews accepted the scan-corrected implementation and superseding run at its bounded local scope. T0391 is Done and T0392 is selected In Progress to rebuild/re-establish post-T0391 artifact parity and stable cross-layer regression.
- This is local browser/fleet QA only. It does not prove mTLS, signed Agent-version attestation, secure-cookie/BFF sessions, broad UAT, stable regression, strict RC, production, or GA. The maturity score remains `11/40 (27.5%)`; product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-13 — Stable version-regression closure

- `HDNS-T0392` added one bounded `make version-parity-regression` gate with unique run/project/Agent/image/artifact identities, a fixed lock and ports, ambient-input rejection, immutable local builder binding, bounded read-only test containers, semantic image/bundle checks, the complete API/mock browser contract subset, fail-closed artifact scanning, a pre/post source fingerprint, and exact owned-resource cleanup.
- Controlled candidates were rejected for a transient Docker tag lookup, pre-existing ignored browser output, caller-umask-dependent public metadata, and an unreachable API-mode topology action. Corrections bound the builder by immutable image ID, routed browser output under the unique work directory, wrote generated public metadata at deterministic mode `0644`, shared the guarded topology header across API/mock views, and provisioned real zone/node/TSIG fixtures through authenticated Manager APIs. No rejected candidate is pass evidence.
- Final security review found a lexical `..` escape in direct regression-mode artifact-root validation. The harness now canonicalizes that root through the shared approved-output resolver before deriving or deleting children; a destructive-canary negative proves rejection before cleanup and preservation of the escaped target. The earlier pre-fix success is superseded.
- Post-fix run `t0392-dd8d6479-52809-f62e9724b772` exited `0`. Strict source/Compose checks passed with 341 runtime-hardening findings still open; 58/58 validators and all Manager/Agent Go packages passed; fresh local `linux/arm64` Manager and console images plus a 305-artifact unsigned bundle passed internal, external-trust, and composite semantic verification; the signed desired state was verified and health-gated; browser/API regression passed 39 applicable cases with two explicit opposite-project guards; and the run-owned secret scan passed.
- The accepted manifest is `b365d0eb...`; Manager/Agent binary hashes remain `aafc7c6c...` and `70226622...`; the exact pre/post fingerprint is `58ce2840...`. The wrapper and an independent verifier found zero exact project containers, volumes, networks, image tags, bundle/work paths, or lock after exit.
- Independent code, QA, and security reviews are recorded against the final post-fix bytes. `HDNS-T0392` is Done and dependency-qualified documentation task `HDNS-T0399` is selected In Progress. The evidence is local, unsigned, downloadable-dependency, HTTP bearer/localStorage, dev-certificate, and single-platform only; it does not prove mTLS, registry provenance, signed/multi-architecture/cold-cache artifacts, broad UAT, recovery/PITR, strict RC, production, or GA.
- The maturity score remains `11/40 (27.5%)`. Stable version regression removes a Sprint-01 consistency risk but does not establish a new production DNS capability; product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-13 — Dockerized frontend-quality documentation contract

- `HDNS-T0399` sampled the actual frontend tool paths before defining the target: Make build/lint and all maintained browser entry points use host npm/npx, installed dependencies, and Chromium; the production console image builds with Bun but is not a lint/test/browser runner; no frontend unit-test script, quality Dockerfile, QA service, or wrapper exists.
- The only committed frontend lock is `bun.lock`, yet it omits declared `@playwright/test`; there is no npm/pnpm/yarn lock, exact package-manager/host-Node declaration, or digest-pinned browser image. Plain `bun install` in the production Dockerfile may update dependency resolution. T0392 remains valid bounded host-browser/image evidence, not Docker-first frontend-quality or cold-cache proof.
- The accepted target contract requires one complete frozen Bun lock; approved local image digests with implicit pulls disabled; ordered build, lint, lock-matched browser preparation, exact `e2e:full-contract` execution with `CI=true`, artifact scanning, and exact cleanup; read-only source; bounded non-root containers without Docker socket or host network; protected ephemeral credentials; a unique non-production Manager fixture; unchanged source fingerprint; and fail-closed lock/image/browser/selection/path/timeout/scanner/cleanup negatives.
- Canonical as-built, Docker, test, QA, BRD/PRD/TRD/NFR/GA, RTM, limitations, release checklist, sprint, risk, tracker, and evidence records now distinguish completed T0391/T0392 bounded proof from the absent Dockerized broad browser, cold-cache, strict RC, production, and GA gates. `HDNS-R031` records ambient-host/incomplete-lock false-reproducibility risk.
- OpenAPI is reasoned N/A: T0399 adds no Manager route, request, response, schema, persisted state, or runtime behavior. No binary, image, dependency lock, migration, database, certificate, provider, or DNS serving state changed.
- Independent documentation/technical, QA/traceability, and security reviews accepted the content boundary. Canonical docs, 521-row tracker, 386/386 traceability, 58/58 validator matrix, strict 179/179 routes, strict 13/13 version projections, 10/10 Compose renders, secret scan, and whitespace validation pass after the reviewed-worktree manifest is synchronized; 341 runtime-hardening findings remain open.
- `HDNS-T0399` is Done. T0395 is selected In Progress after its owned scope was re-anchored to existing `hexdns-console` and `scripts/quality` directories without creating placeholder files; its first cohesive implementation must create the real quality Dockerfile and wrapper and then replace directory anchors with exact paths.
- The maturity score remains `11/40 (27.5%)`. A reviewed implementation contract does not add a production DNS capability; product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-13 — T0395 source/static checkpoint and Docker authorization blocker

- T0395 now has exact implementation artifacts rather than directory placeholders: a Bun 1.3.5/Playwright 1.60.0 frozen lock, digest/platform-pinned quality Dockerfile, exact reviewed-context builder, protected local image approvals, non-root/read-only wrapper, hard 1 GiB artifact tmpfs, timed generic/exact-credential/archive scans, machine-readable build/lint/browser/run evidence, and a dedicated immutable-ID internal no-pull Manager/PostgreSQL fixture with no Agent or published ports.
- Supported `frontend-build`, `frontend-lint`, `e2e-install`, and `e2e-full-contract` paths use the Docker wrapper and never acquire images automatically. `frontend-quality-all` remains sequential even under inherited parallel Make flags. `test-uat` stays blocked because the bounded exact contract is not broad UAT.
- Static and isolated failure evidence passes 68/68 validators. Shell/Python syntax, strict 179/179 route parity, strict 13/13 version parity, and 11/11 Compose renders pass; adding the standalone test fixture changes the unclosed strict runtime-hardening inventory from the historical 341 to the current 362 findings. Code, QA, and security reviews accept only the source/static boundary.
- The live `make frontend-quality-image` acquisition/approval and `make frontend-quality-all` build/lint/Chromium/exact-contract sequence has not run: the sandbox approval service rejected the Docker action when its review model was unavailable, and no user authorization has superseded that denial. Per the orchestrator's Docker-blocker rule, T0395 is recorded Blocked with exact remediation rather than falsely Done.
- No Manager API/OpenAPI schema, migration, production database, certificate, DNS provider, or serving generation changed. Cold-cache mirrored acquisition, signed provenance, multi-architecture support, broad UAT, strict RC, production, and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-13 — T0395 bounded Dockerized frontend-quality closure

- The user explicitly authorized `make frontend-quality-image` and `make frontend-quality-all`, resolving the historical Docker-authorization blocker. The final accepted bytes use one frozen Bun resolver, digest/platform-pinned and locally approved images, exact reviewed contexts, no host frontend-tool fallback, protected credential files, hardened bounded containers, fail-closed artifact copy-out/scanning/retention, and exact owned-resource cleanup.
- Rejected candidates remain non-evidence. The initial two-worker run produced 24 pass, two flaky, and four failures after Chromium `ERR_INSUFFICIENT_RESOURCES`; the first one-worker run produced 26 pass, one flaky, and three failures; a diagnostic one-worker run produced 26 pass and four failures. Measurements disproved cgroup PID or memory exhaustion and found no shared-memory, descriptor, file-pool, or ephemeral-port exhaustion. The failures correlated with four long-lived same-page route loops, but the exact internal Chromium resource was not proven.
- The correction uses a fresh `Page` for each route and explicit hydration assertions without raising worker or resource caps. An intermediate isolated-page run was interrupted and rejected when review found context authentication initialization lacked an origin guard. The final code derives the exact allowed console origin and stores the token only there; dynamic review proved no token storage on `about:blank` or a foreign origin.
- Final run `t0395-e0cc32f7-54298`, project `hexdns_frontend_e0cc32f7_t0395-e0cc32f7-54298`, passed build, lint across 155 files with zero errors and 21 existing warnings, Bun 1.3.5/Playwright 1.60.0/Chromium revision 1223 preparation, and all 30 discovered/expected API/mock contracts with zero skipped, flaky, or unexpected results. The source fingerprint `7ba70bc84938535ad09b9c6eee824b6edfc48abf0a1e57be733b2bdd912c8fee` and context hash `2eadeb7dc745e8adafe0389ed272a1fc87f0b9773aafe52df3d728ab574c1a80` bind quality image `sha256:8583924edb2b920256204e4529ed4d9a09ee8d53aeb9eac084a7e2fb106fee07` to the reviewed worktree.
- The sanitized retained record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-e0cc32f7-54298.json`, mode `0600`, SHA-256 `20b7d2c9e0e05d38117df5f30f951a48a2b99149caf9e64d7a2c07cb2e868352`. It records zero residual project containers, networks, volumes, or runner containers, removed transient state, and unchanged source; the independent cleanup verifier also passed. The validator matrix passes 80/80.
- Independent final code, QA, resource-diagnosis, and security reviews accept the bounded implementation and runtime proof. At that checkpoint `HDNS-T0395` was Done and `HDNS-T0398` became Ready, while T0396/T0397 remained dependency-ordered Backlog. `HDNS-R031` moved to Mitigating. Separate `HDNS-T0473`/`HDNS-R032` tracks fail-open pre-hydration/unknown-role presentation; Manager RBAC remains authoritative. Potential bearer-token material in ordinary non-quality retry traces remains under T0470/R030.
- OpenAPI synchronization is reasoned `N/A`: no Manager route, request, response, schema, migration, database, certificate, provider, or DNS serving state changed. Cold-cache mirrored acquisition, signed provenance, multi-architecture/multi-browser support, broad UAT, strict RC, production, and GA remain **NO-GO / UNVERIFIED**; maturity remains `11/40 (27.5%)`.

## 2026-07-14 — T0398 source/static artifact-operations checkpoint

- T0398 now has source/static implementation for an exact five-role `linux/arm64` prebuilt-image closure: Bun, Playwright, the T0395 quality runner, its Manager fixture, and its PostgreSQL fixture. Export saves each image by source-local ID with explicit platform selection, publishes an absent private bundle atomically, and records the selected platform-manifest digest, config digest, rootfs/label identity, archive hash, reviewed source fingerprint, context, and Bun lock.
- Verification is pure and completes without Docker. It requires the manifest SHA-256 from a channel independent of the candidate. Import rejects ambient Docker selection, host-root execution, and non-local-Unix-socket contexts; requires an explicit context and daemon identity plus zero target images, containers, volumes, or user networks; reverifies before the first load; records target-local IDs separately from source-local `.Id` observations; and publishes only the three runtime approvals after portable and runtime descriptors match.
- The one-shot `make frontend-quality-offline-qualify` path additionally requires externally issued, independently hashed evidence that public egress is denied for the selected target. The current implementation binds its target/context/manifest/run identity and bounded validity window, validates exact import and inner evidence, rechecks the evidence before no-clobber outer publication, and rejects surviving harness descendants. Live evidence and zero-residue confirmation remain part of the blocked clean-target qualification. The designed retention policy keeps and reports the five imported images and their approvals; that behavior has not run on a clean target.
- Focused `FrontendQualityImageBundleTests` pass 27/27 across exact positive, malformed, tampered, stale, runtime substitution, unsafe-path, out-of-band trust, verification-before-load, clean-daemon, context/identity drift, attestation-window/binding, exact inner/import evidence, output preflight, process-group extinction, and no-clobber boundaries. The full validator suite is rerun during canonical synchronization. These simulated source/static tests do not claim a live target import or qualification.
- The real source-side export/self-verification passed for all five `linux/arm64` images at fingerprint `1739f984072fc3670f4d4e35fffa508a6efaa674b0fa990d20b7b27523a6899e`; the canonical manifest SHA-256 is `6ff103331eafa328f370a1b6eb13ebcf6a7f89565d549ca919209e794741bce9`. The PostgreSQL archive exercises the containerd save layout with auxiliary SBOM/provenance entries, an 11-layer runnable manifest, and nonempty runtime configuration. This is source export/verification evidence, not target-load or provenance-authenticity proof.
- The separately authorized same-daemon run `t0395-7bd5ac61-85663` remains supporting evidence only: quality image `sha256:a8393f670a7607b02f109b4d570e950814a8adbb80262e89d9d1c3efd83e7b81`, Manager ID `sha256:b1539aed9605a6a821a2ffb7188a57a72ad92afbc405021a0b98f2eda15cc919`, 30/30 exact contracts, zero skipped/flaky/unexpected results, lint across 155 files with zero errors and 21 warnings, scans, unchanged source, and exact cleanup. Its retained evidence SHA-256 is `cb8b88b32d9657d8219db490427caef7e65bd227c4a0cc3a1fbcc7f9827bbe57`. The populated shared Docker Desktop daemon and its network-capable acquisition phase do not prove clean-daemon transfer or public-egress denial.
- Live closure requires an initially empty disposable local-Unix-socket Docker daemon or VM using externally issued, independently hashed public-egress-denial evidence. Existing authorization does not permit privileged Docker-in-Docker, VM or firewall reconfiguration, daemon-wide cleanup, or promotion of the source/shared-daemon results. T0398 is therefore Blocked; T0396 and T0397 remain dependency-ordered Backlog; there are 57 Done rows and zero Ready rows. OpenAPI, schema, migration, database, certificate, provider, and DNS state are unchanged and reasoned `N/A`. Maturity remains `11/40 (27.5%)`; product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0368 workflow-decision contract freeze

- T0368 reconciled OpenAPI and canonical requirements around one exact approval/rejection command: a body may be omitted or `{}`; otherwise only optional string `note` is accepted; invalid input fails before a decision; authoritative permission, idempotency and requester separation remain server-side; and approval never executes DNS.
- Documentation, tracker, traceability, strict route parity and validator gates passed, and an independent contract review accepted the bounded documentation-only result. T0368 is Done without claiming runtime implementation, QA, regression or UAT.

## 2026-07-14 — T0363 workflow-decision implementation checkpoint

- Test-first Manager coverage reproduced omitted-body rejection plus trailing/null acceptance. Test-first console coverage reproduced all four `reason` payloads. The corrected Manager uses a bounded endpoint-specific decoder and the console sends `note` at all four call sites.
- Independent Manager review rejected an initial green candidate because whitespace-only input was accepted as omission, the body was unbounded and failure audit assertions were incomplete. The superseding implementation accepts only zero bytes as omission, rejects whitespace/null/type/unknown/malformed/trailing input, enforces an exact 32 KiB encoded-body ceiling with 413 above it, and proves exact audit-count immutability on failure.
- Focused corrected Manager tests, the full Manager package suite, 2/2 focused Playwright tests, focused ESLint and 32-test/8-file maintained discovery pass. Independent Manager and frontend reviews accept the bounded code; the frontend review classifies request-detail calls as source coverage only.
- The first request-detail browser attempt discovered that `/requests/:id` renders the parent table because `_app.requests.tsx` does not render its nested Outlet. New defect B0023 preserves the red evidence and gates request-detail runtime UAT; scheduling and “Approve & execute” copy remain separate existing tasks.
- The current-source Docker runner then rebuilt Manager/quality images and project `hexdns_frontend_4bac9408_t0395-4bac9408-25354` passed build, lint, Playwright preparation, scans and all 32/32 maintained contracts with zero skip/flaky/unexpected outcomes. Independent project inventory found no remaining containers, volumes or networks; retained evidence SHA-256 is `70ae7ad08ae82d2cbc7e0c3b10eed082ab0390671e0d901af6daeaf14c3cca5d`. This network-capable same-daemon run is not T0398 offline qualification.
- Independent final QA accepted the implementation/runtime evidence and bounded Dev closure after the canonical aggregate record and reviewed hashes were synchronized. T0363 and the approval/rejection portion of B0005 are Done; adversarial security, scenario QA, stable regression and UAT remain explicitly owned by T0367/T0364/T0365/T0366.
- B0023 is selected In Progress to restore the shadowed request-detail child route, and T0367 is dependency-qualified Ready. T0398 remains explicitly deferred/Blocked until a suitable clean ARM64 target exists and does not block this independent chain. Product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-14 — B0023 request-detail route closure

- The restored dynamic browser regression failed test-first on the unmodified route: direct `/requests/:id` and list-link navigation both rendered the parent list, while the independent workflow-page decision test passed. No decision mutation occurred in the failing cases.
- The production correction is limited to the parent requests route: all existing hooks remain unconditional, and the component returns its generated child `Outlet` whenever the pathname is not exactly `/requests`. The generated route tree and detail component were not changed for routing.
- The final focused 3/3 browser suite proves direct and list-link detail rendering, exact note/idempotency decision calls, breadcrumb return, preserved `All` tab selection, and local unknown-ID behavior with no decision controls or calls. Focused lint, local production build, and independent code/test review pass.
- Docker project `hexdns_frontend_4bac9408_t0395-4bac9408-33733` passed build, lint, preparation, scans and 33/33 maintained browser contracts with zero skipped/flaky/unexpected results. Independent cleanup found zero project containers, volumes or networks. Retained evidence SHA-256 is `13b3ba72edaa97c626ff24839833eb9dbb141669f6762fa65f63b5613c8aa31f`.
- Independent review also found that loading, collection API failure and a genuine unknown ID currently share the same `Request not found.` presentation. B0024 tracks that separate fail-closed but untruthful state; “Approve & execute” remains B0002/T0375. B0023 is Done and T0367 is selected In Progress. Product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0367 workflow-decision security closure

- Test-first security coverage reproduced four real defects: same-principal key reuse appended or changed a decision, raw bearer-shaped store errors reached logs, self-rejection said the requester could not “approve,” and raw Manager 500 text reached the browser.
- The accepted Manager path authenticates and enforces route-level RBAC before decoding, then keeps requester-principal separation authoritative on the server across sessions and owned API tokens, returns workflow-specific conflicts, redacts store errors, and makes Seed terminal-state behavior match PostgreSQL.
- Additive migration 020 creates a `(actor_principal_id, idempotency_key)` reservation ledger. PostgreSQL reserves the key in the same transaction as decision, request-state, audit and workflow-event writes. Exact same-principal retries now return non-mutating 409 rather than replaying the original response; full retained replay remains T0446.
- Focused Manager security tests, the full Manager suite, focused ESLint/Prettier and 10/10 focused browser cases pass. The browser matrix covers hidden controls for a non-approver plus sanitized, non-successful and non-retrying 403/409/500/AbortController-timeout behavior.
- `make lab-workflow-smoke` applied all 20 migrations, proved one ledger row and unchanged one-approval state after opposite-action key reuse, then retained the existing PowerDNS/dnsdist response and external-recursion refusal proof. This is fresh/current PostgreSQL lab evidence, not a mixed-version rolling-upgrade or timeout-after-commit proof.
- Independent security review accepted the bounded code, migration, tests and lab path. Docker project `hexdns_frontend_4bac9408_t0395-4bac9408-48888` passed build, lint across 156 files with zero errors/21 existing warnings, preparation, scans and 40/40 maintained contracts with zero skipped/flaky/unexpected results. Retained evidence SHA-256 is `7e58b10ca532fd4d9914b8957621ce8d5fb1adac71f7ea556c7bd2ddfa80ee0d`; independent cleanup found zero project containers, volumes or networks.
- T0367 is Done at bounded Security scope and T0364 is selected In Progress. T0444, T0446, B0009/T0385, B0024, T0365/T0366 and other stated gaps remain open. T0398 remains deferred/Blocked until suitable clean ARM64 hardware exists. Product/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0364 workflow-decision independent QA closure

- The final harness uses a hardened non-root read-only QA client on the existing internal-only Compose frontend network. Manager has no host-published port, the client has no backend/database access, both networks deny public egress, and credentials cross the client boundary only over standard input. Independent review accepted the trust boundary, secret handling, scenario semantics and exact cleanup behavior.
- A source-fingerprint review found that the first harness draft was outside the frontend-quality fingerprint closure. The candidate was rejected before acceptance; the harness is now an explicit fingerprint input, and a same-length `exit 0` to `exit 1` regression proves content changes invalidate image approvals. The complete validator suite passed 107/107 before the runtime proof.
- The active Docker daemon contained the declared PostgreSQL image by immutable ARM64 ID but its local tag index initially failed lookup. Reasserting the same `postgres:16-alpine` tag repaired local metadata without downloading or changing image content. The final immutable build used fingerprint `4ffd6950a2f815c7a2ab0a9aaa42c70786fc8121603823d989382a4c7429f209`, Manager image `sha256:7be3e4afd6dc9551a7743a65d3c490ad5591d4b3ccab28b20259115ddac3f714`, PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`, and QA-client image `sha256:501e39e795bb0a7eb15e619917aac88363743f460c662fe58d113c035b58b9f9`.
- `make lab-workflow-decision-qa` passed against a fresh 20-migration PostgreSQL project: 4 positive decisions, 26 strict-input/auth/requester-separation negatives, 3 non-mutating conflict responses across 5 sequence steps, 2 pre-commit client cancellations, exactly 12 denied audit events and final decision/key/audit/event counts `6|6|6|6`. Manager credential-pattern log scan, unchanged source fingerprint and exact cleanup all passed.
- Sanitized retained evidence is `.hexdns-airgap-work/workflow-decision-qa-evidence/t0364-4bac9408-1784027120-86271.json`, SHA-256 `823edafb8df2ce6a65046a8f337346a6c3541a807286c062b5277c24a806da48`. The mock provider means no DNS execution/publication claim; browser regression, role-based UAT, retained replay, restart/parallel/expiry and timeout-after-commit remain separate open work.
- T0364 is Done at bounded QA scope and T0365 is selected In Progress for stable cross-layer regression. T0366 remains dependency-gated UAT. T0398 remains the only explicit Blocked row and is deferred until an initially empty disposable ARM64 target is available. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0365 workflow-decision stable regression closure

- The first complete `make ci` attempt exposed B0025: `COMPOSE_FILE`, `COMPOSE_PROJECT_NAME` and `HEXDNS_LAB_NETWORK` were exported before static validators, so subprocess negatives inherited runtime identity and failed at the wrong guard. The corrected CI keeps all three absent through documentation/tracker/contract gates, preserves an optional caller Compose file for runtime, generates fresh project/network identities, and exports only after static validation. Its executable lifecycle regression covers hostile ambient values, success, startup collision, integration failure, security failure, exact startup/teardown arguments and scoped cleanup.
- The next full run exposed B0026 at the former failure boundary: macOS Bash 3.2 treats expansion of an empty optional array as an unbound variable under `set -u`. `agent_run` now starts with required Docker arguments and conditionally appends name/label values. A dynamic Bash 3.2 regression proves both empty and populated identity cases while preserving non-root, read-only, capability, no-new-privileges, resource, network, tmpfs and mount controls. Independent review accepted both corrections.
- Final `make ci` passed with project `hexdns_ci_4bac9408_1784028160_99853`: 108/108 validators, 179/179 fixed routes, 13/13 version projections, 11/11 Compose renders, Manager/Agent Go suites, DNS/workflow/secure-Agent/service-health/HA, redaction, security, audit, compliance, identity and secret gates. The 362 strict Compose-hardening findings remain open, browser UAT was explicitly skipped, and exact cleanup found zero project containers, volumes or networks.
- Final `make frontend-quality-all` passed run `t0395-4bac9408-6234` at fingerprint `4ffd6950a2f815c7a2ab0a9aaa42c70786fc8121603823d989382a4c7429f209` and quality image `sha256:501e39e795bb0a7eb15e619917aac88363743f460c662fe58d113c035b58b9f9`: build, lint, scans, unchanged source, exact cleanup and 40/40 maintained browser/API contracts passed with zero skipped/flaky/unexpected cases. Retained evidence SHA-256 is `c484bc026c4b863229189288e2c448e295703ecf93fe9701e1979e568dfb5194`.
- T0365, B0025 and B0026 are Done at bounded regression/tooling scope. Independent readiness review correctly refused to relabel the intercepted 40/40 aggregate as Product Manager UAT and reproduced B0002: request detail promises approval and execution while calling approval only. T0366 remains Backlog pending that correction and a distinct real-API role journey; T0379 is selected In Progress to freeze the truthful action contract before T0375 implementation. T0398 remains deferred/Blocked pending a suitable initially empty ARM64 target. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0379 truthful workflow-action contract closure

- T0379 freezes approval, rejection, scheduling, explicit due-work dispatch and execution as separate commands. OpenAPI and canonical lifecycle, ADR, PRD, FRD and NFR text now state the exact permission, state and provider-side-effect boundary for each action.
- RTM, known limitations, release checklist and the bounded evidence record preserve the executable contradictions: request detail still says “Approve & execute” while calling only approval, rejection claims an unimplemented requester notification, scheduling sends the wrong field and exposes the wrong state, and execution copy/body claims exceed the Manager contract.
- The focused semantic test first failed on ambiguous wording and passes after synchronization. Strict documentation passes for 38 documents and 12 ADRs, tracker and 386/386 traceability pass, all 109 validators pass, fixed routes remain 179/179, version projections remain 13/13, all 11 Compose sets render, secret scan and diff hygiene pass, and 362 strict runtime-hardening findings remain explicitly open.
- Independent review accepted the bounded documentation/OpenAPI result after extending the provider-invocation evidence citation through the actual call path. T0379 is Done without implementation, UAT, production or GA credit. T0375 is selected In Progress for the test-first request-detail approval/rejection copy correction; T0366/T0378 remain Backlog for distinct real-API role acceptance.
- T0398 remains the only explicitly Blocked task and is deferred until a suitable initially empty ARM64 target is available. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — B0002/T0375 truthful workflow-action implementation closure

- The test-first request-detail assertions were baked while production still promised approval plus execution, queued execution and requester notification. Project `hexdns_frontend_4bac9408_t0395-4bac9408-24484` failed those exact assertions; it was deliberately terminated with exit 143 after deterministic failure, so it is interrupted expected-red rather than a completed aggregate or pass. Exact cleanup found no residue.
- Request detail now confirms `Approve request`, explains that approval does not schedule, execute or publish, reports `Approval recorded`, and describes rejection as closing the request without applying the change while recording audit. Approval and rejection retain their exact note-only Manager calls.
- The maintained test observes approve, reject, schedule, execute and run-due routes and requires an exact one-call decision array, proving the corrected controls emit no cross-action mutation. The first formatted candidate failed and was rejected. A later 40/40 candidate was superseded after independent code review found `Request approved` inaccurate below quorum; `Approval recorded` resolved the finding.
- Final `make frontend-quality-all` passed run `t0395-4bac9408-32304`: fingerprint `33b25176dac7e12192a429d3f8cea261261b870a8c0787832f8be4b021bffb00`, quality image `sha256:d971e683eafb5210bb1b4a4e6bae79bd4a5a06ea6c99a68ffe45dd138a87ccf3`, build/lint/scans/source stability, and 40/40 contracts with zero skipped/flaky/unexpected cases. Independent cleanup confirmed zero project containers, volumes and networks. Retained evidence SHA-256 is `1c8f3be1bab6c9749798d4dae613f7a5702c8ac858369a0205d1b09ecb7c9abb`.
- Independent code, QA and security reviews accepted the exact final bytes at bounded Dev/regression scope. The aggregate intercepts Manager routes and is not Product Manager real-role UAT or provider-publication proof. B0002 and T0375 are Done; T0376 is selected In Progress for independent QA closure, while T0366/T0378 UAT, T0369 scheduling/execution UI work, B0024, production and GA remain open.
- T0398 remains the only explicit Blocked task and is deferred until suitable initially empty ARM64 hardware is available. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0376 truthful workflow-action independent QA closure

- Independent QA matched current request-detail and test SHA-256 values to the image-baked bytes, recomputed the exact frontend fingerprint `33b25176dac7e12192a429d3f8cea261261b870a8c0787832f8be4b021bffb00`, and verified the quality-image labels and retained `t0395-4bac9408-32304` evidence SHA-256 `1c8f3be1bab6c9749798d4dae613f7a5702c8ac858369a0205d1b09ecb7c9abb`.
- The 40/40 browser aggregate has zero skipped/flaky/unexpected results. Its exact action arrays cover approve/reject while observing and excluding schedule/execute/run-due, and its negative cases cover permission-hidden controls plus sanitized non-retrying 403/409/500/timeout behavior.
- A separate pinned `golang:1.22-alpine` invocation passed eight authoritative Manager decision tests plus 50 named strict-body/idempotency/store-failure subtests in 10.522 seconds. It used default networking to download Go dependencies and therefore is not clean/offline T0398 evidence. Source fingerprint remained unchanged.
- Independent exact-project cleanup again found zero containers, volumes or networks. T0376 is Done at bounded QA/regression scope and T0377 is selected In Progress for stable cross-layer regression. T0366/T0378 real-role UAT, provider/DNS publication, T0369 scheduling/execution UI, B0024, T0444, T0446, production and GA remain open.
- T0398 remains the sole Blocked task and is deferred until suitable initially empty ARM64 hardware is available. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0377 truthful workflow-action stable regression closure

- `make ci` exited 0 for isolated project `hexdns_ci_4bac9408_1784034117_44644`. It passed 38-document/12-ADR validation, 526-row tracker validation, 386/386 traceability, 109/109 validators, 179/179 routes, 13/13 version projections and 11/11 Compose renders. The 362 strict-hardening findings remain an explicit later production gate.
- Complete Manager and Agent suites passed in unit and regression phases. API fixtures, DNS, workflow, secure-Agent, service-health, HA, log-redaction, security-hardening, audit-integrity, compliance, identity and secret gates passed. Browser UAT was explicitly skipped rather than silently credited.
- CI's fail-closed content/index guard preserved fingerprint `e4853758bdba70d632ae57942a61712c1ba0bc6abdb0604b14e379c91765ae98`. CI teardown and an independent post-run check found zero project containers, volumes or networks. CI stdout was observed but not retained and is not described as a retained artifact.
- Independent review rebound current route/test hashes and incremental fingerprint to the `linux/arm64` quality image and 40/40 run `t0395-4bac9408-32304`, reconfirmed retained evidence SHA-256 `1c8f3be1bab6c9749798d4dae613f7a5702c8ac858369a0205d1b09ecb7c9abb`, and accepted the expected-red/current-pass pair as a meaningful stable regression.
- T0377 is Done at bounded regression scope. T0378 is selected In Progress to create or identify a supported real-API role UAT journey; the intercepted aggregate cannot substitute. T0366 remains Backlog for overlapping note-body UAT acceptance. T0398 remains the sole Blocked task. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0378 reconnaissance and dependency correction

- The unchanged `make test-uat` gate exited 2 with its deliberate unfinished-UAT message, preserving a meaningful expected-red rather than manufacturing acceptance from the intercepted 40/40 aggregate.
- Read-only code, Product/QA and harness reviews found no external UAT blocker, but reproduced the literal T0378 acceptance dependency: the workflow page still sends `scheduled_for`, exposes Schedule for Pending state, displays a fixed window/automatic-progress story, sends an undocumented execute body, and claims snapshot/DC1/DC2 behavior. T0369-T0373 already own that correction and evidence chain.
- T0378 is returned to Backlog behind T0372 instead of being marked Blocked or narrowly overclaimed. T0374 is selected In Progress to freeze future `scheduledFor`, Approved-only timing persistence, explicit authorized manual `run-due`, no background scheduler and bodyless immediate execute semantics before code changes.
- The proposed real-role harness remains feasible: a fresh internal-network Manager/PostgreSQL/mock-provider project can use ephemeral distinct App Owner and DNS Admin fixtures, real browser login, exact request observation, database/audit readback, scans and exact-project cleanup. It will be implemented only after the action semantics are executable.
- T0398 remains the sole external Blocked task and is deferred until suitable initially empty ARM64 hardware is available. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0374 scheduling/manual-run documentation contract closure

- Manager, Seed/PostgreSQL stores, configuration, OpenAPI and the current console were compared line-by-line. The accepted contract records Approved-only future `scheduledFor`, control-plane timing/history persistence without provider execution, no background scheduler, explicit feature-gated due-batch dispatch, and separate direct execution only after a Scheduled request is due.
- Three independent code/config, technical/security and Product/QA reviews rejected the first overclaim that due work could run only through `run-due`. The corrected bytes also disclose ignored request bodies, unbounded/duplicate/trailing schedule decoding, incomplete idempotency replay/reservation, optional-summary quorum enforcement, flag-conditional stale blocking and the standard lab's disabled scheduler.
- The focused static regression, 526-row tracker validation, 386/386 traceability, 179/179 OpenAPI route parity, 109/109 validator suite and diff hygiene pass at the accepted checkpoint. This is documentation/OpenAPI/static-test credit only: T0369-T0373 still own executable UI, operations, QA, regression and role-UAT evidence.
- T0374 is Done and T0369 is selected for a meaningful test-first browser/API correction. T0378/T0366 remain Backlog for real-role UAT. T0398 remains the only external Blocked task and is deferred until suitable initially empty ARM64 hardware is available. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — B0001/T0369 scheduling/manual-run implementation closure

- Docker expected-red project `hexdns_frontend_4bac9408_t0395-4bac9408-66269` reached the browser and reproduced four material client defects: Pending scheduling visibility, missing Approved scheduling, early future execution and missing approval-note projection. Its fifth case used an invalid Auditor fixture and was rejected, so this run is retained only as partial expected-red evidence and never as a completed aggregate.
- The bounded implementation now schedules only Approved requests with exact future `scheduledFor`, sends zero-byte unschedule and execute requests, prevents future Scheduled execution, re-evaluates due state without navigation through a cleaned-up bounded timer, preserves Manager approval notes, and removes background-scheduler, bypass, notification, snapshot, topology and publication claims. UI permissions and timing remain convenience checks; Manager RBAC, state, time, feature flags and idempotency remain authoritative.
- A 45/45 candidate run `t0395-4bac9408-69151` was superseded after independent review found that the future-to-due control did not update without navigation. The timer-corrected focused Playwright Clock test passed 6/6, focused lint/build passed, and a full Manager `go test ./...` passed in an immutable local ARM64 Go image after using an executable, sufficiently sized ephemeral build workspace.
- Final `make frontend-quality-all` passed run `t0395-4bac9408-72782` at fingerprint `d85a48ae21d7c4f45e3016a5c05ee62009907b0dec349401d30e525aee368418` and quality image `sha256:39b5c2055cc6176426879f21cb01b79590d40a620130b4ddca0f478d13fd344b`: build, lint, preparation, artifact/browser secret scans, source stability and 46/46 browser/API contracts passed with zero skipped/flaky/unexpected cases. Retained evidence SHA-256 is `e9273295a67034bb4b17eb57a62dcd5d30c9c1efbf71963116085da4efa54a80`, mode `0600`; exact-project cleanup found zero containers, volumes or networks.
- Independent code, QA and security reviews accepted the exact final bytes at bounded Dev scope. Durable replay, strict Manager request-body decoding, endpoint-specific failure QA, browser-session hardening, audit/rollback UI evidence, quorum/stale semantics, real-role UAT and provider/DNS publication remain separately tracked.
- B0001 and T0369 are Done. T0373 is selected In Progress for fresh Docker-first operational evidence, followed by T0370 QA, T0371 regression and T0372/T0378 real-role UAT. T0398 remains the sole hardware Blocked task and is deliberately deferred until a suitable initially empty ARM64 target exists. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0373 scheduling/manual-run operations closure

- The new `make lab-workflow-schedule-ops` target creates a unique fresh 20-migration Manager/PostgreSQL project with immutable locally approved images, pulling disabled, internal-only networks, no Manager host port, and a non-root read-only capability-dropped operations client. Distinct requester/operator credentials remain in private temporary files and are scanned by exact value in Manager logs.
- Final run `t0373-4bac9408-1784042536-90724` proved schedule/unschedule persistence without execution, `SCHEDULE_NOT_DUE` before the timestamp, no execution from time passing, explicit due direct execution, disabled `run-due`, database persistence and mock-projection reset across Manager restart, a bounded two-second no-auto-run observation, and enabled explicit due-batch dispatch. PostgreSQL, workflow-event, audit and mock-provider assertions passed; the exact project left zero containers, volumes or networks.
- The first complete candidate was superseded when documentation review found missing Docker evidence-context fields. A focused expected-red validator drove command/result, timestamp/duration, branch/dirty, Compose/flag, readiness, totals/failure and diagnostic metadata into the machine JSON. The final retained artifact is mode `0600`, SHA-256 `e71d935478d724d5bbd839fee0fa9de801a55ad4cc8f15d12a437184a146517b`, at source fingerprint `339aee50cf53b010de4e31251e0d65ae913ae0fe0e09a3a59c51049fe975d494`.
- Independent code, API/SQL, security and final evidence reviews accepted the bounded control-plane proof. Final `make frontend-quality-all` run `t0395-4bac9408-92780` passed build/lint/preparation/scans and 46/46 contracts with zero skipped/flaky/unexpected results; retained evidence SHA-256 is `bf06326b692f4bbeff43f287d908ca35ebe5a813ab6c948c7637be5855e25dee`, and independent cleanup again passed.
- The provider was process-local mock only; no PowerDNS, dnsdist, Unbound, Agent, DNS publication, propagation, production, release, GA, offline or T0398 ARM64 credit is claimed. T0373 is Done and T0370 is selected In Progress for strict malformed/forbidden/conflict/timeout/failure endpoint QA, followed by T0371 regression and T0372/T0378 real-role UAT. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-14 — T0370/T0371 corrected candidate and runtime hold

- T0370 test-first Manager, PostgreSQL and browser work now covers strict `scheduledFor` decoding, zero-byte unschedule/execute bodies, Approved/Scheduled/due-state enforcement, route RBAC ordering, conflict-only compare-and-swap behavior, bounded global due dispatch, cancellation before execution, sanitized browser failures, pre-request action locks and exact UI state reconciliation. The QA harness also corrected its cancellation predicate and row-lock mode after controlled candidates exposed false selection and foreign-key blocking risks.
- Runtime candidate `t0370-4bac9408-1784051093-27646` passed its 56 scenario assertions against a fresh 20-migration database, but final evidence review rejected the retained JSON because the operations and QA clients were labelled `healthy` despite having no Docker healthcheck. Both harnesses now emit `running_and_exec_verified`, and a static regression rejects future health overclaims. The rejected artifact is historical diagnostic evidence only and cannot close T0370.
- T0371's stable regression recipe is implemented in `test-regression`: after the existing backend, contract, DNS, Agent and HA prerequisites, it clears CI-owned Compose identity and invokes the scheduling QA harness. Static regressions prove the direct promotion and fingerprint coverage. T0371 remains Backlog behind T0370, and no current-fingerprint CI pass is claimed.
- Current static gates pass: docs `38` plus `12` ADRs, tracker `526` rows, traceability `386/386`, validators `113/113`, routes `179/179`, versions `13/13`, Compose renders `11/11`, secret scan clean and `git diff --check` clean. The reviewed incremental worktree fingerprint is `39ffb2eee72a75427401092df9aad818f6b458578326d565097125e7d61e2d42`; the `362` strict runtime-hardening findings remain open.
- The active `desktop-linux` ARM64 daemon is reachable, has zero containers and no named image references. The retained image-transfer bundle is tied to an older source fingerprint, and loading its archives restored platform data without the exact multi-architecture digest references required by the fail-closed runtime scripts. An exact pinned PostgreSQL digest pull stalled and was terminated by its exact PID; no floating tag or substituted image was accepted.
- Fresh T0370 endpoint QA, the final browser aggregate and the full T0371 CI regression therefore remain pending until the exact pinned fixtures are reacquired or a current-source bundle is supplied. This local runtime hold does not convert static work into runtime evidence and does not change the separately deferred clean-target T0398 qualification. T0370 remains In Progress, T0371 remains Backlog, T0398 remains the sole tracker row marked Blocked, and product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0384 record-publication documentation contract closure

- Code/config review traced record create/update/disable through authoritative `records:write` handlers into Seed/PostgreSQL store operations. PostgreSQL commits the record and audit in one transaction; none of those CRUD handlers call the DNS provider or create a workflow request.
- OpenAPI and canonical lifecycle, as-built, TRD, RTM and limitations now separate three current boundaries: Manager-only CRUD, guarded compatibility `/dns/apply`, and separately guarded workflow execution. They also distinguish the stored Manager record status `active` from target serving-state Active, which requires later independent DNS evidence.
- The review corrected a configuration nuance instead of repeating the old blanket default claim: the Manager binary and Compose interpolation fallback disable direct apply, while the maintained base lab and on-prem `.env.example` explicitly enable it for bootstrap/compatibility use.
- The focused static test failed first on the missing OpenAPI boundary and passes after synchronization. Complete static gates pass with docs `38` plus `12` ADRs, tracker `526` rows, traceability `386/386`, validators `114/114`, routes `179/179`, versions `13/13`, Compose `11/11`, secret scan and diff hygiene. The `362` strict runtime-hardening findings remain open.
- T0384 is Done at documentation-contract scope only. The record drawer still contains `Record applied`, propagation and unsupported approval copy; T0380 owns the test-first production correction. T0370/T0371 runtime acceptance remains on hold for exact pinned fixtures, T0398 remains the sole tracker row marked Blocked, and product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0380 truthful record-publication implementation candidate

- A new API-mode browser contract was registered before production edits. Its expected-red run reached the real record drawer and failed on the immutable baseline's unsupported approval-queue copy, establishing that the test could detect the defect.
- The current candidate labels create, edit and disable as Manager control-plane persistence only, states that DNS publication is a separate authorized action, describes risk as a browser estimate, removes reason/ticket controls that were never submitted, and gives edit/disable icon controls explicit accessible names. The distinct publish control and its separate API path remain intact.
- The focused browser contract passes `1/1` on the exact current bytes and proves request bodies, bearer/idempotency headers, create/edit/disable outcomes, a visible separate publication control and zero workflow/provider mutation calls. Focused ESLint passes, the local client/SSR production build passes, and the maintained aggregate discovers `68` tests in `10` files.
- The synchronized checkpoint passes documentation (`38` documents and `12` ADRs), tracker (`526` rows), traceability (`386/386`), validators (`114/114`), fixed routes (`179/179`), version projections (`13/13`), Compose renders (`11/11`), secret scan and diff hygiene. Its incremental worktree fingerprint is `3800e46e58ce983b8c2c501206a40a0734d6dd6777b6e969a0376497a3347c7c`; the `362` strict runtime-hardening findings remain open.
- These are bounded local implementation checks. Exact Dockerized aggregate and independent QA evidence remain pending because the active daemon lacks the required immutable pinned fixture references. T0380 therefore remains In Progress and receives no release, UAT, provider-publication, DNS-response, production or GA credit.
- T0370/T0371 retain their separate current-fingerprint runtime hold, T0398 remains the sole tracker row marked Blocked and is deferred for a suitable initially empty ARM64 target, and product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0024 request-detail source-state implementation candidate

- A dedicated API-mode browser contract was added before production edits. Against the unchanged route, all `3/3` cases failed because loading and terminal collection failure rendered `Request not found.`, and a genuinely unknown ID lacked successful-source context.
- Request detail now renders an accessible loading state, a sanitized Manager failure with explicit retry, or not-found only after the collection loaded successfully. Approval, rejection and rollback controls are absent until a real request is present. API failure takes precedence over retained query data, preventing a failed refresh from being represented as current source-backed state.
- The corrected focused state suite passes `3/3`; the combined state plus existing decision suite passes `13/13`, proving the new fail-closed states do not regress exact authorized decision bodies. Focused ESLint, Prettier, client/SSR production build and `71`-test/`11`-file discovery pass.
- The synchronized checkpoint passes documentation (`38` documents and `12` ADRs), tracker (`526` rows), traceability (`386/386`), validators (`115/115`), fixed routes (`179/179`), version projections (`13/13`), Compose renders (`11/11`), secret scan and diff hygiene. Its incremental worktree fingerprint is `d39a5f36140eb8e33ede7e58ee5e742d5b7299f9ff3e71d0e78ba37a196473b8`; the `362` strict runtime-hardening findings remain open.
- A host aggregate was attempted transparently: `48/71` intercepted/mock tests passed, while `23` Manager-dependent tests failed solely at readiness with `ECONNREFUSED 127.0.0.1:18080`. It is a failed incomplete aggregate, not regression or acceptance evidence. Exact Dockerized Manager-backed aggregate and independent QA remain pending immutable pinned fixtures; B0024 stays In Progress rather than Blocked.
- No Manager, database, provider or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0389 actor authorization-field documentation contract closure

- Code/config review established that Manager `scopes` are credential restrictions, not effective grants: human sessions receive an empty list and API-token scopes can only narrow role grants. The frontend and release fixtures instead expect `actorType`/`permissions`, so a simple frontend rename to `scopes` would be semantically wrong.
- The accepted target retains canonical `type`, retains `scopes` as restriction metadata, and adds Manager-computed `permissions` as the deterministic intersection of role grants and token scopes. Fine-grained browser convenience gates must fail closed on missing or malformed permissions; protected Manager routes continue recomputing authorization and never trust the projection.
- The focused validator first failed because no actor-field contract existed and passes after OpenAPI current-runtime description, trust boundary, PRD/FRD/TRD, RTM, as-built, limitations, release checklist and bounded evidence were synchronized.
- Static gates pass: `38` documents plus `12` ADRs, `526` tracker rows, `386/386` traceability, `116/116` validators, `179/179` fixed routes, `13/13` version projections, `11/11` Compose renders, secret scan and diff hygiene. Fingerprint `310407e7a35cedce37e3b4965403c5d38a4f95bc6b18c11ffeda2aa2917bf5d3`; `362` strict-hardening findings remain open.
- T0389 is Done at documentation-contract scope only. It changes no runtime actor, frontend parser, session, API token, database, provider or DNS state. T0385 owns implementation, T0388 security, T0386 independent QA and T0387 regression. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0385 actor authorization-field implementation candidate

- A dedicated API-mode browser contract was registered before production edits. Expected-red reproduced two material defects: an API token carrying a DNS Admin role but only `requests:read` effective permission still saw approval controls, and an actor response missing `permissions` remained authenticated. The eligible approval-permission case passed, proving the test distinguished positive from negative behavior.
- The current source candidate adds a deterministic Manager permission inventory and effective role/scope intersection, serializes it separately from credential `scopes`, keeps protected-route authorization on trusted roles/scopes, and updates OpenAPI. The frontend strictly decodes `type`, `roles`, `scopes` and `permissions`, clears malformed API-mode sessions, and requires exact approval or DNS-apply permission for request-detail decision controls.
- Focused actor tests pass `3/3`; the impacted actor, record, request-detail and workflow browser aggregate passes `44/44`. Frontend client/SSR build passes and lint exits zero with 22 warning-class findings and no errors.
- Manager compilation/tests did not run: no host Go/gofmt is installed and the ARM64 daemon has no cached `golang:1.22-alpine` or exact pinned Manager/frontend fixtures. No network/floating-image substitution was accepted. Other role-only convenience gates remain for T0388 review, and independent QA/regression remain open.
- Synchronized static gates pass: `38` documents plus `12` ADRs, `526` tracker rows, `386/386` traceability, `116/116` validators, `179/179` fixed routes, `13/13` version projections, `11/11` Compose renders and diff hygiene. Incremental fingerprint before evidence-only synchronization is `9e0dae8deb8d03d5c54e6913134c137a7dc5fa95bad64b133583b3bb0db6ec7f`; `362` strict runtime-hardening findings remain open.
- T0385 stays In Progress and receives no Manager runtime, Docker aggregate, independent QA, UAT, production, release or GA credit. The candidate changes no database schema, provider state, Agent state or DNS serving generation. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0016 compliance-evidence truth implementation candidate

- A focused API-mode test was registered before production edits. Its first expected-red run received an explicit Manager compliance fixture but proved the page ignored source counts/policy and rendered fixed walkthrough evidence such as `MFA 6/6 admins` and a fixed verified-chain timestamp.
- The corrected Security & Compliance API view renders only Manager compliance-summary and audit-integrity fields, explicitly distinguishes evidence not reported by the Manager, fails without mock substitution while loading/unavailable, and relabels the report mutation as a redacted report snapshot rather than a downloadable bundle.
- A second expected-red case then proved the workflow request panel still generated SHA-256/Blake3 values plus Merkle/WORM/retention/DC proof. API mode now renders only Manager-returned request metadata; the generated proof remains confined to explicitly labelled mock walkthrough mode.
- The final focused evidence suite passes `2/2`; the impacted actor/evidence/record/request/workflow/mock aggregate passes `47/47`. TypeScript no-emit, client/SSR production build and lint pass, with the same `22` warning-class lint findings and zero errors. OpenAPI now publishes every compliance-summary field emitted by Manager source.
- Exact gates were retried and remain unavailable: `make frontend-quality-image` stopped because the local PostgreSQL fixture is absent, and `make frontend-quality-all` stopped because the Manager fixture lacks a current local approval record. No floating/network/stale substitute was accepted. These are preflight/fixture failures, not product-test failures.
- B0016 stays In Progress pending exact pinned Docker execution and independent QA. The candidate changes no Manager handler, authorization, database, provider, Agent or DNS serving state. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0443 mock-authentication isolation implementation candidate

- The production-build defect was reproduced before correction: `VITE_HEXDNS_API_MODE=mock VITE_HEXDNS_USE_MOCKS=true npm run build` exited zero and created a mock-enabled production bundle.
- Runtime mode parsing now rejects invalid booleans, invalid modes and conflicting mode/boolean configuration. Development servers retain their walkthrough default, while production builds default to API mode and reject explicit mock mode before bundling. Rejected values are not included in errors.
- The new `mock-isolation.spec.ts` runs in both Playwright projects. API mode exposes no role selector or demo authentication; the current unauthenticated deep link redirects with zero Manager requests. Mock login/deep-link/refresh creates no Manager token, performs zero `/api/v1/` calls and retains the persistent mock indicator.
- The focused suite passes `2/2`; the impacted actor/compliance/record/request/workflow/mock regression passes `49/49`. TypeScript no-emit, default and explicit API client/SSR builds, and lint pass; lint retains `22` warning-class findings and zero errors. Chromium inspection of the default production output shows Manager authentication, zero mock role selectors and zero Manager calls on login-page load.
- Four unsafe build cases now fail with their expected generic errors: explicit mock, conflicting API/mock flag, invalid mode and invalid boolean. Deliberately distinctive rejected values did not appear in output.
- Exact gates were retried and stopped before product assertions: `make frontend-quality-image` lacks the local PostgreSQL fixture, and `make frontend-quality-all` lacks a current local approval record for the frontend Manager fixture. No floating/network/stale substitute was accepted.
- Canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 77 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 fixed routes, 13/13 version projections, 11/11 Compose renders, secret scan and diff hygiene. The 362 strict runtime-hardening findings remain open; the reviewed frontend-quality input fingerprint is `c817b7a00f01f46ca78089398b2ad3eae92665f653908be3bd17128bba1c1cc7`.
- T0443 moves from Backlog to In Progress. Exact pinned Docker execution and independent QA remain open; no database, Manager, provider, Agent or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0445 truthful source/evidence badge implementation candidate

- The new contract was expected-red before production edits: both API/mock badges lacked `data-evidence`, and API zones advertised `PowerDNS authoritative` without serving-state evidence.
- Source origin is now separate from evidence state. Explicit route metadata resolves API/Walkthrough/Static and Observed/Stale/Historical/Unverified/Foundation; unknown routes fail closed to Static / Unverified. Invented live, authoritative, indexed-live, heartbeat-live and audit-chain claims were removed.
- The Manager envelope timestamp is response creation time, not an underlying observation timestamp. Operational API pages therefore remain Unverified; audit is Historical; capability pages are Foundation. Missing/invalid timestamps, invalid windows and excessive future skew fail closed, and only API / Observed metadata is action-eligible without replacing Manager RBAC.
- Focused source/freshness coverage passes `4/4`; impacted actor/compliance/mock/record/request/workflow/source regression passes `53/53`; the expanded mock crawler covers all `17` certified routes with zero Manager traffic; full-contract discovery is `82` tests in `15` files. Typecheck and production client/SSR build pass; lint exits zero with `21` existing warning-class findings.
- Exact gates remain at fixture preflight: `make frontend-quality-image` lacks local PostgreSQL and `make frontend-quality-all` lacks an approved frontend Manager fixture. No substitute was accepted. The pre-documentation frontend fingerprint is `59dee6f1f16eb1706241977a6d92ee5dcd1d4c6f5e0e135bd7832a3ecd17e6ae`.
- Canonical synchronization passes `38` documents plus `12` ADRs, `526` tracker rows with `77` Done and zero Ready, `386/386` traceability, `116/116` validators, `179/179` fixed routes, `13/13` version projections, `11/11` Compose renders, secret scan and diff hygiene. The `362` strict runtime-hardening findings remain open.
- T0445 moves from Backlog to In Progress. Canonical Manager observation/freshness metadata, exact Docker API crawl and independent QA remain open. No Manager, database, provider, Agent or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0010 RRset sibling-preservation implementation candidate

- Immutable baseline `dd8d64790f7b958670e44a11031c146f7dda704d` was exported read-only under `/tmp` and given a minimal external regression. The expected-red test failed exactly because `providerRecordSet` returned only `10.30.10.21` from the two-value `api A` RRset; PowerDNS `REPLACE` would treat that singleton as the complete set.
- Current provider conversion groups active scalar Manager records into one canonical owner/type RRset with a single TTL and sorted unique values. Disabled records are excluded; inconsistent sibling TTLs fail closed without value disclosure.
- Whole-zone/direct upsert and direct/workflow/rollback add/remove now compute complete after-state. Deleting one scalar value replaces the RRset with remaining siblings and deletes only when none remain. Sequential same-RRset workflow items project earlier successful desired mutations, with an explicit zone filter.
- Senior review added an expected-red cross-zone case: before the filter, a prior `z1` mutation contaminated a `z2` RRset; after the one-line correction it passes. Owner/type moves fail closed because safely changing two RRsets requires the still-missing zone change-set transaction.
- Final focused coverage passes `8/8`; exact `make test-manager`, `make fmt-check` and `make lint` pass. The first broad Manager run exposed a pre-existing actor serialization regression (`scopes: null`); `actorFromUser` now emits canonical array fields and the full Manager suite passes.
- Canonical synchronization passes `38` documents plus `12` ADRs, `526` tracker rows with `77` Done and zero Ready, `386/386` traceability, `116/116` validators, `179/179` routes, `13/13` version projections, `11/11` Compose renders, secret scan and diff hygiene. The initial docs run correctly rejected the unallowlisted Sprint 02 evidence path; after the exact validator allowlist/hash update it passed. Fingerprint: `e5ca49688ae7f3a42408503813211a89c24839f35910c343a048c9c3b816fb83`; `362` hardening findings remain open.
- B0010 moves from Backlog to In Progress, not Done. Zone generation/hash schema and API, stale `409`, live fresh-PostgreSQL/PowerDNS independent QA, A/AAAA/TXT/MX/SRV authoritative-query coverage, observed activation and newer-generation forward recovery remain absent. No migration, production provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0010 versioned canonical hash foundation

- ADR-0022 and the current schema/API were reviewed before implementation. Persisting a standalone generation without the required desired-state/outbox transaction would create a misleading counter, so this bounded continuation implements only the shared deterministic hash prerequisite.
- The final canonical-vector test was run against an immutable `dd8d64790f7b958670e44a11031c146f7dda704d` Manager archive. Expected-red failed because all four canonical APIs were absent; the external test copy SHA-256 was `835f02c6457a59d742f0f15efb98da0c7eed324289ca12938527d1f261df6c62`.
- `hexdns-dns-v1` now normalizes every supported record type, canonicalizes owner/type/TTL/complete values, removes duplicates, sorts deterministically, and computes compact UTF-8 JSON SHA-256 RRset and desired-zone hashes. Standalone empty targets represent explicit delete intent; complete zone snapshots reject empty/duplicate RRsets and malformed state.
- Current focused coverage passes six top-level tests plus thirteen named normalization/failure subtests. Stable RRset and zone vectors are `38f7b8858a2d70cf1af987686d4ad5d97065a4275f522b2dd1559b9b3f08f721` and `2ac17717423aea6efc5ca76d8b77eef63b2d47fe831eed5dbe747959d17db114`. Exact `make test-manager`, `make fmt-check` and `make lint` pass after the final review change.
- The hash is a content identity, not a signature, MAC, secret-encryption control or serving proof. It is intentionally not wired into provider execution before generation/outbox persistence exists; no database migration, provider mutation, Agent state, certificate or DNS serving state changed.
- Final synchronization passes `38` documents plus `12` ADRs, `526` tracker rows with `77` Done and zero Ready, `386/386` traceability, `116/116` validators, `179/179` routes, `13/13` version projections, `11/11` Compose renders, secret scan and diff hygiene. The `362` strict hardening findings remain open; reviewed fingerprint: `456ba153da6655b95c155146310372a3e39a3a77300d181ce1c397c936cba800`.
- B0010 remains In Progress. Hash persistence/API exposure, Agent/observer vectors, generation allocation, stale `409`, no-op allocation proof, live PostgreSQL/PowerDNS independent QA, observed activation and newer-generation recovery remain open. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0012 supervised Agent reconciliation candidate

- Baseline reconnaissance confirmed that the no-command Agent served only local HTTP endpoints and desired-state work required explicit `poll-once`. Focused tests were added first; the pinned Go 1.22 expected-red run failed to compile on the absent loop, jitter, restart-decision, polling-config and persisted-attempt APIs.
- The current candidate starts HTTP health/preflight/metrics and continuous reconciliation together in no-command/`run` mode, polls immediately, applies configurable bounded jitter plus exponential retry, resets after success and stops on context cancellation from `SIGINT`/`SIGTERM`. `poll-once` remains backward-compatible and treats Manager unavailability as a nonfatal one-shot result.
- Local state now persists through a `0600` temporary file, file sync, atomic rename and directory sync without following a pre-existing `state.json` symlink. A mutating activation checkpoints its pending version/phase. Completed and dry-run versions are not repeated; a restart clears an interrupted apply without reactivation only when both active manifest and LKG match, while uncertain partial state blocks for manual recovery.
- Review corrected three adjacent safety defects: dry-run no longer leaves a false pending marker or invokes service actions; explicitly disabling the health gate no longer turns a successful apply into failure; and listener creation/closure removes the daemon shutdown-startup race. Manager calls, service validation/actions, probes, health reports and heartbeats receive the reconciliation context.
- Current focused reconciliation/state/config tests pass; the complete Agent suite passes every package; Agent `go vet` passes. Integration tests cover completed-version suppression, active-plus-LKG restart completion without reapply, dry-run suppression/no pending marker, disabled-health-gate success and prompt cancellation.
- The broad checkpoint passes repository-wide tests, Agent build, format, lint, docs, tracker, strict contract, secret and diff gates: 38 documents plus 12 ADRs, 526 tracker rows with 77 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions and 11/11 Compose renders. The 362 strict-hardening findings remain open; reviewed frontend-quality input fingerprint: `456ba153da6655b95c155146310372a3e39a3a77300d181ce1c397c936cba800`. Initial non-escalated build/format attempts stopped at Docker-socket authorization before compilation; authorized serial reruns passed.
- B0012 moves from Backlog to In Progress, not Done. No production Agent image/profile, non-root runtime, typed service gateway, effective PowerDNS/Unbound/dnsdist activation/read-back, signed monotonic inbox/highest-seen/fencing protocol, independent outage/crash QA, serving-continuity proof or release evidence exists. No Manager database, provider, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0013 Agent trust and certificate-rotation candidate

- Expected-red tests reproduced an embedded-key trust override, missing required-mTLS construction and node scope, missing/stale/overlong desired-state times, unsafe security configuration, invalid certificate/key and symlink storage, caller-selected CSR Subject/SAN identity, absent previous-fingerprint overlap, unsafe overlap bounds, mixed-case auth-mode inconsistency and unknown Subject-OID injection.
- The bounded source candidate makes a configured Agent Ed25519 key authoritative, requires nonce plus exact node scope, bounds issue age and issue-to-expiry duration, strictly parses security configuration, normalizes auth mode and fails closed when explicit mTLS material is missing or invalid. Bearer remains the default; `auto` over the HTTP-only lab remains compatibility-only and is not mTLS.
- Manager enrollment and renewal bind Common Name and the complete DNS SAN set to the requested/authenticated hostname, rejecting alternate/extra standard or unknown identities. Agent storage validates local key match, current validity, Manager CA chain and client-auth usage before synced per-file atomic rename that replaces rather than follows a destination symlink.
- Migration 021 adds fingerprint-only bounded previous-identity overlap. The Manager transaction records the prior fingerprint and activates the new one together; source tests prove immediate old-identity retry, expiry rejection and disabled-node rejection. The configured overlap is strictly bounded to 1..1440 minutes.
- Review-driven edge cases were corrected before checkpoint acceptance: desired validity may not exceed the maximum age, mixed-case `MTLS` is normalized, unknown Subject OIDs are rejected, and a positive pinned-key signature path is covered. The final repository-wide `make test` passes every Manager and Agent package, including the static gap-free migration/schema check; both builds, formatting, vet and changed Bash syntax pass.
- Final synchronization passes `38` documents plus `12` ADRs, `526` tracker rows with `77` Done and zero Ready, `386/386` traceability, `116/116` validators, `179/179` routes, `13/13` versions, `11/11` Compose renders, secret scan and diff hygiene. The `362` strict-hardening findings remain open; reviewed fingerprint: `bd8fd542f8ea406d8ca6ca3cdf8ba3d703825c9362daa59907658a162b69050f`. No running containers remain.
- Live PostgreSQL/TLS evidence is unavailable on this machine: the isolated Compose attempt found no local `postgres:16-alpine` image, was interrupted before database startup, and its exact project was removed. No live migration, handshake/reconnect, response-loss, independent QA, UAT, release or GA credit is claimed.
- B0013 moves from Backlog to In Progress, not Done. Production still lacks mandatory mTLS/signing/expiry, a durable highest-seen generation/hash with epoch/lease/fence, one-generation certificate-plus-CA activation, supervised renewal, reconnect-before-retirement, revocation/cleanup, key policy, custody and CA rollover. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0006 version-fallback defect disposition

- Tracker review found B0006 was a stale duplicate defect rather than open implementation. The already accepted T0390 Dev, T0391 public/fleet/browser QA, T0392 stable regression and T0393 artifact/Ops chain collectively satisfies its exact acceptance layers against immutable source baseline `dd8d64790f7b958670e44a11031c146f7dda704d`.
- Strict current-source version consistency still passes `13/13` projections with zero known deviations and zero errors. Supported release builds derive Manager, Agent, console/package, OpenAPI, image and bundle identity from root `VERSION`; direct source binaries report the explicit `development` identity rather than silently falling back to a stale release.
- B0006 is Done after rebinding its real code, tests, docs, review and recovery evidence. Registry provenance, signing, multi-architecture and cold-cache offline qualification remain separate B0007/T0398 release work and product/release/GA remains **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0003 record-publication defect disposition

- The current T0380 source candidate already contains the bounded B0003 correction: record create, edit and disable report Manager control-plane persistence only, unsent approval controls are absent, and the distinct authorized publication command remains separate.
- The focused API-mode browser contract previously reproduced the baseline approval/propagation claim and now passes exact request-body, bearer/idempotency-header, truthful-copy and zero-workflow/provider-side-effect assertions.
- B0003 moves from Backlog to In Progress, not Done. The exact pinned Docker aggregate, independent QA, stable regression and UAT remain unavailable with the current frontend fixture set. No provider, Agent or DNS serving-state claim is made.

## 2026-07-15 — B0018 ACME DNS-01 exact-propagation candidate

- Source review found that ACME propagation used substring search across the provider-export line. A focused expected-red test proved false success for both a longer value containing the expected prefix and a value containing the expected suffix. Review added a second expected-red edge: a non-TXT record with a `TXT` token in its RDATA was also misclassified.
- The current parser selects TXT RDATA at the exact normalized owner, decodes quoted PowerDNS output, preserves unquoted mock output and requires exact logical-value equality. Malformed quoted output fails closed.
- A separate short-timeout expected-red test measured about 2.01 seconds for a requested 25 milliseconds. Poll waits are now capped by time remaining; both focused propagation tests pass together in about 35 milliseconds.
- The same focused test passes after correction. The value remains absent from responses/logs/audit, and existing exact-zone authorization and TXT-only boundaries are unchanged.
- B0018 moves from Backlog to In Progress, not Done. Direct Manager-record/provider mutation still lacks a durable generation/outbox, Agent fencing, atomic failure recovery, independent authoritative-query QA, UAT and production evidence. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0009 unknown-role fail-closed correction

- The existing T0385 candidate correctly separated Manager-computed effective `permissions` from credential restriction `scopes`, but review found that `roleFromActor` returned the demo Platform Admin default for every unknown role string.
- A fourth focused actor-contract browser test failed expected-red because an actor with `Custom Observer` and only `security:read` reached the Platform Admin `/security` surface. Manager RBAC remained authoritative, but the frontend convenience boundary overexposed the route map.
- Exact built-in Manager role names now map deterministically; empty, unknown, custom and lookalike roles map to `Unmapped Manager role` with no sections, routes or dangerous-action capabilities. The focused suite passes 4/4; TypeScript, production client/SSR build and lint pass with 21 existing warning-class findings and zero errors.
- B0009 moves from Backlog to In Progress, not Done. Exact pinned Docker aggregate, broader permission-to-route mapping, independent QA/regression, T0388 security acceptance and UAT remain open. Backend authorization was not weakened, and no database, provider, Agent or DNS serving state changed.
- Final available gates pass: repository-wide Manager/Agent tests, both builds, Go formatting/vet, focused 4/4 actor browser tests, TypeScript, frontend client/SSR build, lint with zero errors, docs, tracker, traceability, 116/116 validator self-tests, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `5fd20a9480f61255e9e7a4716d97d3757354f1bc41d8885eb13ced5fc129c802`; `362` strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 effective-permission route parity continuation

- A fifth actor-contract case was registered before production edits. The prior 4/4 cases passed, while a DNS Admin API token narrowed to `requests:read` still entered `/zones` and retained the Zones navigation item because route/sidebar gates considered only its role label.
- API-mode route rendering and sidebar items now use the same role-prefix check intersected with Manager-computed effective permissions. The requests-only credential keeps Overview/Workflow/Change Requests but receives the forbidden panel for `/zones`; unknown permission mappings fail closed. Mock role walkthrough behavior is unchanged.
- The focused expected-red/current sequence is nonzero then 5/5 pass. The intercepted actor/compliance/record/request/source/workflow API aggregate passes 50/50; the existing mock role visibility/matrix passes 13/13. TypeScript no-emit, Prettier check, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- This is a frontend convenience correction only. Manager `requirePermission` remains authoritative, and no session format, database, provider, Agent, certificate or DNS serving state changed.
- B0009 stays In Progress pending the unavailable exact pinned Docker aggregate, independent QA/regression, T0388 security acceptance and UAT. Page-internal coarse gates, aggregate-page partial permission states, custom-role UX and the separate T0444 BFF/session-cookie target remain open. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `3b030fc81d4c1065e010e0dd95d113293a02247b2d8ed26fa262a521f5f89d17`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 workflow action-permission parity continuation

- Two page-internal browser cases were added before production edits. The existing 37 decision/schedule cases passed; the new requests-only DNS Admin cases failed because Approve and New request were still exposed by role-only `ROLE_CAN` flags.
- Workflow creation now requires `requests:write`, approve/reject requires `approvals:approve`, and schedule/unschedule/execute/rollback requires `dns:apply` in API mode. Mock mode retains its existing role walkthrough, and Manager remains the authoritative enforcement boundary.
- The two focused cases pass and the full impacted workflow decision/schedule suite passes 39/39. TypeScript no-emit, focused Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress. Exact pinned Docker execution, independent QA/regression, T0388 security acceptance, UAT, non-workflow page-internal gates, aggregate partial-permission UX, custom-role UX and T0444 session hardening remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `e34f4b0060a78ae93a52c1cee90398cccf61f9ccd0959b0e29c2153050b0fd3c`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 DNS action-permission parity continuation

- Two scoped-credential cases were registered before production edits. Both failed expected-red: a zones-read-only DNS Admin saw Create zone, and a zones/records-read-only DNS Admin saw Add record plus edit/disable/publish controls.
- Zone mutation now requires `zones:write`; record CRUD requires `records:write`; explicit record/zone publication requires `dns:apply`. Manager authorization remains authoritative and the console checks only hide controls that would be rejected.
- The two focused cases pass and the existing truthful record CRUD journey passes with them, 3/3. TypeScript no-emit, focused Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining page-internal/aggregate gates, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `149eb59d5e82219c4e5f7b7d7037f60a339aa8433bd4a05772e463bf89990360`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Fleet/Topology action-permission parity continuation

- Two partially scoped DNS Admin cases were registered before production edits. Both failed expected-red: `nodes:enroll` exposed desired-state/re-sync and disable controls, and `topology:tsig_read` exposed the topology-write replication check.
- Fleet enrollment, desired-state presentation and disable now require `nodes:enroll`, `nodes:desired_state` and `nodes:disable` independently. Topology replication checks require `topology:write`, while TSIG planning requires `topology:tsig_read`; Manager endpoint authorization remains authoritative.
- The focused Fleet/Topology cases pass 2/2, the intercepted API aggregate passes 57/57, and the unchanged mock role visibility/matrix suite passes 13/13. TypeScript no-emit, focused Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- The aggregate initially exposed an obsolete mock-isolation assertion requiring an unauthenticated API deep link to contact Manager. The test now requires the actual stronger boundary—redirect with zero Manager requests—and passes 2/2 across API/mock projects. No production authentication code changed for this correction.
- B0009 remains In Progress pending remaining page-internal/aggregate gates, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. Fleet re-sync/Reconcile now remains non-operational walkthrough presentation; no Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `b59aa1c7bdf0001d010a5c220d42808a393e380f0f58a0a76cf5c0f675268683`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Security/Ops action-permission parity continuation

- Two partially scoped Platform Admin cases were registered before production edits. Both failed expected-red: security/audit read exposed report generation, and diagnostics read exposed acceptance execution.
- Compliance report generation now requires `security:write`, audit anchoring requires `audit:read`, diagnostics snapshot presentation requires `diagnostics:read`, and acceptance execution requires `ops:write`. Manager remains authoritative.
- The focused Security/Ops cases pass 2/2, the expanded intercepted API aggregate passes 59/59, and unchanged mock role behavior passes 13/13. TypeScript no-emit, focused Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining page-internal/aggregate gates, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. Snapshot diagnostics remains non-operational presentation; no Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `beeefdf25becddc2411425ce24f9e1ad9f7d1a9fce3b2f71b1d492ee0b41c9d5`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Backup/DR and Secure DNS action-permission parity continuation

- Three partially scoped Platform Admin cases were registered before production edits. All failed expected-red: backup read exposed manual backup creation, support write also exposed backup creation through the shared role gate, and DNS plan exposed listener creation.
- Backup creation/verification and restore-write presentation now require `backups:write`; restore-plan/rehearsal presentation requires `backups:read`; support generation requires `support:write`; listener validation requires `dns:plan`; and listener creation requires `dns:apply`. Manager remains authoritative.
- The focused Backup/Secure DNS cases pass 3/3, the expanded intercepted API aggregate passes 62/62, and unchanged mock role behavior passes 13/13. TypeScript no-emit, focused Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining page-internal/aggregate gates, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. DR drill, restore arming/execution and restore rehearsal remain non-operational presentation; no Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `3f5e4de1469ac8f497514b60a3f5491832661ea0c12868ce3b5939487f2db6bd`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Audit/DNSSEC and API action-helper parity continuation

- Two cases were registered before production edits. Both failed expected-red: an API Auditor with `audit:read` lost Manager-authorized export/anchor controls to the mock role matrix, and a `dns:plan` token saw the `dns:export` trust-anchor action.
- API-mode action gates now consume Manager-computed effective permissions directly; mock mode retains `ROLE_CAN`. Audit export/anchor require `audit:read`; DNSSEC plan/validate require `dns:plan`; trust-anchor export requires `dns:export`; disabled future rotation presentation requires `dns:apply`. Manager remains authoritative.
- The focused Audit/DNSSEC cases pass 2/2, the expanded intercepted API aggregate passes 64/64, and unchanged mock role behavior passes 13/13. TypeScript no-emit, focused Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining page-internal/aggregate gates, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0009 Resolver API-mode truthfulness continuation

- An API-mode Resolver case was registered before production edits and failed expected-red: the page displayed hard-coded walkthrough configuration as API-sourced state and exposed browser-only actions claiming immediate runtime effect even though Manager has no resolver configuration endpoints.
- API mode now renders an explicit unavailable boundary and omits simulated networks, zones, cache, strict-mode and mutation controls. Mock mode retains the training walkthrough. No Manager API or runtime resolver configuration was invented.
- Resolver API/mock cases pass 2/2. The expanded intercepted API aggregate passes 65/65 applicable cases with one mock-only skip; the expanded mock regression passes 14/14 applicable cases with one API-only skip. TypeScript no-emit, focused Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining page-internal/aggregate gates, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `f18a1802d55a5becf5ea182cbac2af71eed2cddff5c7d4b3f9ce6f35c35d3d02`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Integrations and API-token truthfulness continuation

- Four API-mode cases were registered before production edits and all failed expected-red: Integrations ignored Manager provider data, exposed six walkthrough controls/facts, and Security exposed an inert Issue token action without checking effective permission or principal type.
- API-mode Integrations now renders only `GET /api/v1/security/identity/providers` results, labels the response as a configuration foundation, hides walkthrough facts/configure controls, and invokes provider testing only with `security:write` plus an idempotency key. The result remains a configuration-shape validation, not proof of external LDAP/OIDC authentication.
- API-token issuance now requires a Manager-authenticated `user` principal with `security:write`, submits a least-scope request with an idempotency key, refreshes the inventory, and presents the raw credential only in the post-create custody dialog. API-token principals cannot mint child tokens. Rotate/revoke UI and explicit expiry selection remain open.
- The focused contract passes 4/4 and the expanded intercepted API aggregate passes 69/69 applicable cases with one mock-only skip. The complete configured mock project initially exposed a stale generic status-label selector; the corrected assertion targets the explicit source badge, after which 21/21 applicable cases pass with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress. Exact pinned Docker execution, independent QA/regression, T0388 security acceptance, UAT, mixed-permission aggregate fetch states, custom-role UX, durable identity-provider configuration and the remaining token-management UI are open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0009 aggregate permission/fetch continuation

- Three API-mode cases were registered before production edits and all failed expected-red: support-only Backup/DR fetched backup inventory and rendered static DR facts instead of Manager support rows; backup-only Backup/DR fetched support bundles; and `security:read` without `topology:tsig_read` fetched and exposed TSIG inventory.
- Backup, support-bundle and TSIG queries now accept permission-driven enablement. Backup/DR independently selects permitted tabs and renders only Manager-returned rows in API mode; walkthrough DR readiness, key-custody/encryption assertions, offline-bundle inventory and sample restore plans remain mock-only. API restore-plan creation remains available with `backups:read`, while the missing Manager restore-plan list endpoint is reported explicitly.
- The focused aggregate-fetch contract passes 3/3 and the combined Backup/DR/Secure DNS permission suites pass 6/6. The expanded intercepted API aggregate passes 72/72 applicable cases with one mock-only Resolver skip; the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress. Other aggregate pages, custom-role UX, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT remain open. Identity-provider durability and create/update UI plus API-token rotate/revoke/expiry UI also remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0009 Overview aggregate permission/fetch continuation

- Three Overview cases were added before production edits. All failed expected-red: zones-only and audit-only credentials still received whole-cluster cards, while ops-only still received approval presentation; the page also initiated every sibling Manager read regardless of the route's documented `anyOf` permission.
- Shared query hooks now expose explicit permission-driven enablement and classify disabled API queries separately from loading. Overview independently gates its zones, records, requests, nodes, backups, audit, security, topology and three ops reads. Domain-specific metrics, links, charts, attention panels and recent activity render only when authorized; without ops/node visibility the hero reports a scoped Manager view instead of nominal cluster health. Mock mode retains the full training walkthrough.
- The complete aggregate-fetch contract passes 6/6. Zones-only issues only `GET /zones`; ops-only issues only status, metrics-summary and active-alert reads; audit-only issues only audit export. The expanded intercepted API aggregate passes 75/75 applicable cases with one mock-only Resolver skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress. Aggregate pages beyond reviewed Overview/Backup/DR/Security, custom-role UX, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT remain open. Identity-provider durability/create-update UI and API-token rotate/revoke/expiry UI remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0009 Security/Compliance aggregate permission/fetch continuation

- Two Security/Compliance cases were registered before production edits and both failed expected-red. A `security:read` credential fetched and rendered the separate audit-integrity endpoint, while an `audit:read` credential fetched and rendered the security compliance summary because the aggregate route enabled both reads unconditionally.
- The security summary and audit-integrity queries now have independent effective-permission enablement. Security-authorized API mode retains the Manager compliance page without an unauthorized endpoint overlay; audit-only API mode renders a bounded Manager integrity view and explicitly states that security policy, identity, backup custody, certificate, MFA and compliance state were neither requested nor inferred. Mock mode remains unchanged.
- The aggregate-fetch contract passes 8/8. The expanded intercepted API aggregate passes 77/77 applicable cases with one mock-only Resolver skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 21 warning-class findings and zero errors.
- B0009 remains In Progress. Aggregate pages beyond reviewed Overview/Backup/DR/Security/Security-Compliance, custom-role UX, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT remain open. Identity-provider durability/create-update UI and API-token rotate/revoke/expiry UI remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0009 DNS Operations permission/source-truth continuation

- Four DNS Operations cases were registered before production edits and all failed expected-red. A zones-only or records-only credential fetched both sibling inventories; an export-only credential also fetched both inventories and received hard-coded provider state; and a plan-only credential received fabricated cluster, DNSSEC, secure-DNS, traffic and validation facts instead of a bounded no-inventory state.
- DNS Operations now enables zone inventory, record inventory and Manager DNS verification independently through `zones:read`, `records:read` and `dns:export`. API mode hides walkthrough provider versions/health, DNSSEC, DoT/DoH, SERVFAIL/NXDOMAIN, validation warnings and inert import/export/restore/delete controls. A `dns:plan`-only credential receives an explicit unsupported-page boundary. The correction also adds the missing zone/record dependencies to asynchronous filter projections, so Manager data now reaches the tables.
- Mock mode retains the walkthrough, but its DNS verification result is local simulation and the isolation test proves that it sends no Manager request. The focused aggregate-fetch contract passes 12/12, focused API/mock isolation passes 2/2, the expanded intercepted API aggregate passes 81/81 applicable cases with one opposite-mode skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-mode skips. TypeScript, Prettier, production client/SSR build and lint pass; lint now retains 19 warning-class findings and zero errors.
- B0009 remains In Progress. Aggregate pages beyond reviewed Overview/Backup/DR/Security/Security-Compliance/DNS-Operations, custom-role UX, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT remain open. Identity-provider durability/create-update UI and API-token rotate/revoke/expiry UI remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0009 Topology aggregate source-permission continuation

- Two Topology aggregate cases were registered before production edits and both failed expected-red. A `topology:read` credential fetched node, zone, TSIG-key and TSIG-custody siblings, while a `topology:read` plus `topology:tsig_read` credential still fetched the unauthorized node and zone inventories; the page represented these unauthorized sources as part of its aggregate state.
- Topology-owned state, health and replication reads now require `topology:read`; node inventory requires `nodes:read`; zone inventory requires `zones:read`; TSIG inventory and custody require `topology:tsig_read`. API presentation follows the same split, so unauthorized sources are neither requested nor represented as empty Manager inventories. Mock mode retains its complete walkthrough.
- The focused aggregate-fetch contract passes 14/14. The expanded intercepted API aggregate passes 83/83 applicable cases with one opposite-mode skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-mode skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 19 warning-class findings and zero errors.
- B0009 remains In Progress. Aggregate pages beyond reviewed Overview/Backup/DR/Security/Security-Compliance/DNS-Operations/Topology, custom-role UX, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `831fdeb5e8cc54b342addc70c715938bbe5518bf28acd5caa9588a6abb87883a`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Record Search source-permission continuation

- Record-only and record-plus-zone cases were registered before production edits. The record-only case failed expected-red because `/records/search` also fetched `/zones`, exposed its returned zone name and created a zone-detail link without `zones:read`; the zone-enriched control case passed.
- Record Search now treats `records:read` as its required source and `zones:read` as optional enrichment. A record-only credential receives the Manager record name and zone identifier without a zone link or zone request. With zone permission, the page adds the Manager zone name and link. API results are no longer double-filtered through incomplete browser state, and the missing asynchronous `records` dependency is corrected.
- The focused aggregate-fetch contract passes 16/16. The expanded intercepted API aggregate passes 85/85 applicable cases with one opposite-mode skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-mode skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 18 warning-class findings and zero errors.
- B0009 remains In Progress. Aggregate pages beyond reviewed Overview/Backup/DR/Security/Security-Compliance/DNS-Operations/Topology/Record-Search, custom-role UX, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `8dd89b6391a0f3b73413f4d4e07fa8c1e11ccab2cba7e13fd67f2fc98ea069a5`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Audit/Ops asynchronous source-truth continuation

- Manager event/alert assertions were registered before production edits. Audit failed expected-red because the filtered event list retained its first-render empty array after the Manager response. Ops failed because active alerts had the same stale projection and API mode still displayed hard-coded cluster health, metrics, provider probes, observability assets, acceptance history and redaction walkthroughs as current operational state.
- Audit and Ops projections now recompute from their asynchronous Manager responses. API-mode Ops renders only Manager status, metrics and active alerts and explicitly does not infer external dashboard, probe or provider state; mock mode retains the walkthrough. The `diagnostics:read` action now downloads the sanitized Manager diagnostics JSON locally, while acceptance execution remains independently gated by `ops:write`.
- Focused Audit/DNSSEC and Security/Ops suites pass 2/2 each. The expanded intercepted API aggregate passes 85/85 applicable cases with one opposite-mode skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-mode skips. TypeScript, Prettier, production client/SSR build and lint pass; lint now contains only 16 warning-class findings and zero errors.
- B0009 remains In Progress. Aggregate pages beyond reviewed Overview/Backup/DR/Security/Security-Compliance/DNS-Operations/Topology/Record-Search/Ops, custom-role UX, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT remain open. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `f247d1b0734683941e2111972e3fc92e8bc83efc62706adc57f0f5f5d3e609e8`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Workflows zone-source permission continuation

- Request-only and request-plus-zone cases were registered before production edits. The request-only case failed expected-red because `requests:write` exposed the current create form and the page fetched `/zones` without `zones:read`; the zone-authorized control passed.
- API-mode Workflows continues to read workflow rows through `requests:read`, but enables the separate zone inventory and the current zone-backed create form only when `requests:write` and `zones:read` are both effective. Manager authorization remains authoritative on both endpoints. Mock mode retains the walkthrough form.
- The aggregate-fetch contract passes 18/18. The expanded intercepted API aggregate passes 87/87 applicable cases with one opposite-mode skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-mode skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- An unfiltered API-project run was stopped after its live-Manager tests reproduced the already disclosed `127.0.0.1:18080` connection refusal; it is not the intercepted regression and supplies no product evidence. B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `68b11dcc0e900a93fc313104d30eb6e811fed31af0a2f3cd277bf69107cfd9e8`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 DNSSEC source-permission/truth continuation

- Two DNSSEC cases were registered before production edits while the Audit control passed. Both DNSSEC cases failed expected-red: plan-only access fetched `/zones` without `zones:read`, and API mode exposed fixed IANA root-anchor, resolver-probe, key-custody and rollover assertions instead of Manager status.
- DNSSEC zone inventory now requires `zones:read`. A `dns:plan` credential without it receives a direct Manager zone-ID input; the ID is encoded as one URL path segment and drives only the per-zone DNSSEC status endpoint. API mode renders Manager policy, configuration, provider status, public-key count and warning fields. Mock mode retains the training walkthrough.
- Focused Audit/DNSSEC passes 3/3. The expanded intercepted API aggregate passes 88/88 applicable cases with one opposite-mode skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-mode skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. This correction does not enable DNSSEC signing, create or rotate keys, publish trust anchors, validate resolvers, or change Manager/database/provider/Agent/certificate/DNS serving state. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `82eecc261ff7926c44936c9677369337b32b9c306ad7b19a8b9917ce35f35ac2`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Zone Detail sibling-source permission continuation

- Four API-mode cases were registered before production correction and all failed expected-red. A `zones:read` credential fetched records, engine export, provider health and audit history and exposed their tabs; the record-only, engine-only and audit-only controls therefore could not demonstrate independent source ownership.
- Zone Detail now keeps `zones:read` as the route and zone source, enables record inventory only with `records:read`, engine export/provider health only with `dns:export`, and audit history only with `audit:read`. A zones-only credential receives Settings without sibling-source requests or tabs. The API-mode Reverse DNS walkthrough, inert Export action and fixed DNSSEC/TSIG settings are hidden. Publish controls require `dns:apply` plus `dns:export` because the current action verifies engine and DNS state after apply.
- The focused Zone Detail matrix passes 4/4 and aggregate-fetch passes 22/22. The exact intercepted API regression passes 92/92 applicable cases with one mock-only skip; the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. This correction did not call a live Manager or mutate Manager/database/provider/Agent/certificate/DNS serving state. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `869c598a6743fbc2704838c5ed87382a97a112aaf12cae80d528ff0ffc0ea49e`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Secure DNS API source-truth continuation

- A Manager-marker and walkthrough-exclusion case was registered before production correction and failed expected-red. API mode ignored returned policies, listeners, public certificate metadata, protocol support, warnings and recorded probes while displaying a fixed certificate, fingerprint, listener addresses and binding/runtime claims.
- Secure DNS API mode now renders only the Manager status projection. Stored listeners and local probes are explicitly labeled configuration-foundation evidence rather than live dnsdist binding, encrypted client reachability, certificate rotation or production proof. Fixed deployment walkthrough facts remain mock-only; listener planning and validation permissions/mutations are unchanged.
- The affected Backup/Secure DNS file passes 4/4. The exact intercepted API regression passes 93/93 applicable cases with one mock-only skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No live Manager, dnsdist, provider, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `cf8709c032bb3418bea9d005e9ff5e58f121f064f7e721cab0ed2a1349a4139b`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Fleet API source-truth continuation

- A Manager-inventory/walkthrough-exclusion case was registered before production correction. It failed expected-red because API mode discarded the returned last-known-good version, fabricated desired generation/apply history/signature/service health/utilization/certificate timing, and exposed Re-sync/Reconcile controls with no fleet-wide Manager endpoint.
- Fleet API mode now renders only Manager `/nodes` inventory. It preserves returned configuration, last-known-good and public certificate metadata; missing health, uptime, utilization, service, apply-history and signature fields are explicitly unreported. The fixed reconciliation walkthrough remains mock-only. The real per-node Disable action remains available only with `nodes:disable`; unsupported fleet-wide Re-sync and Reconcile actions are absent. This bounded slice intentionally does not fetch separately authorized node-health or configuration-apply sources.
- The affected Fleet/Topology file passes 3/3. The exact intercepted API regression passes 94/94 applicable cases with one mock-only skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No live Manager, Agent, database, provider, certificate or DNS serving state changed, and no Agent reconciliation, activation, rollback or certificate rotation is claimed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `f948ac3f810d71cf484d7c16d9edd7ecec1fd3bcc6263ae46f52ed984d7270ce`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Node Detail route/source-truth continuation

- Two Node Detail cases were registered before production correction and both failed expected-red. The parent `/nodes` component shadowed its child route, so `/nodes/{id}` rendered the list and fetched `/nodes`; even the unreachable detail component used random metrics plus fixed logs, config diff, certificate issuer/serial and offline upgrade claims while ignoring the Manager direct-node, desired-state, health and config-apply endpoints.
- The parent route now yields through its child outlet before mounting the node-list query. API Node Detail fetches the direct encoded node and desired-state endpoints with `nodes:read`; health and config-apply sources are independently enabled only with `nodes:health_read`. It renders Manager inventory, desired generation/signature metadata, service/heartbeat health and apply results with explicit activation/serving-state boundaries. Fixed logs, random metrics, config diff, drain, per-node diagnostics, administrator certificate rotate/download and offline upgrade controls remain mock-only because the reviewed Manager contract has no matching operation.
- The affected Fleet/Topology/Node Detail file passes 5/5. The exact intercepted API regression passes 96/96 applicable cases with one mock-only skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No live Manager, Agent, database, provider, certificate or DNS serving state changed, and no Agent activation, rollback, certificate rotation or serving-state health is claimed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `3c9f30d92c25957dd693ec5db6e2b6eab5052abf32f549445329ed47a2853095`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Node list absent-field continuation

- A node-list table case was registered before production correction. After correcting the test's semantic tab locator, it failed expected-red on the actual defect: an absent Manager certificate expiry rendered as `Invalid Date`, while absent uptime rendered as an empty cell.
- Node cards/table now treat missing uptime and certificate expiry as unreported, reject malformed timestamps, and expose explicit loading/error boundaries instead of an empty inventory that could be mistaken for observed cluster state. The list still requests only `/nodes` through `nodes:read`; no health or config-apply sibling source is fetched.
- The affected Fleet/Topology/Node file passes 6/6. The exact intercepted API regression passes 97/97 applicable cases with one mock-only skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No live Manager, Agent, database, provider, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `8c6bc7986ef2e38512d3e4bda66913a4401c5057cb0ff30bfb12b579d14168b6`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 Settings/Notices source-truth continuation

- Two API-mode cases were registered before production correction and both failed expected-red. `/settings` presented editable-looking hard-coded deployment, domain, DNS VIP, quorum, audit, update and site values despite querying no Manager settings endpoint; its parent also shadowed `/settings/notices`, so the child and `/api/v1/version` request never mounted.
- API-mode Settings now presents an explicit non-interactive unsupported boundary and infers no configuration values. The parent yields to Notices, which requests only Manager release identity, labels license inventory unreported and disclaims complete installed-component/SBOM evidence. The editable settings walkthrough remains mock-only, and Notices is registered in the certified route matrix.
- Focused Settings/Notices passes 2/2 and the affected Settings/source-metadata slice passes 4/4. The exact intercepted API regression passes 99/99 applicable cases with one mock-only skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. No persisted Manager setting, complete SBOM, live Manager, database, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `8027ca8a79e7a09aec3ef421378b64d29bf2f9f4ff100dbcd093adfcb4115c4f`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — B0009 standalone Backups source/restore-plan truth continuation

- Two standalone Backups assertions were registered before production correction and failed expected-red: the page treated any returned row as verified, replaced Manager kind/status/checksum/encryption/verification with fixed schedule/storage/HSM claims, exposed inert DR-drill/download/destructive-restore presentation, and sent snake_case restore-plan fields that did not match the OpenAPI contract.
- API mode now renders the exact Manager backup kind, raw status, checksum, encryption and verification fields and leaves absent evidence unreported. It omits unsupported download and DR-drill controls, labels the operation `Plan restore`, discloses that no restore executes, and sends only `{backupId, dryRun: true}` to `POST /api/v1/restores/plan`. Mock mode retains an explicitly non-operational walkthrough and changes no Manager state.
- The affected Backup/Secure DNS contract passes 5/5 on the final source. The exact intercepted API regression passes 100/100 applicable cases with one mock-only skip, and the complete configured mock project passes 21/21 applicable cases with two opposite-project skips. TypeScript, Prettier, production client/SSR build and lint pass; lint retains 16 warning-class findings and zero errors.
- B0009 remains In Progress pending remaining aggregate-page/custom-role review, exact pinned Docker execution, independent QA/regression, T0388 security acceptance and UAT. Restore execution/rehearsal remains unavailable; no live Manager, database, backup archive, provider, Agent, certificate or DNS serving state changed. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 78 Done and zero Ready, 386/386 traceability, 116/116 validators, 179/179 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene. The reviewed frontend-quality input fingerprint is `e63e53a5385a514662ddd61595efdba44270c27af576096608bc19e932771099`; 362 strict runtime-hardening findings remain open and no containers are running.

## 2026-07-15 — Exact frontend aggregate and evidence synchronization

- The user-authorized `make frontend-quality-image` acquisition/approval phase completed for the exact `linux/arm64` PostgreSQL, Manager, Bun, Playwright and quality fixtures. The subsequent `make frontend-quality-all` run passed client/SSR build, lint across 175 files with zero errors and 16 warnings, lock-matched Chromium preparation, artifact scans, unchanged-source verification and exact cleanup.
- Playwright discovered, expected and executed 136/136 API/mock contracts with zero skipped, flaky or unexpected results. This includes the BFF browser session boundary, actor/effective-permission and permission-scoped source/action checks, mock isolation, source/evidence metadata, request-detail states, workflow bodies/scheduling, compliance truthfulness and record-publication copy.
- A final rerun against committed source `34f28e317969f03b3b96edd863028674b7647ed3` retained `.hexdns-airgap-work/frontend-quality-evidence/t0395-34f28e31-88130.json` with SHA-256 `48f80eae741f063301a8cfb69dffb489ffea6aaac79e7c9d90a90b7ec1c3229e`, exact source fingerprint `767d138824a4f3d683d5441a27a038f9a7c9dbae92645727c097b1863b1db300`, and quality image `sha256:7afc27c75d920c7e2483186e615aa829dc7d85f1b5a499d5e8177ad593945bc2`. This closes the former same-daemon exact-fixture blocker only. It does not close T0398 initially empty clean-target import, independent QA/regression/UAT, Keycloak/OIDC, durable BFF sessions, strict CSP/rate/step-up controls, live DNS publication, production or GA.
- `make lab-agent-secure-smoke` also passed the current secure-Agent path against fresh migration-complete PostgreSQL, including enrollment, pinned signed desired-state retrieval, health-gated promotion/reporting and certificate renewal. The lab uses HTTP bearer authentication, so TLS/mTLS reconnect and production certificate-rotation enforcement remain open.
- Tracker rows remain In Progress or Backlog where their independent evidence/dependencies are incomplete; T0398 stays deferred/Blocked per user direction. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0015 durable workflow scheduler implementation

- Commit `098ce2793edbde9417404684005b2bdb764d6273` adds migration 022, atomic schedule/job persistence, upgrade backfill, cancelled-job handling, PostgreSQL claim/finish/recovery transactions and a disabled-by-default Manager worker. Claims use random expiring tokens, stable execution identity and per-zone ordering; bounded pre-execution failures retry, while ambiguous post-start work is dead-lettered instead of replayed.
- Review caught and corrected two defects before commit: jitter could exceed the five-minute retry cap, and a peer worker could recover an unexpired in-flight claim. The first live PostgreSQL run then exposed inconsistent `$1` uuid/text inference in the prepared job insert; explicit parameter types corrected it before acceptance.
- The source-identical final `make lab-workflow-schedule-qa` run `t0370-3fbb0a58-1784112356-96846` passed 59 scenarios and 22 migrations. It proved strict input/auth/RBAC, row-lock cancellation, database-loss recovery, schedule/execution CAS, global-key conflict, migration backfill, automatic dispatch without `run-due`, valid-claim preservation, expired-claim recovery on attempt 2, audit/log redaction and exact zero-resource cleanup. Retained JSON SHA-256 is `f191b50fd23a2b2b07668dc90945ee3b4eb326795f6affb8617985e59ca5eb64`.
- The complete Manager suite, Manager build, Manager/Agent vet, formatting check, 179/179 OpenAPI parity and 11/11 Compose render checks passed. The provider was process-local mock, so no DNS publication is claimed. B0015 is In Progress—not Done—pending independent QA, transitive regression, real-role UAT, claim-heartbeat/dead-letter operations and real DNS evidence. T0398 remains deferred/Blocked. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0015 durable scheduler final frontend regression

- Implementation commit `098ce279` adds the durable Manager scheduler foundation; documentation/evidence commit `257b4ff` records its 59-scenario fresh-PostgreSQL QA. The first exact aggregate then exposed a two-line Prettier error in the new queue copy, which was corrected by `3bb1c32` and review-bound by `fd40891`.
- One reviewed-source aggregate was rejected because a mock page exceeded the hydration wait and passed only on retry. The unchanged rerun `t0395-fd40891f-12348` passed client/SSR build, lint across 175 files with zero errors and 16 warnings, preparation and scans, plus 136/136 contracts with zero skipped/flaky/unexpected results. Source fingerprint is `9fd93be180c94601826980e825d2c3bc173824f4f6e5bc38509351399a6101d0`; quality image is `sha256:0434301f39829f4c8e8ee14f7a9a8bb63fe9ec76c96540770c549dd345f41c87`.
- Retained evidence `.hexdns-airgap-work/frontend-quality-evidence/t0395-fd40891f-12348.json` is mode `0600`, SHA-256 `983f45545c08c103f4b2dc4ef7532953232b71aa54630f815192ee8fa167eb8c`; independent cleanup found zero project containers, volumes or networks. This closes the bounded frontend regression only. Independent T0370 QA, T0371 worker cross-layer regression, T0372/T0378 role UAT, real DNS publication, production and GA remain open; T0398 stays deferred/Blocked.

## 2026-07-15 — BFF bounded Keycloak/OIDC implementation

- Commit `653d53d` extends the same-origin BFF from local Manager credential custody to a disabled-by-default Keycloak/OIDC authorization-code flow. The BFF uses PKCE S256 plus one-time state/nonce, validates the RS256 ID token, stores access/refresh/ID tokens only in process memory, refreshes server-side and performs server-side provider logout. The browser receives only the short-lived production `__Host-hexdns_session` HttpOnly/Secure/SameSite=Strict cookie; the callback transaction uses a separate five-minute HttpOnly/Secure/SameSite=Lax cookie.
- The Manager independently validates RS256 access tokens for exact issuer, audience, authorized party and time claims, then resolves the configured username claim to an existing active HexDNS user. Database roles remain authoritative and no Keycloak role/group claim grants access. Production OIDC configuration fails closed without an explicit enablement and BFF client-secret file; local authentication remains the default.
- Focused Node BFF/OIDC tests pass 18/18, the full Manager suite passes, OpenAPI route parity passes 179/179, secret scan passes and 11/11 Compose profiles render with the existing 362 hardening warnings. Exact `make frontend-quality-image` plus `make frontend-quality-all` run `t0395-653d53d2-24477` passes build/lint/scans and 137/137 Playwright contracts with zero skips/flaky/unexpected results. Retained JSON SHA-256 is `7295835172b50f4fcbf5eb026c7ed3daf6517a787c183e0cc8100d3eff923059`; quality image is `sha256:79ebce0d014af1da32d70cdb40efd37abf4964da102b7ad2ef4eabc4d6311df2` and Manager fixture image is `sha256:9635927cfe1f0e3c66f296dd6b7397f7d153b7c423f311e12f9d042307e7beb6`.
- This is bounded code/test evidence only. No live Keycloak, persistent unique issuer/subject binding, shared encrypted session/revocation store, refresh-token reuse detection, group/role mapping, auto-provisioning, MFA/step-up, independent QA/UAT or production acceptance exists. No migration was added because the candidate persists no external identity binding; that missing binding is registered as HDNS-R033 and must be added before production identity acceptance.
- B0008 remains In Progress; T0444 and T0457 remain Backlog because their parent dependency and broader acceptance criteria remain open. T0398 stays deferred/Blocked until an initially empty ARM64 target is available. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — Durable OIDC issuer/subject binding

- Commit `a35377d` adds migration 023 and a permanent unique mapping from the configured OIDC issuer plus provider subject to one existing local HexDNS user. The Manager now rejects a valid provider token until an active binding exists and ignores `preferred_username` for identity selection. It continues to load roles from the local database rather than trusting provider role/group claims.
- Security administrators can list, create and revoke bindings through three strict, bounded RBAC-protected Manager routes. The issuer is selected from server configuration, create/revoke state changes and their audit events share one database transaction, and revoked subjects or users cannot be rebound through the public API. A reviewed offline recovery procedure is therefore still required for a mistaken binding.
- Expected-red tests first proved the prior valid-token-without-binding success and missing binding route. The final full Manager suite, formatting, vet/lint, secret scan, 182/182 OpenAPI parity, 13/13 version parity and 11/11 Compose render checks pass; the strict contract gate retains 362 open hardening warnings and zero errors.
- Exact run `t0395-a35377da-34321` against source `a35377da19d431eeb4d9194c4e0963a8855978ca` passes build, lint/scans and 137/137 Playwright contracts with zero skipped, flaky or unexpected results. Retained evidence `.hexdns-airgap-work/frontend-quality-evidence/t0395-a35377da-34321.json` has SHA-256 `3239f99d135ef18310b3e6f52496c0cf7627e8009fc210f463eff1768243836e`; the quality image is `sha256:93d8163fc66e8743e28a7ecbe1f68b0db87785f17e3ee8473ff09cc8c9b36986`, and exact cleanup found zero project containers, networks or volumes.
- This is source-tested bounded identity work, not production identity acceptance. Live Keycloak, live PostgreSQL binding-API qualification, an accepted provider-subject verification/linking and recovery ceremony, shared encrypted session/revocation custody, refresh-token reuse detection, MFA, independent QA/UAT and production evidence remain open. B0008 stays In Progress, T0444/T0457 stay Backlog, T0398 stays deferred/Blocked, and product/release/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0380 truthful record-persistence Dev closure

- The completion audit found that the existing positive create/edit/disable and permission-denial cases did not satisfy T0380's malformed, forbidden, timeout and conflict acceptance boundaries. Commit `d751ac4` adds those four failure cases without changing production code. They prove sanitized non-retrying outcomes, unchanged intercepted record state, no raw backend text and no workflow/provider side-effect calls.
- Exact committed-source run `t0395-d751ac49-46973` passes client and SSR build, lint, artifact/secret scans, version parity and 141/141 Playwright contracts with zero skipped, flaky or unexpected results. Retained evidence `.hexdns-airgap-work/frontend-quality-evidence/t0395-d751ac49-46973.json` has SHA-256 `fbc2fd1f7ff8bf454ca59b022b8c9875814233f76b80107901c52ef91ba88dfd`; quality image is `sha256:8325317a3688266c658720a431675f26f4fd1c8e82a07f5fe68549b417a42784`; source fingerprint is `a3ec2eab5b80c6b2998d4611d7e9ae089570770a5cec1ddfc8abe178047688a9`.
- T0380 is Done at bounded Dev scope and T0381 is Ready for independent QA. B0003 remains In Progress until T0381 QA, T0382 regression promotion and T0383 UAT are complete. The focused record cases intercept browser routes; they do not prove live PostgreSQL CRUD, PowerDNS/provider publication, a client DNS answer, production, release or GA.
- T0398 remains the sole explicit Blocked/deferred row pending a suitable initially empty ARM64 Docker target. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes 38 documents and 12 ADRs with zero warnings/errors, 526 tracker rows with 79 Done and one Ready, 386/386 traceability, 116/116 validator tests, 182/182 OpenAPI routes, 13/13 version projections, 11/11 Compose renders, secret scan and diff hygiene. The 362 runtime-hardening findings remain explicitly open.

## 2026-07-15 — T0381 independent record-persistence QA closure

- Commits `518a920` and `2cb1044` add a fresh-PostgreSQL public-HTTP QA harness and correct its disabled-record projection assertion. The first run was rejected because the harness expected a soft-disabled record to remain in the active list; the corrected run verifies edited active read-back, PostgreSQL soft-disable state and absence from the active-list projection without changing product code.
- Run `t0381-2cb1044f-1784125151-62690` applied all 23 migrations and passed create/edit/read-back/disable, malformed, unauthenticated, forbidden, duplicate and pre-commit timeout cases. Final counts `2|2|4|0|0|0` prove two record sets, two values, four successful CRUD audits, zero change requests, zero configuration versions and zero successful `dns.apply` audits. The Manager log secret scan, unchanged source fingerprint and exact zero-resource cleanup passed; retained JSON SHA-256 is `b3f94de26072c148c7ec9ebe0dcb7b5277377cbd2d4aefae3985de94b183c00e`.
- Exact committed-source aggregate `t0395-2cb1044f-63330` passed client/SSR build, lint, scans, version parity and 141/141 browser contracts with zero skipped/flaky/unexpected results. Retained JSON SHA-256 is `3903f2033db7eaf8cdb210e78d27a600176b9688157118f2332d018d18886801`; quality image is `sha256:6c468ac98e7f8483a2dbd063c6d162b716620863f9a440ec8f4aad80d6d7bac0`; source fingerprint is `2fb598a4a9eb2f4f3ac9cd1b7595b1fc1aff8ca6d5f5bcf4c727f669988b6fef`.
- T0381 is Done at bounded QA scope and T0382 is Ready for stable promotion. The API run used the process-local mock provider and the UI cases intercepted Manager routes, so PowerDNS/provider publication, Agent activation, client DNS response and role UAT remain unproven. B0003 remains In Progress through T0382/T0383; T0398 remains the sole Blocked/deferred row. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — T0382 stable record-persistence regression closure

- The first `make ci` candidate at `ba05c66` was rejected after service-health enabled desired-state signature verification without mounting the Manager public key. Exact cleanup passed. A focused validator failed before the correction; commit `5b8aad1` now copies the generated key into the Agent state mount with mode `0600` and configures `/agent-state/desired-state.pub`, while keeping verification enabled.
- Fixed committed source `5b8aad19212f04073088af1cbb68c0a4f10b2749` then passed the complete repository CI gate: static contracts, Manager/Agent suites, API fixtures, direct DNS apply/delete and dnsdist answer, workflow execution, secure-Agent, corrected service-health, HA, redaction, hardening, audit, compliance, identity and exact cleanup. CI explicitly skipped UAT. The embedded 23-migration workflow-scheduler QA passed 59 scenarios in `t0370-5b8aad19-1784127314-84132`; retained JSON SHA-256 is `3ad438402ffbf9be842ba3f0e6ad7068a7b2d381c5d5633650359d101804dea7`.
- Exact frontend run `t0395-5b8aad19-90820` passed client/SSR build, lint over 178 files with zero errors and 16 warnings, scans, version parity and 141/141 browser contracts with zero skipped/flaky/unexpected outcomes. Retained JSON SHA-256 is `6c7b7b6cadf3991eb175d1a51a216848f3c66cd551ea6db5d0fd63a3dbbe0dad`; quality image is `sha256:6c468ac98e7f8483a2dbd063c6d162b716620863f9a440ec8f4aad80d6d7bac0`; exact cleanup found zero CI or frontend project resources.
- T0382 is Done at bounded stable-regression scope and T0383 is Ready for an actual Product Manager role journey. The record cases intercept Manager routes, and CI's PowerDNS/workflow smokes exercise separately authorized paths, so record-CRUD provider publication, role UAT and an authoritative client answer for that CRUD change remain unproven. T0398 remains deferred/Blocked. Product, release and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes 38 documents and 12 ADRs with zero warnings/errors, 526 tracker rows with 81 Done and one Ready, 386/386 traceability, 117/117 validator tests, 182/182 OpenAPI routes, 13/13 version projections, 11/11 Compose renders, secret scan and diff hygiene. The 362 runtime-hardening findings remain explicitly open.

## 2026-07-15 — T0383 Manager-backed record UAT candidate

- Commit `8f51e12` adds a real Manager/PostgreSQL-backed browser journey for record create, edit and disable. The browser authenticates through the same-origin BFF session, sends no `Authorization` header on record mutations, stores no bearer/token material in `localStorage`, performs no workflow or `/dns/apply` mutation, and asserts only Manager control-plane persistence copy.
- The first lab attempt exposed a maintained-wrapper regression after BFF hardening: the wrappers created bootstrap credentials but did not provide them to Playwright. Commit `8ce37f6` now passes temporary mode-`0600` credential files to all three lab browser wrappers and removes them during exact cleanup; the focused validator failed before the correction and passes afterward.
- The live journey then exposed a stable-list defect after disabling the only record: Manager returned `"data": null`. A new API regression failed expected-red, and commit `5bc16b2` initializes empty record projections in both PostgreSQL and seed stores so the contract returns `[]`. The complete Manager suite passes after the fix. Commit `be377d0` also narrows the already validated BFF auth-mode value for TypeScript without changing runtime behavior.
- The final `make lab-e2e-smoke` run passed 11/11 real-API critical cases, including the new UAT, 7/7 role cases, and 21/21 applicable mock cases with the opposite-project version-parity case intentionally skipped. Lab cleanup passed and no containers remained. T0383 is In Progress pending the exact Docker aggregate and evidence review; live record-CRUD provider publication, authoritative DNS response, broad UAT, production and GA are not claimed. T0398 remains deferred/Blocked.

## 2026-07-15 — T0383 and B0003 bounded record UAT closure

- Fixed source `914a90afcbeaca3b88c4c514964392af0cefabbb` passed the exact Docker aggregate as `t0395-914a90af-8200`: client/SSR build, lint over 179 files with zero errors and 16 warnings, preparation, scans, source verification and 142/142 browser contracts with zero skipped, flaky or unexpected outcomes. Retained JSON SHA-256 is `7d1cdce6fb0f3656bf5dd1df2c56f4497818a9043165ea09bccc5c9e51c5c3a5`; source fingerprint is `ca2879f269a49054039393d507cbed2e743f81abfda64debe05e39c785d1fa79`.
- The new non-intercepted journey created, edited and disabled a real PostgreSQL-backed Manager record through the BFF cookie session. Browser mutations carried no Authorization header, localStorage held no token material, change-request count did not change and no `/dns/apply` or change-request mutation occurred. It therefore accepts the truthfulness journey without inventing publication evidence.
- The complete fixed-source `make ci` gate also passed all enabled static, unit, integration, DNS, workflow, Agent, service-health, HA, redaction, security, audit, compliance, identity, secret and cleanup gates. Its embedded fresh scheduler run `t0370-914a90af-1784130947-12281` passed 59 scenarios and 23 migrations; retained JSON SHA-256 is `9a0fce73fd0944e766f109c41b808c614961f15bda785b7ac14f9ffc28ae4fcb`. CI's generic broad-UAT switch remained explicitly skipped.
- T0383 and defect B0003 are Done at bounded Manager-persistence truthfulness scope. Live record-CRUD provider publication, authoritative DNS response, broad UAT, production, release and GA remain **NO-GO / UNVERIFIED**. T0370 is selected for independent scheduler-QA evidence review; T0398 remains deferred/Blocked.

## 2026-07-15 — T0370 independent durable-scheduler QA closure

- Independent review accepts fixed source `914a90afcbeaca3b88c4c514964392af0cefabbb` at bounded endpoint-QA scope. Fresh run `t0370-914a90af-1784130947-12281` applied all 23 migrations and passed 59/59 schedule, unschedule, direct execute, compatibility `run-due`, automatic-worker, strict-input, auth/RBAC, idempotency, CAS, timeout, dependency-loss, migration-backfill, lease-expiry and restart scenarios.
- The retained mode-`0600` JSON has SHA-256 `9a0fce73fd0944e766f109c41b808c614961f15bda785b7ac14f9ffc28ae4fcb`; source fingerprint is `ca2879f269a49054039393d507cbed2e743f81abfda64debe05e39c785d1fa79`. Generated-credential and request-body sentinels were absent from Manager logs, source remained unchanged and independent cleanup found zero project containers, volumes or networks.
- Exact browser aggregate `t0395-914a90af-8200` passed 142/142 with zero skipped, flaky or unexpected outcomes, and the complete fixed-source `make ci` run passed all enabled static, unit, integration, DNS, workflow, Agent, health, HA, security, audit, compliance and cleanup gates. These broader paths are regression evidence only: the scheduler QA provider was process-local mock and does not prove PowerDNS publication, Agent activation or a client DNS answer.
- T0370 is Done; T0371 is Ready for stable Docker-first promotion. T0372/T0378 real-role UAT, T0446 retained response replay, live DNS publication, production, release and GA remain open. T0398 remains the sole explicit Blocked/deferred row pending a suitable initially empty ARM64 target.

## 2026-07-15 — T0371 stable durable-scheduler regression closure

- The accepted fixed-source `make ci` lane invokes `make test-regression`, whose final recipe clears ambient Compose identity and directly executes `scripts/dev/lab-workflow-schedule-qa.sh` after Manager/Agent, API, direct-DNS, governed-workflow, signed-Agent, service-health and HA prerequisites. The 118-test validator suite includes a source-level guard for this exact promotion and isolation contract.
- No non-documentation file changed after source `914a90afcbeaca3b88c4c514964392af0cefabbb`. The complete CI run passed all enabled gates and exact parent cleanup; its promoted child run `t0370-914a90af-1784130947-12281` passed 59/59 scenarios across 23 migrations with retained JSON SHA-256 `9a0fce73fd0944e766f109c41b808c614961f15bda785b7ac14f9ffc28ae4fcb`. Exact frontend aggregate `t0395-914a90af-8200` remained 142/142 with zero skipped, flaky or unexpected outcomes.
- T0371 is Done at bounded stable-regression scope and T0372 is Ready for a distinct real-role scheduler journey. The scheduler provider remained process-local mock; CI's direct-apply/workflow DNS answers do not prove scheduler publication. T0378, T0446, live DNS publication, production, release and GA remain open; T0398 remains deferred/Blocked.

## 2026-07-15 — T0372 real-API durable-scheduler UAT closure

- Commit `eaabb63` adds an isolated two-phase UAT. With the worker disabled, the browser creates an auto-approved low-risk request, schedules and unschedules it, then observes execution after an authorized bodyless compatibility `run-due`. After a real Manager restart with the worker enabled, a second browser-scheduled request completes automatically.
- Exact committed-source run `t0372-eaabb637-1784133700-35849` passed 2/2 phases against fresh Manager PostgreSQL and PowerDNS in 144 seconds. Browser workflow mutations carried no `Authorization` header, browser `localStorage` held no token material, and execution results reported `provider: powerdns` with an applied item. The retained mode-`0600` JSON SHA-256 is `9f3075827c3c399b6671efe274b23ac56758caba80f20dc9fe98e89fd824c579`; source fingerprint is `94c965d619bd95fe6978c268dd1057b4eb777bbc1916fe110fd4173312d77bed`; exact cleanup found zero containers, volumes and networks.
- The same source passed the authorized frontend image and aggregate gates. Run `t0395-eaabb637-43764` built client/SSR output, linted 180 files with zero errors and 16 warnings, passed artifact/secret scans and 142/142 browser contracts with zero skipped/flaky/unexpected, preserved source and removed every project resource. Retained JSON SHA-256 is `f57f9f7d574dc67f93d208f37cd5d8d2ccf5fdefd04024b35ec505be3a4b4bd7`; quality image is `sha256:e43a1a5ba0c900cd2e8fcbbd0af599626b23deabc4244b5fe929cb0e8fbbe1a0`.
- Expected-red runs exposed two harness boundaries: base Compose did not pass the low-risk auto-approval flag, and Manager control-plane zone creation did not create the PowerDNS zone. The final correction keeps auto-approval default-false and uses guarded direct apply only to bootstrap the disposable provider zone before testing the scheduled record mutation.
- T0372 is Done at bounded UAT scope and T0378 is Ready for the combined truthful approval-versus-execution role journey. No authoritative or recursive DNS-client answer, production scheduler operation, Agent-only writer cutover, release, RC or GA is claimed. T0398 remains the sole explicit Blocked/deferred task pending suitable clean ARM64 hardware.

## 2026-07-15 — T0366/T0378 truthful workflow-action UAT closure

- Commits `9c697c0`, `6f2243b` and `71da35b` add and pin a fresh Manager/PostgreSQL/PowerDNS real-role browser UAT. Exact run `t0378-71da35b2-1784135890-56659` passed approval, scheduling, unscheduling, explicit execution and rejection in that order. Approval, scheduling and unscheduling retained no execution result; execution reported one PowerDNS applied item; rejection left the second item unapplied.
- The DNS Admin requester and browser-authenticated Platform Admin decision principal were distinct. Browser mutations carried no `Authorization` header, local storage held no token material, approval and rejection sent only their exact `note` bodies, six audit actions persisted, generated credentials were absent from Manager logs and exact cleanup found zero project resources. Retained mode-`0600` JSON SHA-256 is `647608a21af49459fab2ebe57abf25462fd2c16b009ebe440b7e26ad1731f503`.
- Current-source `make lab-workflow-decision-qa` passed four positives, 26 input/auth negatives, three conflict responses, two pre-commit timeouts, 12 denied audits, all 23 migrations and `6|6|6|6` durable decision ledgers. The full validator suite passed 120/120. The exact Docker frontend aggregate built client/SSR output, linted 181 files with zero errors and 16 warnings, and passed 142/142 maintained browser contracts with zero skipped, flaky or unexpected results.
- The accepted HTTP lab uses a development cookie without `Secure`; separate production BFF contracts enforce `__Host-`, `Secure`, `HttpOnly` and `SameSite=Strict` under HTTPS while retaining OAuth tokens server-side. T0366 and T0378 are Done only at bounded UAT scope. No independent DNS-client answer, production scheduler operation, Agent-only writer cutover, release, RC or GA is claimed.
- B0011 is selected In Progress for a test-first correction of non-atomic provider mutation and Manager state updates. T0398 remains the sole explicit Blocked/deferred task pending suitable clean ARM64 hardware. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0011 bounded workflow provider-outbox checkpoint

- Commits `c48f7f6`, `52550b9` and `7be3684` move governed workflow desired-state persistence ahead of provider mutation, add migration 024 and a durable provider-dispatch outbox, and classify PowerDNS mutation-response loss or post-provider Manager finalization failure as ambiguous. Startup recovery fails stale `pending` rows or quarantines stale `dispatching` rows without invoking the provider.
- The execution-start transaction compare-and-sets the eligible request before inserting the execution ledger/outbox, applying desired-state mutations and appending audit/workflow events. Terminal success, known failure and ambiguous outcomes update the Manager ledgers explicitly. PostgreSQL and PowerDNS still cannot share a transaction.
- The first extended runtime run exposed an invalid JSON-extraction assertion rather than a product failure. Commit `736906a` made `psql` errors observable, and commit `10514a1` parenthesized both expressions. The final exact-source run `t0370-10514a12-1784140541-89663` passed 61/61 scenarios and all 24 migrations, including stale pre-dispatch failure and stale in-flight ambiguity without replay. Retained mode-`0600` JSON SHA-256 is `c242a668c4363fb3cf67b88dc6caf51a4449010118a47d5ea490e361e94128ee`; source was unchanged and cleanup found zero containers, volumes or networks.
- Focused atomicity/ambiguity tests, the complete Manager suite, Manager vet, formatting, 120/120 validators and 11/11 Compose renders passed before runtime acceptance. The lab provider is process-local mock and has no DNS listener.
- Commit `14460d4` adds migration 025 and a durable per-dispatch attempt ledger. A pending outbox transition creates exactly one `dispatching` attempt; success, known failure and outcome-unknown finalization terminate that record, while a partial unique index prohibits multiple active attempts. Pre-dispatch recovery retains zero attempts, and stale in-flight recovery terminates the existing attempt as ambiguous without provider replay. The expected-red focused test failed to compile before the attempt API and statuses existed.
- Exact committed-source run `t0370-14460d4b-1784141827-4776` supersedes the prior runtime checkpoint: 61/61 scenarios and all 25 migrations passed, including finished successful attempts, zero-attempt pending recovery and finished ambiguous in-flight recovery. Retained JSON SHA-256 is `7eae8736b9378ed0f88a1e3b521738601686197748ee5ea4da653a695c41b29b`; source fingerprint `f8fdedec1c65ac9e2d236f98fe0d63fa475879134a836893ed8281a791c2e464` remained unchanged and cleanup found zero project resources.
- The same source passed exact frontend run `t0395-14460d4b-8905`: client/SSR build, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 browser contracts with no skip/flaky/unexpected result. The BFF bearer-free browser and Keycloak secure-cookie contracts remained green. Retained JSON SHA-256 is `798fb85409373b858b2ed73fa46b1089c72ae0a8c32e9c2439ce75216beb9131`; exact cleanup passed.
- B0011 remains **In Progress**. The bounded Manager-direct outbox is not the ADR-0023 Agent delivery design: asynchronous leased dispatch, Agent inbox/deduplication, zone generation/fencing, independent PowerDNS/DNS-client observation, common direct-apply/ACME/rollback delivery and newer-generation forward recovery remain open. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0011/B0012 bounded Agent apply-result delivery checkpoint

- Expected-red Agent coverage first showed that a `503` result response was discarded: only one POST occurred, no delivery identity was sent, and later reconciliation suppressed reactivation without retrying the report. Expected-red Manager coverage received `400 INVALID_JSON` because strict decoding did not recognize `deliveryId`.
- Commit `32007f5` persists one serialized terminal apply result in Agent atomic state before reporting it. The verified desired-state nonce is its stable delivery identity; an unacknowledged result is retried before a newer desired-state fetch or apply. Completed-disk restart recovery reports success without another activation.
- Migration 026 adds nullable `node_config_applies.delivery_id` and a per-node partial unique index. Exact result replay returns the first row without another node update or success audit; changed content for the same identity returns `409 AGENT_CONFIG_APPLY_RESULT_CONFLICT`. Legacy identity-free reports remain accepted but non-idempotent.
- Focused tests, the full Manager and Agent suites, `go vet`, formatting, shell syntax, 182/182 OpenAPI parity, documentation, tracker/traceability, 120 validators, 11/11 Compose renders, secret scan and diff hygiene passed. `make lab-service-health-smoke` applied migration 026 and passed a signed Agent/Manager/PostgreSQL promotion, exact replay, changed-replay conflict and one-row assertion.
- Exact committed-source run `t0395-32007f50-19759` applied all 26 migrations on fresh PostgreSQL, built client and SSR output, linted 181 files with zero errors and 16 warnings, passed scans and 142/142 browser contracts with zero skipped/flaky/unexpected results, preserved source fingerprint `cf7a745b4a5e5a30e1dde3eca4992d19200430be16886d09b090199816f70e68`, and removed every project/runner container, network and volume. Retained JSON SHA-256 is `7c07328f249aa9271fd74bfe9effb93fed44a838591e6aa7adecd1faf2506857`; the BFF browser-bearer-free and Keycloak secure-session-cookie contracts remained green.
- This is an outbound result retry plus Manager deduplication ledger, not the target inbound Agent inbox. Manager does not retain immutable desired deliveries or independently prove historical issuance of each result ID. Monotonic generation, highest-seen state, epochs, fencing, independent provider/DNS-client observation, dead-letter/repair tooling and newer-generation recovery remain open. B0011 and B0012 stay **In Progress**; T0398 stays deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-15 — B0011 Manager-issued desired-state delivery ledger checkpoint

- Expected-red API coverage first accepted an unissued delivery identity with HTTP 200, and the migration suite first reported migration 027 absent. Commit `d19a1d0` adds append-only `node_desired_state_deliveries`, unique node/delivery identity, latest-state backfill, and UPDATE/DELETE guards.
- Newly issued desired state, immutable delivery history and audit now share one Manager PostgreSQL transaction. Identified Agent results must belong to the authenticated node and match the issued config version. Unknown/cross-node, mismatched and changed-replay reports return dedicated 409 errors, create no apply/node-state mutation and append redacted denial audits. Exact historical replay still returns the original result after latest-state replacement; identity-free legacy reports remain accepted but unbound.
- Focused and full Manager tests, Manager/Agent vet, 182/182 OpenAPI parity, 120/120 validators, secret scan and two isolated PostgreSQL labs passed. The upgrade lab applied pre-027 migrations, backfilled the one latest envelope still provable and rejected UPDATE/DELETE. The signed-Agent lab retained two issued envelopes, rejected unknown/mismatched results, accepted exact historical replay, rejected changed replay, retained one apply row and persisted three denial audits. Exact cleanup passed.
- Exact reviewed source `26c8edfc972a6683902f4504307d466063f89185` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-26c8edfc-33263`: all 27 migrations, client/SSR build, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 browser contracts with zero skipped/flaky/unexpected. Bearer-free BFF and Keycloak secure-session-cookie tests remained green. Source fingerprint `b77df80102cfddc12e1375280cf85531a0dd28c9126798ce25c6de918fde562c` remained unchanged; retained JSON SHA-256 is `b0a26c367e61f43fab2db5e70a3c9eb60a472bd87a44f8ab6b31579426cfdb61`; cleanup found zero project/runner resources.
- This is Manager issuance evidence, not proof of durable Agent receipt. There is no Agent-local inbox/high-water mark, asynchronous leased delivery, monotonic zone generation, epoch/fence, stale/downgrade rejection, independent PowerDNS/DNS-client observation or newer-generation forward recovery. B0011 and B0012 remain **In Progress**; T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 bounded Agent desired-state inbox checkpoint

- Expected-red Agent tests first failed to compile because the delivery inbox state, receipt API, statuses, transition helpers and fail-closed errors did not exist. A focused validator also failed before the signed service-health harness asserted retained inbox state. Commit `da94092` implements the bounded correction.
- For a nonce-bearing desired state, the Agent now verifies current node scope and configured signature/expiry, hashes canonical desired content, and atomically persists `deliveryId`, config version, content hash and `received` state before disk inspection, rendering, validation or mutation. Exact replay is idempotent; changed identity reuse fails closed; an unresolved earlier receipt blocks a later one; restart resumes a retained receipt; terminal result and Manager acknowledgement remain durable.
- The inbox is bounded to 1,024 entries and 256 KiB per terminal result. Corrupt/full/oversized state blocks later work. Diagnostics expose aggregate counts only. The mode-`0600` state is not encrypted and there is no retention, prune, repair, dead-letter or operator-reconciliation command.
- Complete Manager and Agent tests, vet, formatting, 121/121 validators, 182/182 OpenAPI parity, 18/18 API fixtures, secret scan and shell/diff checks passed. An isolated signed-Agent service-health run verified migration 027 upgrade/backfill/append-only behavior, Manager result binding/replay/rejection, and one completed Agent inbox entry with retained SHA-256 content identity, result and acknowledgement. Exact project cleanup passed.
- The first authorized frontend image attempt stopped at preflight because the active Docker store temporarily lacked the PostgreSQL fixture. Explicit acquisition resolved `postgres:16-alpine` for `linux/arm64` to the previously recorded digest `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`; no substitute digest was accepted.
- Exact reviewed source `cbf99f2b7c6abd63243ef2da557a0ff3cb5c982e` then passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-cbf99f2b-53601`: all 27 migrations, client/SSR build, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 browser contracts with zero skipped/flaky/unexpected. The BFF bearer-free and Keycloak secure-session-cookie contracts passed; the browser retains no OAuth bearer token. Source fingerprint `b77df80102cfddc12e1375280cf85531a0dd28c9126798ce25c6de918fde562c` remained unchanged. Retained JSON SHA-256 is `6ef4d50e781c528b00d043942424347a923465aa9983269425783999adfe39ed`; independent cleanup found zero project containers, volumes or networks.
- B0011 remains **In Progress**. This inbox is node-wide and bounded, not asynchronous leased delivery, a monotonic per-zone high-water mark, zone/recovery epoch, writer fence, stale/downgrade rejection, independent DNS observation or newer-generation recovery. Invalid pre-verification envelopes, nonce-less compatibility and manual Agent operations remain outside it. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 per-node desired-state generation/high-water checkpoint

- Expected-red Manager and Agent tests first failed on the absent generation schema, API/model fields, durable high-water and stale-generation error. Review then exposed a separate historical-terminal-replay defect: after generations 2 and 3 completed, exact replay of generation 2 still entered the apply path. Commit `304b7ec` adds the bounded feature and makes that replay a persisted no-op.
- Migration 028 assigns deterministic positive generations to retained issuance history, restores its append-only triggers, adds unique `(node_id, generation)` history and initializes a durable per-node allocator. Manager allocates before signing, binds generation in the canonical envelope, requires positive generation/nonce for new storage, and refuses to replace a newer latest projection with a stale concurrent write. Allocation gaps are allowed because allocation and issuance storage are separate transactions.
- The Agent saves generation and the node-wide highest-seen value with the inbox receipt before disk inspection, render, validation, staging, service action or DNS probe. Older generations, generation zero after positive high-water and changed identity reuse at one generation fail closed. Signed or expiry-enforced mode requires positive generation. A failed accepted generation remains the high-water; retry requires a newer issuance.
- Complete Manager/Agent tests, formatting, lint/vet, builds, security/log-redaction/audit/compliance/identity/secret checks passed. Migration 028 applied in isolated PostgreSQL; rollback-only QA returned allocations 1 then 2, a stale projection row count of zero and retained generation/config `2`/`generation-v2`.
- Exact reviewed source `766a39b20b1d9ab3167526fa7e11b43f2c287dc0` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-766a39b2-73883`: all 28 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans and 142/142 browser contracts with zero skipped/flaky/unexpected results. BFF opaque-session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `b020bc6a63970ccee0c6a2d082a53f497adcfc3603235eeeef871d4ac1e1248b`; Manager image was `sha256:44413a796cdc3f217d99530337b0f0463849bd8fe8f7817447248942e23b6e02`; quality image was `sha256:db7f571f4d810fbc49cad82c893c131adf4481fc19c3d1f227d46e905e70d5f1`; retained JSON SHA-256 was `f7b55c315a9f09ab68f98cad215b4d552297dc680f1ac14f316d2fd8d8d674d2`; independent cleanup found zero labeled project containers, volumes or networks.
- B0011 remains **In Progress**. This is per-node anti-replay persisted in a mode-`0600` file, not per-zone generation/epoch/lease/fencing, rollback-resistant state, asynchronous leased delivery, operator repair/dead-letter, independent DNS observation or newer-generation forward recovery. The default secure profile is still optional. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 per-node leased desired-state delivery checkpoint

- Expected-red coverage first failed on the absent claim route, queue migration and Agent client contract. Commit `fe8ea40` and migration 029 add a task with every issued envelope; commit `e762062` advances exact OpenAPI route parity from 182 to 183.
- The Agent now POSTs for the oldest eligible per-node task. HTTP `204` is idle. Task ID, token, expiry and attempt are transport-only and excluded from signed desired-state JSON; incomplete metadata, generation zero, missing nonce or missing config version fails before receipt or mutation.
- Manager stores only a SHA-256 claim-token hash. A fixed five-minute lease, deterministic expiry backoff, one active claim per node and older-generation blocking bound delivery. Re-claim rejects a late worker; the fifth expired attempt becomes `dead_letter` and releases the next generation. A valid terminal result atomically acknowledges the task with apply/node/audit state, and exact response-loss replay returns the retained result.
- The raw token is retained only with the Agent's mode-`0600` pending result until acknowledgement. It is not included in Manager audit detail, desired-state signatures or Manager database plaintext. The state file remains unencrypted and rollback-vulnerable.
- Complete Manager and Agent suites, lint/vet, migration/schema guards and 183-route parity passed. `make lab-agent-secure-smoke` applied all 29 migrations and passed signed desired-state processing against fresh PostgreSQL; the task was observed `delivered` on attempt 1 with a token hash and delivery time. Final synchronization passed 38 documents, 12 ADRs, 526 tracker rows, 386/386 traceability, 121/121 validators, 183/183 routes, 13/13 versions, 11/11 Compose renders, secret scan and diff hygiene; 362 known runtime-hardening findings remain open.
- Exact committed source `c3cdc0c0e600b801e83a1fd5315557e1676fe554` passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-c3cdc0c0-98068`: all 29 migrations, client/SSR builds, zero-error lint, scans and 142/142 API/mock browser contracts passed with zero skipped/flaky/unexpected results. The BFF opaque-cookie and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `d90b10a7fc306f71375f8fc46db8d90e83f747c23c96d62a5c618f0f46f37fe0`; Manager image was `sha256:c64933bb5950152e14b6bc6d46336b2d0b3b9583a4539711022617ef707c909a`; quality image was `sha256:42ea984c0876c4a5a995dac212739a67f4ca8ac7a9f55e66fd5c234028563783`; retained JSON SHA-256 was `75c79294ba9caaf4c8230239fe86ae90104bd8b5e742ddf3024a46918c689055`; independent cleanup found zero project resources. The missing fixture tag was restored to the already-approved immutable ARM64 PostgreSQL ID; no substitute was used.
- B0011 remains **In Progress**. The claim is node-wide transport ownership, not a per-zone PowerDNS writer fence. No renewal, supported dead-letter list/replay/disposition, common direct/workflow/ACME/rollback routing, independent DNS observation, rollback-resistant high-water or newer-generation recovery exists. Legacy unleased polling/tokenless acknowledgement can race the leased path. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 desired-state dead-letter operations checkpoint

- Expected-red store/API tests first failed on the absent sanitized delivery projection, inventory/disposition methods and Manager routes. Commit `a1762f7` adds `GET /api/v1/nodes/{id}/desired-state-deliveries` and `POST /api/v1/nodes/{id}/desired-state-deliveries/{taskId}/disposition`, advancing exact code/spec parity from 183 to 185 routes.
- Inventory requires `nodes:read` and returns bounded task metadata without claim tokens or hashes. Retry/supersede requires `nodes:desired_state`, an idempotency key, exact JSON and a bounded control-free reason. Only a current `dead_letter` can transition; retry resets to pending attempt zero, while supersede terminally skips the quarantined generation.
- Migration 030 retains `(task_id,node_id)`-bound append-only actor/action/reason evidence. Task transition, disposition insert and hash-chained redacted audit append are one PostgreSQL transaction. App Owner denial, malformed/unknown input, missing key, duplicate conflict, validation bounds, audit redaction, five-expiration retry and supersede release pass tests.
- Complete Manager/Agent suites, vet, formatting, strict 185/185 routes, 13/13 versions, 11/11 Compose renders, log-redaction, security-hardening, audit-integrity, compliance, identity and secret checks pass. Final isolated project `hexdns_deadletter_715b` applied all 30 migrations, passed signed Agent delivery plus real PostgreSQL retry/disposition/audit verification, and cleaned to zero containers, volumes and networks.
- Exact committed source `2b6df7c6377bb427827a8ad86db25d586b5f3e02` passed the authorized frontend image and full aggregate as run `t0395-2b6df7c6-16522`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. BFF opaque-cookie and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `28aff31a702e9d4951e23eb70286547e1755a17f7916e623ac6d3b0b9a4fbbba`; Manager image was `sha256:252ec5a41591e3bcefe52e4bafdd8f16ebc3e076d5e5b58db93afd31fe9f1fa7`; quality image was `sha256:ef43c1872f503c1736fc05a7c55df292b2dfff6e350202df1dc70b69e3599f3f`; retained JSON SHA-256 was `9dd7cd7bf3b42e6123288cfec2af9fc50ae71f306a3a7c0b12312b8d49914e7c`. Source stayed unchanged and independent cleanup found zero project resources.
- The first image preflight stopped because the local PostgreSQL tag was temporarily absent. The successful rerun approved the same previously recorded immutable ARM64 image ID; no alternate digest was accepted. This is same-daemon regression, not T0398 clean-target evidence.
- B0011 remains **In Progress**. The API cannot prove a prior Agent did not activate, repair Agent-local state, renew a lease, fence a PowerDNS writer, observe DNS convergence or create a newer forward-recovery generation. Legacy unleased compatibility and non-governed mutation paths remain. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 desired-state lease-renewal checkpoint

- Expected-red Manager and Agent tests first failed on the absent renewal Store/API/client/coordinator contracts. Exact route validation then failed at 186 code routes versus the prior 185-route baseline. Commit `7a6a469` adds the exact node-authenticated renewal route, advances code/spec parity to 186/186 and starts Agent renewal before verification for every complete leased claim.
- Manager accepts only exact JSON with task ID and opaque token, extends only the authenticated node's current unexpired claimed task and stores/compares only the SHA-256 token hash. Expiry update and a redacted audit containing task/delivery/generation/attempt and old/new expiry commit in one PostgreSQL transaction. The response never contains a token. Migration 029 already owns the required columns, so no migration 031 was added.
- The Agent renews around half the remaining lease, retries transient Manager failures inside the still-current lease, requires the same task with a strictly advancing expiry, and applies the lease-aware context to service validation/actions and DNS probes. Actual loss cancels work. Stop cancels any in-flight renewal before the terminal result; a review-added regression prevents waiting until the old expiry.
- The first clean PostgreSQL lab exposed SQLSTATE `42804` because the initial renewal expression left timestamp type inference ambiguous. Manager now computes an absolute UTC expiry and writes it as `timestamptz`. The second isolated project `hexdns_renewal_715b` applied all 30 migrations and passed a real Agent claim/renewal, advanced-expiry query, hash-only token retention, sanitized renewal audit, signed desired-state verification, health gate and result report. Both renewal projects and the security-smoke project cleaned to zero containers, volumes and networks.
- Complete Manager/Agent suites, formatting, vet, strict 186/186 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, all 121 validator self-tests, log-redaction, security-hardening, audit-integrity, compliance, identity and secret gates passed.
- Exact committed source `eedefaca3ee1868acfc50e385832009d40c2b914` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-eedefaca-31764`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. BFF opaque-cookie and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `266b5cae9a8b888f4a23d814363e5dc41478ebe3072553ec90ffd87f91f0927e`; Manager image was `sha256:2e2184988960eb560cf75caf57f1d88a43d9ded435cb28a37c00002e3fe7a961`; quality image was `sha256:8d3648c970dd185fb882d2963e6cf151b333e41f7b8d2e1e8e5fda5e6d078683`; retained JSON SHA-256 was `7c20b8942a2a3b6b1806d7452a131e197c81a19c65e526173c2e38dcd7d566f4`; duration was 354 seconds; and independent cleanup found zero project resources. The first preflight stopped on the absent local PostgreSQL tag; the passing rerun verified and reused only the same approved immutable ARM64 image.
- Final synchronization passed 38 documents and 12 ADRs, 526 tracker rows, 386/386 traceability mappings, 121/121 validator self-tests, 186/186 OpenAPI routes, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, formatting, secret scan and diff hygiene. The existing 362 Compose runtime-hardening findings remain open.
- B0011 remains **In Progress**. This renewable claim is node-scoped transport ownership, not a per-zone PowerDNS writer fence. Legacy unleased compatibility, clock-skew qualification, Agent-inbox repair, independent non-activation/provider/DNS observation, common mutation routing, rollback-resistant state and newer-generation forward recovery remain open. Loss after promotion can remain locally uncertain if rollback is disabled or fails. T0398 remains deferred/Blocked and product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 leased Agent protocol-enforcement checkpoint

- Expected-red Agent coverage proved an acknowledged inbox entry still retained `deliveryClaimToken`; expected-red Manager coverage proved the default legacy desired-state GET still returned `200`. Commit `9fc3efd` now purges the top-level raw token after Manager acknowledgement and rejects malformed terminal JSON rather than recording a false acknowledgement. Commit `6b47480` makes leased delivery the default.
- With `HEXDNS_ALLOW_LEGACY_AGENT_DELIVERY` unset/false, unleased desired-state GET returns audited no-store `410` and identity-free/tokenless terminal results return audited no-store `409` before apply-result, task or node mutation. Lab, private-lab, frontend-quality and on-prem management profiles pin false. The explicit true value remains only as a migration escape hatch and reintroduces the old race.
- Full Manager/Agent suites, formatting, vet, strict 186/186 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, all 121 validator self-tests, log-redaction, security-hardening, audit-integrity, compliance, identity and secret checks passed. The signed Agent service-health smoke applied all 30 migrations and proved leased apply, acknowledged-token purge, claim-bound exact replay, default denial audits and exact zero-resource cleanup.
- Exact reviewed source `a71b762b6134b36b14e470fe16e0f4bf78212747` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-a71b762b-48951`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, artifact/browser-secret scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. BFF opaque-cookie and Keycloak browser-bearer-free cases remained green. Fingerprint was `2ca03f1fea34dedec1f141232d27092306846ab50695b10961c6a2fbc10e3995`; Manager image was `sha256:d0df175ea5fee0c21b2923f55e9be24276d2ca93b6b8dacf6c531691f6427c10`; quality image was `sha256:83fa15d2acef421a3da13c9904d81e5a3f324160642b5bcafcef1a71acc49ca1`; retained JSON SHA-256 was `a1b78027496e0fa7e28866404e2e652bf52c49d6aa3e8a60d704714b676e5a65`; duration was 352 seconds. Built-in and independent cleanup found zero project resources.
- B0011 remains **In Progress**. This is still a node-scoped transport lease rather than per-zone PowerDNS fencing. Pending acknowledgement requires local raw-token custody; Agent state remains unencrypted and rollback-vulnerable. Agent-inbox repair, clock-skew qualification, independent non-activation/provider/DNS observation, common mutation routing, newer-generation forward recovery and mandatory mTLS/signing/expiry remain open. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 Manager-time lease checkpoint

- Expected-red Manager and Agent tests first failed on absent `serverTime` and local deadline contracts. Commit `ff01a66` adds Manager time to claim and renewal responses and derives a conservative Agent monotonic deadline from the Manager-authored expiry window and local request start. Missing/malformed, non-positive, over-five-minute-plus-one-second and transit-expired windows fail closed; deliberately far-skewed Manager timestamps work without host-wall-clock comparison.
- Review found an unintended SeedStore nanosecond truncation through the complete Manager suite. That normalization was removed. Full Manager/Agent suites, vet, formatting, strict 186/186 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures and log-redaction/security/audit/compliance/identity/secret gates passed.
- A fresh scoped service-health lab applied all 30 migrations and proved real five-minute Manager-authored claim/renew windows, advancing renewal, signed apply, exact replay, acknowledged-token purge and audited legacy denials. Scoped and independent cleanup found zero containers, networks or volumes.
- Exact reviewed source `8995b52818d7a898fcab83570ece593b81fbf1c7` passed the authorized frontend image and aggregate gates as `t0395-8995b528-62366`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected outcomes. The BFF opaque-cookie and Keycloak browser-bearer-free cases remained green. Fingerprint was `0124036d115e4d1ccd025cba4c2bb1360ea1136fb3339d066ec677f8b6f1c5db`; Manager image was `sha256:103a78d65bd893cded4237eb4431fd9313d93f6af553ba812a589ded26e67010`; quality image was `sha256:1ff79b66240cb1f03f521bd90b63b7323eca087ed1a8366a65890c264183ab6e`; retained JSON SHA-256 was `0818140f48fcd737b37d38dbec6522b17f604402f1405db122e7e54ccb6bcf0b`; duration was 354 seconds; built-in and independent cleanup found zero project resources.
- Rolling upgrades must deploy Manager before Agent because the new Agent intentionally rejects an old Manager response without `serverTime`. B0011 remains **In Progress**: the node transport lease is not a per-zone PowerDNS fence, Manager clock-source/jump behavior is not independently qualified, and Agent-inbox repair, prior non-activation proof, independent provider/DNS observation, common mutation routing, rollback-resistant state and newer-generation forward recovery remain absent. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 legacy Agent transport retirement checkpoint

- Expected-red Manager tests first failed because the legacy compatibility fields still existed in `Config` and `ServerConfig`. Commit `0c95da6` removes those fields, startup wiring and every shipped Compose setting. The authenticated legacy GET remains only as an audited no-store `410` tombstone; terminal results always require both an issued delivery identity and the active claim token, otherwise audited no-store `409` is returned before apply/task/node mutation.
- Full Manager and Agent suites, lint, formatting, strict 186/186 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, 121/121 validator self-tests and log-redaction/security/audit/compliance/identity/secret gates passed. A fresh signed service-health lab applied all 30 migrations, exercised leased apply and exact replay, rejected unissued/mismatched reports and cleaned to zero resources.
- Exact reviewed source `4578263fd28bf93a4ce6c04714e8e0fb431eaf94` passed the authorized frontend image and aggregate as `t0395-4578263f-77277`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected outcomes. The BFF opaque-session and Keycloak browser-bearer-free cases remained green. Fingerprint was `b361a964b3221a36490ea2de28bfd4a1beba07dade72de9ba68b47ab4cea0ba2`; Manager image was `sha256:87367f0d4832ccfbccce36164bd15d1e61be1bab4c2d48f7ad9cf1ae1a2cb38b`; quality image was `sha256:f2cc143a496c73491d834875654d63a383c14b6a32089a39a48861471280891b`; retained JSON SHA-256 was `010d890b12826ffb4e37bf5ac0a3a09b4f21399bda4ce8c3e77e6dba35b6d99a`; duration was 359 seconds. Built-in and independent cleanup found zero project resources.
- B0011 remains **In Progress**. Permanent retirement closes the legacy transport downgrade but does not provide a per-zone PowerDNS fence, Manager time qualification, Agent-inbox repair, prior non-activation proof, independent provider/DNS observation, common mutation routing, rollback-resistant state or newer-generation forward recovery. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 acknowledged Agent-inbox capacity-recovery checkpoint

- Expected-red Agent tests first failed to compile because the persisted prune count/digest/time fields and compaction target did not exist. Commit `0c7a428` adds automatic compaction only when the 1,024-entry limit would block a new receipt. The Agent selects oldest Manager-acknowledged `completed`/`rejected` entries toward a 768-entry target, preserves the generation high-water, and stores a cumulative count, RFC3339 timestamp and chained SHA-256 diagnostic summary.
- Two compaction cycles, digest chaining, state reload, stale old-generation rejection and redacted diagnostics pass. Full-capacity unresolved or unacknowledged history is unchanged and still fails `ErrDeliveryInboxFull`; malformed summaries and acknowledged results retaining claim material fail before mutation. The same-file digest is not keyed, externally anchored or rollback-resistant.
- Complete Manager and Agent tests, vet, formatting, strict 186/186 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures and log-redaction/security/audit/compliance/identity/secret gates passed. A fresh scoped signed service-health lab applied all 30 migrations, verified migration-027 upgrade/backfill guards, applied a leased desired state, retained exact replay, rejected unissued/mismatched results and cleaned to zero resources.
- Exact reviewed source `60d16a753ab275616f793cdda22030fed3bae2e3` passed the authorized frontend image and aggregate as `t0395-60d16a75-86454`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected outcomes. The BFF opaque-session and Keycloak browser-bearer-free cases remained green. Fingerprint was `b361a964b3221a36490ea2de28bfd4a1beba07dade72de9ba68b47ab4cea0ba2`; Manager image was `sha256:87367f0d4832ccfbccce36164bd15d1e61be1bab4c2d48f7ad9cf1ae1a2cb38b`; quality image was `sha256:f2cc143a496c73491d834875654d63a383c14b6a32089a39a48861471280891b`; retained JSON SHA-256 was `2dcc33ca1be053961d60895d2abf16a21b7045bd71a129093c3f38bc399ac4bf`; duration was 351 seconds. Built-in cleanup found zero project/runner resources.
- B0011 remains **In Progress**. This closes acknowledged-terminal capacity exhaustion, not corrupt/unresolved/unacknowledged/ambiguous inbox repair, prior non-activation proof, per-zone PowerDNS fencing, Manager time qualification, independent provider/DNS observation, common mutation routing, rollback-resistant state or newer-generation forward recovery. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 Manager lease-clock guard checkpoint

- Expected-red Manager coverage first failed to compile because the lease-clock source, guard, server wiring and unsafe error did not exist. Commit `42353d0` adds one process-local wall-versus-Go-monotonic reference sampled before every Agent claim and renewal. Divergence above the fixed five-second tolerance, a regressing monotonic reading or an invalid source latches the Manager unsafe for its remaining process lifetime.
- An unsafe sample returns no-store `503 AGENT_LEASE_TIME_UNSAFE` before the delivery store call, so it cannot expire/reclaim/rotate/increment/extend queue state. It appends a redacted `node.desired_state.lease_time_denied` audit event, makes `/readyz` fail, sets `hexdns_agent_lease_clock_safe` to zero and activates critical `AgentLeaseClockUnsafe`. Claim and renewal use the same guarded time sample for their database operation.
- Complete Manager and Agent tests, vet, formatting, strict 186/186 OpenAPI parity, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, log-redaction/security/audit/compliance/identity/secret gates and diff hygiene passed. A fresh lab applied all 30 migrations and passed the complete service-health journey; the smoke observes the numeric safe metric before signed leased apply, exact replay and rejection of unissued/mismatched reports. Exact teardown and independent cleanup found zero project resources.
- Exact reviewed source `3211c0e84f61fec1bc7bd6b060dae87738f4e858` passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-3211c0e8-13629`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `fb9bb983c7b798b5e6f8446b7fe3576f56d0d4004efa30fdb859041835f4e065`; Manager image was `sha256:33c2832931d48defe55ed70bd91e8b778d479df6959183276edd8aa4b2f2d975`; quality image was `sha256:31f36646599ec5f558b9f9d1b8cb2ae657ada123ee34d103e7304967425462e2`; retained JSON SHA-256 was `2d0066492ffc1844334f787d7417a9e116a21dd21464ac7e6a3073f5f44034ec`; duration was 366 seconds. Built-in and independent cleanup found zero project resources.
- B0011 remains **In Progress**. This guard resets on Manager restart, samples only claim/renewal traffic and does not establish external UTC correctness, NTP/PTP health, uncertainty/leap policy or multi-Manager consensus. It is not a per-zone PowerDNS writer fence, quiescence/non-activation proof, common mutation path, independent DNS observation, rollback-resistant state or newer-generation forward recovery. T0398 remains deferred/Blocked pending suitable clean ARM64 execution; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 Manager-restart live-claim acceptance checkpoint

- Expected-red validator coverage first failed because the service-health lab did not restart Manager with a live desired-state claim. Commit `bf3f717` adds the exact claim/restart/competing-claim/renew ordering and a byte-for-byte comparison of the safe PostgreSQL tuple: task ID, `claimed` status, attempt count and claim-hash presence. The hash value and opaque token are never queried or logged by the acceptance assertion.
- The scoped Compose `manager-api` container restarts while PostgreSQL remains healthy. After readiness and administrative re-login, the existing node credential receives `204` from a competing claim, the pre/post tuple remains unchanged, and the original opaque claim token renews the same task. Exact terminal replay and changed-replay rejection then continue through the existing path.
- Focused expected-red/green coverage, shell syntax, 122/122 validator self-tests, strict 186/186 OpenAPI parity, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, secret scan and diff hygiene passed. The existing 362 Compose runtime-hardening findings remain open.
- A fresh lab applied all 30 migrations, verified migration-027 upgrade/backfill and append-only guards, observed the safe lease-clock metric, completed signed leased delivery, retained the live claim through Manager restart, renewed with the original token, retained exact result replay and denial behavior, and cleaned to zero containers, volumes and networks.
- Exact committed source `bf3f71731c875f91a1c7222dbf1b191b3d9b3f1c` passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-bf3f7173-27498`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `fb9bb983c7b798b5e6f8446b7fe3576f56d0d4004efa30fdb859041835f4e065`; Manager image was `sha256:33c2832931d48defe55ed70bd91e8b778d479df6959183276edd8aa4b2f2d975`; quality image was `sha256:31f36646599ec5f558b9f9d1b8cb2ae657ada123ee34d103e7304967425462e2`; retained mode-`0600` JSON SHA-256 was `ec867cccd779a4ad67f2acd5e9b7ddd54e4b3c5f709c9479d1da8b5d5872868b`; duration was 357 seconds. Built-in and independent cleanup found zero resources.
- B0011 remains **In Progress**. This is one Manager process restart against the same healthy PostgreSQL primary, not multi-Manager/database failover, stale-primary fencing, host reboot, interrupted migration, restart-persistent trusted time or per-zone PowerDNS fencing. Agent-inbox repair, independent non-activation/DNS observation, common mutation routing, rollback-resistant state and newer-generation forward recovery remain open. T0398 remains deferred/Blocked pending a suitable clean ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — T0378 bounded authoritative DNS observation checkpoint

- Expected-red validator coverage first failed because the workflow-actions UAT v1 contract explicitly denied any DNS-client observation. The v2 contract requires an exact PostgreSQL-derived query name/value, direct PowerDNS UDP and TCP `dig` commands after persisted-state assertion, exact answers, retained evidence and explicit negative boundaries.
- The first runtime exposed a PostgreSQL JSON-operator precedence defect and stopped before evidence acceptance. A later candidate was rejected by the unchanged-source guard after unrelated index drift; its evidence was not accepted. Commit `bf05553` contains the corrected fail-closed source.
- Exact committed-source run `t0378-bf055538-1784176533-43861` passed the distinct DNS Admin requester and browser-authenticated Platform Admin journey: approve, schedule, unschedule, separately execute and reject. Fresh PostgreSQL retained one succeeded PowerDNS workflow execution, one applied item, one rejected request, one unapplied item, two decisions and six expected audit actions. The browser sent no Manager bearer and local storage held no token material.
- After the database assertions, direct `dig` queries to disposable PowerDNS at `127.0.0.1:5300` for `api-approved.workflow-actions-1784176573704-z114i2.dev.internal. A` returned exactly `10.20.30.60` over UDP and TCP. Retained mode-`0600` JSON SHA-256 is `b7d9ef3d6cff39ded2b5f9f03f88c04d0eaade6716ce6cd384eee52ac7f290c2`; source fingerprint `2d3c633da855b354da5495303d456e3f56103c87c6e9c65b7183b9fc64493876` remained unchanged; duration was 52 seconds; independent cleanup found zero project resources.
- Exact committed source `bf0555386460d362113aa3b58a0477cb27e2a370` then passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-bf055538-44459`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free cases remained green. Retained mode-`0600` JSON SHA-256 is `dd12bfea0c45fec20f706cb8078ceea2968352951b8f67f0fd2e969fd0d9c4f1`; source fingerprint is `fb9bb983c7b798b5e6f8446b7fe3576f56d0d4004efa30fdb859041835f4e065`; duration was 357 seconds; built-in and independent cleanup found zero resources.
- This is one direct-authoritative observation through the current Manager workflow execution path. It does not traverse dnsdist or Unbound, prove caches, fleet convergence, external reachability, the target Agent-only writer, per-zone fencing or forward recovery. B0011 remains **In Progress**. T0398 remains deferred/Blocked pending a suitable clean ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 required Agent DNS-observation checkpoint

- Expected-red Agent coverage first failed to compile because the required-observation setting/helper did not exist. The next red result showed missing probe configuration was detected only after promotion, and a third protected the non-mutating dry-run lane. Commit `747e3a3` defaults `requireDNSProbeSuccess=true`, rejects real-apply startup without health gate/probes/path, loads and requires at least one required probe after staged rendering but before active-file promotion/service action, and requires all required results to pass before LKG or terminal success.
- Restart recovery and an active-version no-op terminal delivery rerun the required observation instead of manufacturing success from local file markers. Manual apply now returns an error on health-gate failure; safe dry-run remains usable without a probe file and reports probing as skipped. Diagnostics expose the policy without adding secret material.
- Full Agent and Manager suites, vet, formatting and focused expected-red/green tests passed. `make lab-agent-smoke` and `make lab-agent-secure-smoke` passed with explicit opt-out because they are enrollment/transport/render labs, not DNS activation proof. `make lab-service-health-smoke` passed with signed leased delivery and three required UDP/TCP/refusal probes, including its Manager-restart journey. Scoped lab teardown removed containers and networks while intentionally persistent `lab_manager-db-data` and `lab_pdns-db-data` volumes remain.
- Exact committed source `747e3a32e82b35cd5156e0c5fc9b398064f3a447` passed `make frontend-quality-image frontend-quality-all` as `t0395-747e3a32-60211`: all 30 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `fb9bb983c7b798b5e6f8446b7fe3576f56d0d4004efa30fdb859041835f4e065`; Manager image was `sha256:33c2832931d48defe55ed70bd91e8b778d479df6959183276edd8aa4b2f2d975`; quality image was `sha256:31f36646599ec5f558b9f9d1b8cb2ae657ada123ee34d103e7304967425462e2`; PostgreSQL image was `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`; retained mode-`0600` JSON SHA-256 was `9e896864083caf4256959e9867721bea211a0d687635653a660b7ea125ec32b4`; duration was 417 seconds. Aggregate cleanup found zero project/runner resources with unchanged source.
- This is a static Agent-local probe gate, not desired-content-derived independent observation. It does not prove primary hash/serial read-back, secondary quorum, resolver/cache/fleet convergence, production reload, Agent-only writer fencing or forward recovery. Automatic rollback remains disabled by default, so post-promotion failure may leave uncertain local files when rollback is disabled or fails. B0011 remains **In Progress**; T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 signed desired-state activation-probe checkpoint

- Expected-red Agent tests first failed because the bounded activation-probe validator and signed desired-state execution path did not exist. Manager tests failed because desired state had no activation-probe contract, and migration coverage failed because migration 031 was absent. Commit `00901ab` adds the bounded contract after those failures; commit `3e8597a` separately makes a pre-existing lease-clock fixture relative to execution time without weakening its jump/no-mutation assertions.
- Manager now validates supplied `activationProbes`, persists them in migration 031, includes them in immutable desired-state delivery and Ed25519 signing, and returns `ACTIVATION_PROBES_INVALID` before generation/storage for malformed supplied input. Empty input remains a planning/topology-compatible Manager value, while default-strict real Agent apply rejects it before activation.
- The polled Agent validates and runs the exact signed delivered probes for real apply, restart recovery and active-version no-op acknowledgement. The node-local probe file remains for manual apply/periodic diagnostics and no longer decides signed polled activation. The service-health lab embeds required UDP/TCP/refusal expectations in both Manager-issued generations.
- Focused Agent/Manager API/migration/store coverage, complete Manager and Agent suites, vet/lint, strict 186/186 OpenAPI parity, 13/13 version projections, 11/11 Compose renders and 18 maintained API fixtures passed. A fresh service-health lab applied all 31 migrations, verified signed probes, retained the Manager-restart live claim, promoted `slice13-service-health-1784182676`, retained replacement idempotency, rejected unissued/mismatched reports, and passed. Scoped teardown removed lab containers and the network; the intentional `lab_manager-db-data` and `lab_pdns-db-data` volumes remain.
- Exact committed source `00901ab7cba941565673d51d231f17dcfd4abf36` passed `make frontend-quality-image frontend-quality-all` as `t0395-00901ab7-71320`: all 31 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `3535bc5c45213822046d50551a2173402d570d930307599c86873c164c3ad930`; Manager image was `sha256:a94fa55ffbc9d2d3196f82abc2e8bc781e3a254267ce0744dd82bd5cba02399f`; quality image was `sha256:08ce2cff9575d339752300583c6e6c7571889ec87bb9f0008daa1ad028587d28`; retained mode-`0600` JSON SHA-256 was `568b8bbc000d126e0d81322fc7614e915c4a43fffab6e0528c526a4843cd9dca`; duration was 363 seconds. Aggregate cleanup found zero project/runner resources with unchanged source.
- This is signature binding, not semantic or independent observation. The API caller supplies expectations rather than Manager deriving the intended RRset/hash/serial; expected answers use subset semantics; the Agent is both writer and observer. Primary read-back, secondary/resolver/fleet convergence, per-zone fencing, a common Agent-only writer path, production reload, rollback-resistant repair and newer-generation recovery remain absent. B0011 remains **In Progress**; T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 exact workflow provider read-back checkpoint

- Expected-red Manager tests first failed because the provider contract and implementations had no structured `ReadZone`, result models had no read-back evidence, and workflow execution could not prove exact post-mutation state. Commit `4767cbe` adds PowerDNS/Mock structured zone read-back, zone-bound present/absent RRset hashes, zone metadata hashes and durable evidence on each workflow item.
- Workflow create/update-zone now verifies canonical zone name and kind. Record upsert/delete prepares and hashes the complete sibling-preserving intended RRset or exact absence before mutation, then requires exactly one equal read-back RRset or no RRset. TTL/value/extra-answer/duplicate/name/type/zone differences fail equality. Missing or mismatched read-back after provider-reported apply becomes durable ambiguous `DNS_APPLY_OUTCOME_UNKNOWN`; it is not blindly retried and safe errors omit record values/provider bodies.
- Focused expected-red/green tests, complete Manager/Agent suites, formatting, vet/lint, strict 186/186 OpenAPI parity, 13/13 versions, 11/11 Compose renders, 18 API fixtures, 122/122 validator tests and log-redaction/security/audit/compliance/identity/secret gates passed. The signed all-31-migration service-health lab passed Agent enrollment, leased apply, Manager restart, exact replay and fail-closed invalid reports.
- Exact committed source `4767cbeaa75877121778b68175e7344b3b8c5852` passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-4767cbea-88433`: all 31 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `f9c6ff47e6c9cce71f3497ee65f6d34f504b12ee760b7cfb584d55c1559c296a`; Manager image was `sha256:ee1224157c25d43b5ce59f5156c1ddc3a373d954ecc42d1c09f75102eec6aab9`; quality image was `sha256:5748a97fce389028fc93f654271e3d772f1d9d836bb5baada740a7d2e072e3cd`; retained mode-`0600` JSON SHA-256 was `708a32fd121abd1edacc9dd23597fd36fca200cb6ff48aef012819af2523ca22`; duration was 357 seconds; cleanup found zero project/runner resources with unchanged source.
- The same implementation commit passed workflow-actions UAT v3 as `t0378-4767cbea-1784186268-89020`. Fresh PostgreSQL retained equal expected/observed RRset hashes and a positive observed PowerDNS serial; the distinct-role browser remained bearer-free; direct authoritative UDP/TCP queries returned exactly `10.20.30.60`; source remained unchanged; cleanup found zero resources. Retained mode-`0600` JSON SHA-256 is `6727387435e404def033aeed0ff07469c5c0a0ce15eef39f6970303d7b488db0`.
- B0011 remains **In Progress**. This is synchronous same-Manager/same-provider read-back, not an independent observer or the target fenced Agent-only writer. Direct apply, rollback, ACME and manual Agent paths do not share it; PowerDNS zone update does not apply Manager-only metadata; secondary/resolver/fleet convergence, per-zone epoch/fence, production reload, rollback-resistant repair and newer-generation recovery remain absent. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 common Manager record-mutation read-back checkpoint

- Expected-red Manager tests first proved five missing guarantees: direct record upsert/delete returned no provider read-back evidence, direct mismatch returned false HTTP 200 success, rollback success retained no read-back, and rollback mismatch still marked the request rolled back. The existing direct dry-run no-read/no-write constraint remained green.
- Commit `11297e7` adds `executeAndVerifyProviderRecordMutation` and routes compatibility direct, governed workflow, and workflow rollback record upsert/delete through it. Each real provider-reported success receives exactly one structured `ReadZone`; the complete intended sibling-preserving RRset or exact absence must match canonical zone/name/type, TTL and values. Missing or mismatched state becomes HTTP `502 DNS_APPLY_OUTCOME_UNKNOWN`; direct apply records unknown/non-applied state without an applied audit, and rollback persists failure evidence without setting `rolled_back`. Errors and audits omit record values and provider bodies.
- Complete Manager and Agent suites, Dockerized formatting/vet, strict 186/186 OpenAPI routes, 13/13 version projections, 11/11 Compose renders, 18/18 frontend fixtures, tracker/traceability validators and log-redaction/security/audit/compliance/identity/secret gates passed. A fresh service-health lab applied all 31 migrations and passed signed leased delivery, live-claim Manager restart, exact replay and invalid-report denial.
- Exact implementation source `11297e71226c0657d481e8ae8dfd77e3eb32fd13` passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-11297e71-852`: all 31 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `6130387c7b7e407df4c5701bfce29e29bf7e1e4a0fff8d2bd3d780ee12ac9bb5`; Manager image was `sha256:3fca8127b5e92b4e577408ba4ab87381b7bd079e488f75939ac7f8e9aa0029da`; quality image was `sha256:1bc1bec30b81f4bc05ce13b5f07386341b2dae3c6937e6caf0168d70058266ed`; PostgreSQL image was `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`; retained mode-`0600` JSON SHA-256 was `204ec314f5b9f5c2deac8a5b44852a12e9ea936edcf7a60c0ee515d0d8809803`; duration was 370 seconds; cleanup found zero project/runner resources with unchanged source.
- The same commit passed workflow-actions UAT v3 as `t0378-11297e71-1784188097-99828`. Fresh PostgreSQL retained equal expected/observed RRset hashes and a positive observed PowerDNS serial; the distinct-role browser remained bearer-free; direct authoritative UDP/TCP queries returned exactly `10.20.30.60`; source remained unchanged; cleanup found zero resources. Retained mode-`0600` JSON SHA-256 is `c8c9896218b068107b0a49eef2cb9168733f151626caaaba3ecfeb450a204cac`.
- B0011 remains **In Progress**. The helper covers Manager direct/workflow/rollback records, but compatibility zone operations, ACME DNS-01 and manual Agent operations remain separate. Observation is still same-Manager/same-provider; the target Agent-only normal writer, per-zone fence, independent observed-state reconciliation, production reload, rollback-resistant repair and newer-generation forward recovery remain absent. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0010 persisted zone change-set concurrency checkpoint

- Expected-red Manager and PostgreSQL coverage established the missing exact generation/hash contract, idempotent replay, append-only command history, same-zone concurrency and drift boundary. The first live deterministic two-writer attempt exposed SQLSTATE `40001`; commit `29178d9` retains the explicit zone-row fence under `READ COMMITTED`, so the waiter sees the winner and returns the required typed stale conflict. A separate expected-red tamper case showed that record-table comparison alone did not verify stored projection JSON; canonical projection self-verification now rejects that corruption before read or write.
- Migration 032 adds `zone_desired_states` plus append-only `zone_change_sets`. Existing zones receive a deterministic unmanaged generation-zero view. With the default-disabled feature enabled, the new API requires an exact expected generation/hash and complete bounded RRset operations; a real result increments exactly once, a no-op does not increment, exact retry returns retained state, changed-key reuse conflicts and audit evidence omits record values. First real opt-in fences later Manager CRUD/workflow/direct/rollback/ACME writes for that zone.
- Complete Manager and Agent suites, formatting, vet/lint, Manager build, strict 188/188 OpenAPI route parity, 18 API fixtures and secret scan passed. The first canonical validator run safely failed because its exact route-count regression still required 186/186; the baseline and current canonical route statements were advanced to the implemented 188/188 while historical evidence retained its original counts. All 122 validator self-tests then passed. `make lab-zone-change-set-qa` passed a populated migration 031-to-032, one-winner/one-stale concurrency, stale/no-op/replay/key-conflict, immutable ledger, audit redaction, stored-projection tamper, record-table drift, legacy fencing and exact zero-resource cleanup on the approved ARM64 PostgreSQL fixture.
- Exact implementation source `29178d900c7fed3fcc7dc155fa0d87f96e038568` passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-29178d90-9678`: all 32 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF session and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `d17831867b0ed772e00fc772f536cafcfc6a24a454d7a2117e93d988ec03a0b8`; Manager image was `sha256:a945cfc0a7bebbbc6ee9512c5c5964e259267c95542cea0d4cadcf86921d8b2f`; quality image was `sha256:f9a242c5004bd416824ebc63f6ae65815f1ac9b09bac523b2a97dd90570c548f`; retained mode-`0600` JSON SHA-256 was `0a44fa364da0a5f7db0a405c9c90025c1624847e8833cf65d348bafd9664698c`; duration was 363 seconds; cleanup found zero project resources.
- Final synchronization passed 38 canonical documents and 12 ADRs with zero warnings/errors, the 526-row tracker with 88 Done and zero Ready, 386/386 traceability, 122/122 validator self-tests, strict 188/188 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, secret scan, Dockerized formatting, shell syntax and diff hygiene. The first formatting attempt was sandbox-denied at the Docker socket; the authorized identical rerun passed. The existing 362 runtime-hardening findings remain open.
- B0010 remains **In Progress**. The endpoint commits Manager desired state only: no PowerDNS operation, Agent task, outbox, SOA serial, activation, independent observation or recovery generation occurs. A legacy provider call can still race the first opt-in between its pre-check and remote side effect. Agent/observer vector consumption, common fenced publication, independent DNS convergence and forward recovery remain open. T0398 remains deferred/Blocked pending a suitable initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 per-zone compatibility-provider fence checkpoint

- Expected-red store/API/PostgreSQL coverage first failed because no durable provider-attempt contract existed. Subsequent red cases proved a same-zone retry could reach the provider after uncertainty, first change-set opt-in could commit during an in-flight legacy provider call, compatibility zone update lacked exact read-back, and the desired-zone hash did not bind Manager-only zone-kind metadata. Commit `bb9a576` corrects each case with migration 033, a distinct zone-metadata hash and one shared zone-row lock.
- Covered direct/workflow/rollback record mutations, compatibility zone create/update/delete, governed workflow zone update/delete and ACME present/cleanup now reserve one per-zone `dispatching` attempt before remote mutation. Exact read-back closes success. Provider/read-back/finalization uncertainty becomes `ambiguous`; later writes and first opt-in return a sanitized conflict without blind replay. Startup converts stale dispatch to ambiguity and does not call the provider. Attempt/audit evidence contains hashes, safe identifiers/codes, serial and time rather than RR values, provider bodies, credentials or challenge material.
- Complete Manager/Agent suites, formatting/vet/lint/build, strict 188/188 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, 122/122 validators, log-redaction/security/audit/compliance/identity/secret gates and diff hygiene passed. The live ARM64 PostgreSQL harness passed populated migration 031-to-033, change-set and provider one-winner behavior, ambiguous quarantine, metadata precondition, append-only/state-machine enforcement, redaction and zero-resource cleanup.
- Exact committed source `280c6313bd7055a9339340fbb92bae2b7ccb143b` passed `make frontend-quality-image` and `make frontend-quality-all` as `t0395-280c6313-38372`: all 33 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected results. Opaque BFF and Keycloak browser-bearer-free contracts remained green. Source fingerprint was `e3c602fe6c9b4aaf498c3699cea5d9896a1b9568be628c6bd94a2ebfdb96a30d`; Manager image was `sha256:e9be6ab8d4a52c999d36e1a0a47ad76210d2b62895f774bec3178b5df12b2dfe`; quality image was `sha256:f42c6b0754b79ca86e253d95fa8532b1db91119bc922dcd9a539f35661173577`; retained mode-`0600` JSON SHA-256 was `96d64f52fde7d0db97b4aa7e861154d886654b033b8ac64b60dbf06f49bdc4aa`; duration was 365 seconds. Built-in and independent cleanup found zero resources.
- Final synchronization passed 38 canonical documents and 12 ADRs with zero warnings/errors, the 526-row tracker with 88 Done and zero Ready, 386/386 traceability, 122/122 validator self-tests, strict 188/188 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, secret scan, Dockerized formatting, shell syntax and diff hygiene. The first tracker run correctly rejected one repeated code path, which was removed; the first formatting run was sandbox-denied at the Docker socket and the authorized identical rerun passed. The existing 362 runtime-hardening findings remain explicit.
- B0011 remains **In Progress**. Quarantine has no operator reconciliation API; DNSSEC, workflow zone creation and Agent publication remain outside this compatibility fence. The actual Agent/PowerDNS writer does not enforce a per-zone generation/epoch/token, observation is not independent, and multi-Manager/database failover plus newer-generation recovery remain unproved. T0398 remains deferred/Blocked pending a suitable clean ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 exact provider-outcome reconciliation checkpoint

- Expected-red store/API coverage first failed to compile because the reconciliation contract did not exist. Implementation review corrected an invalid dispatch-time field reference and added explicit RRset-deletion/absence coverage. The live populated PostgreSQL migration exposed an older applied migration-033 shape without `manager_zone_metadata_hash`; migration 035 forward-repairs that shape deterministically instead of rewriting migration history.
- Commit `c68820b` adds `dns:export` unresolved inventory and a `dns:apply` reconciliation POST. It never retries or force-clears the retained mutation. Only fresh exact same-provider RRset/zone presence or absence may change one `ambiguous` attempt to `succeeded`, release its per-zone reservation and append one immutable actor/reason/idempotency decision plus audit in the same PostgreSQL transaction. Exact replay performs no provider read; mismatch, unavailable/wrong provider and changed decisions retain quarantine. Migration 034 makes the reconciliation ledger append-only.
- Aggregate integration found that omitted desired-state `activationProbes` were marshaled as JSON `null`, violating the PostgreSQL array constraint and returning HTTP 500 in the secure-Agent journey. Commit `c8a3f58` normalizes the API/signing and PostgreSQL inputs to `[]`; the focused regression and complete secure-Agent journey pass.
- Complete Manager/Agent suites, formatting/vet/lint/build, strict 190/190 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, 122/122 validator tests and the live populated 031-to-035 provider/change-set harness passed. The harness covers exact presence/absence reconciliation, one-winner/idempotent release, historical metadata repair, append-only ledgers, audit/error redaction and zero run-owned resources.
- Exact source `6cdf956094789e39a2039081cb3db0234c3a9659` passed the supported frontend image and aggregate as `t0395-6cdf9560-67033`: all 35 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped/flaky/unexpected outcomes. Opaque BFF session and Keycloak browser-bearer-free contracts passed. Source fingerprint was `0901ee18c86f53d86fc5ac033eafa9512a27c37e8c6b9b71964ca25c1ddf4831`; Manager image was `sha256:70005ca67dd43672fd73d1f1ccedc1e8c3b3716ce1f19347f8446bd9b69ecb01`; quality image was `sha256:2f7787a1fd547e38c5311da3a19ec7dc9164f255a5858d40fb82e7cd3c3eec48`; retained mode-`0600` JSON SHA-256 was `008108c560f2a78e63cb07957378167a391745ca5fb9f4ac489a052a53e1d3e7`; duration was 360 seconds; cleanup found zero project/runner resources with unchanged source.
- `make test-regression` passed Manager/Agent tests, API fixtures, PowerDNS/Unbound/dnsdist DNS checks, workflow publication, secure Agent, Manager-restart service health, HA, and scheduler QA. Scheduler run `t0370-6cdf9560-1784217425-68984` passed 61/61 scenarios and all 35 migrations with retained SHA-256 `a437ab621374a19dccfd6bec1fbeffec624514d1f5ecdc6a9a35558a72829bce` and zero run-owned resources. `make test-security` separately passed log redaction, runtime hardening, audit integrity, compliance, identity and secret scanning. Base lab containers/network were removed; its documented persistent database volumes remain.
- B0011 remains **In Progress**. DNSSEC, workflow zone creation and Agent publication remain outside the compatibility fence; no Agent-enforced zone generation/epoch/token, independent observer/quorum, multi-Manager/database-failover proof or newer-generation forward recovery exists. Broad `make test-uat` remains explicitly unfinished. T0398 remains the sole Blocked row pending an initially empty disposable ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 DNSSEC provider-fence and exact-replay checkpoint

- Expected-red DNSSEC coverage first failed because the canonical DNSSEC state hash was absent. The first successful-retry implementation then proved duplicate enable/status/zone-read calls. Commit `7bfe00b` adds the missing canonical contract, routes DNSSEC enable/disable through the durable per-zone reservation and stores a bounded idempotency identity in migration 036.
- The Manager now reserves before PowerDNS mutation, binds DNSSEC state plus Manager zone metadata, requires exact provider DNSSEC status and zone read-back, and persists the Manager projection only after verification. Remote/read-back/local-finalization uncertainty remains quarantined without redispatch. An exact completed retry reconstructs and returns the full retained API `data`; changed operation/key reuse conflicts. Senior review added concurrent API and PostgreSQL one-winner tests.
- The live zone/change-set harness migrated through all 36 migrations and passed DNSSEC/provider concurrency, exact replay, invalid/duplicate key rejection, reconciliation, append-only/state-machine constraints, redaction and exact cleanup. The dedicated DNSSEC lab smoke passed the default-disabled control-plane boundary and reported live PowerDNS state as `not_signed`; it does not prove production signing, custody or rollover.
- The first aggregate regression correctly stopped on the scheduler harness's stale exact error text. Commit `cc702a9` updates that assertion to the strengthened 8–512-character/no-whitespace/no-control idempotency contract without weakening production validation. Focused scheduler QA and the full regression then passed `61/61` scenarios across all 36 migrations; retained run `t0370-cc702a91-1784221888-98364` has SHA-256 `8cc158eb6790bc46080bc377350b7b803d249eaab0f4158f36701565a7545a01` and zero run-owned resources.
- Exact source `cc702a91fe6527ca3bfc1817bbbc6bc4ff4a4ff4` passed the supported frontend aggregate as `t0395-cc702a91-96851`: all 36 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans and `142/142` browser contracts with zero skipped/flaky/unexpected outcomes. BFF opaque-cookie and Keycloak browser-bearer-free cases passed. Fingerprint was `69f3afc39079e241223a98494271f8f5e8062bd65f3c47f09ecc71ec96696a60`; Manager image was `sha256:d8e717ff368500da5fceecf2213c6300dfe21250aead3714d59226ac036c6db4`; quality image was `sha256:ada8f56c5f6ed6152eaf4992321768b59a96d99d390fb113ad51ec07b9b58332`; retained JSON SHA-256 was `ee7d7e61732044324b82a6281166209b3bb0ffc52d505e75e43ff89c254b3bc2`; cleanup found zero project/runner resources with unchanged source.
- Full Manager/Agent, live DNS/workflow/secure-Agent/service-health/HA regression, dedicated security, strict `190/190` route parity, `13/13` versions and `11/11` Compose renders pass. The known 362 non-strict runtime-hardening findings remain open.
- B0011 remains **In Progress**. Workflow zone creation and Agent publication remain outside the compatibility fence. DNSSEC key/trust-anchor bytes are not part of the fence hash; custody, rollover, independent validation, Agent-enforced zone epoch/token, multi-Manager/database failover and newer-generation recovery remain open. Broad UAT is unfinished. T0398 remains deferred/Blocked; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-16 — B0011 governed workflow zone-creation fence checkpoint

- Expected-red API and PostgreSQL cases proved that governed `create_zone` reached the provider without binding the newly generated Manager zone UUID to the durable outbox or reserving the zone through the compatibility fence. Commit `c4c633c` corrects the boundary: `RecordExecutionStart` atomically creates the Manager zone and stores its UUID in the resolved desired state/outbox, the handler reloads that durable state, and provider dispatch begins only after the per-zone reservation. Success requires exact zone-metadata read-back; provider, read-back or local-finalization uncertainty remains quarantined and blocks covered later writes.
- Senior review bounded the derived per-workflow-item provider idempotency identity and kept the fence integration create-only until higher-level replay semantics for other item types are complete. No migration or OpenAPI surface changed; the implementation uses the existing workflow outbox/attempt and provider-fence schemas.
- The first complete scheduler QA exposed a real regression before provider dispatch: the system principal string `system` was written to nullable UUID `audit_events.actor_user_id`. Bounded diagnostics retained the redacted SQLSTATE evidence. Commit `88b413d` leaves system and non-user attribution null in the UUID field while retaining direct-user UUID and API-token-owner UUID attribution; the expected-red system test and senior-review API-token case both pass.
- Exact source `a770c02b45f7a398991cd84a81fe53b483783ab7` passed the promoted PostgreSQL scheduler run `t0370-a770c02b-1784227050-44178`: all 36 migrations and `61/61` scenarios, including valid-claim preservation, expiry/recovery/completion on attempt 2, automatic dispatch, compare-and-set behavior, database-loss recovery, idempotency conflict and startup recovery without provider replay. Retained mode-`0600` JSON SHA-256 is `5e712f5ee394de08c5d7f8e9965b750ff11bba4e748afabadb121127a5f6e2e9`; source fingerprint is `9abc2205e4a28a2329e48696b5a86def7d4b58dc99f96f133c32fb64a016ad5d`; cleanup found zero run-owned resources with unchanged source.
- The same exact source passed `make frontend-quality-all` as `t0395-a770c02b-42305`: all 36 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, artifact/browser-secret scans, and `142/142` API/mock browser contracts with zero skipped, flaky or unexpected outcomes. Opaque BFF cookie and Keycloak browser-bearer/localStorage-free cases passed. Retained JSON SHA-256 is `4eac1f805821b44ffa725d686f09220ed52df2cec2de04788060dc8c2ecd8f72`; cleanup found zero project/runner resources with unchanged source.
- Complete Manager tests, formatting, Manager/Agent vet, Manager build, the fresh PostgreSQL zone/change-set harness and the full API/DNS/workflow/signed-Agent/service-health/HA regression pass. The final dedicated security gate passes log redaction, password/session/token hardening, audit integrity, compliance, identity and high-confidence secret scanning. Strict contracts pass `190/190` OpenAPI routes, `13/13` version projections and `11/11` Compose renders; the existing 362 non-strict runtime-hardening findings remain open. The scheduler harness uses a process-local mock provider and makes no live DNS publication claim; the full regression proves live DNS paths separately but is not real-role PowerDNS create-zone UAT.
- B0011 remains **In Progress**. Force-clear/repair, Agent-enforced per-zone generation/epoch/fencing, independent observation/quorum, DNSSEC custody/rollover, multi-Manager/database failover, stale-primary exclusion and newer-generation forward recovery remain open. Broad UAT is unfinished. T0398 remains deferred/Blocked pending a suitable initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0011/B0013 signed per-zone delivery-fence checkpoint

- Expected-red Manager API, Seed store, Agent-state, migration and live PostgreSQL cases first proved the absence of a per-zone delivery contract. Commit `142f0f39a302b972084d08390a9567af6f38b607` and migration 037 add an opt-in signed Manager-to-Agent fence for already-managed zones. The fence binds the actual enrolled/requested `auth-primary` role, assigned node, canonical zone identity, exact desired generation/hash, signed validity window, fixed initial zone/recovery epochs and a durable monotonically increasing token. Configuration-only delivery remains backward compatible without `zoneIds`.
- The Agent requires signature and expiry verification for fenced delivery, validates exact role/scope/window/order, and atomically persists the normal receipt plus each per-zone high-water before render, staging, activation, service action or probes. It rejects stale generation/epoch/recovery/token, reused token, wrong scope and same-generation/different-hash delivery. Existing per-zone high-water survives later config-only delivery.
- Separate senior review found and corrected two defects before acceptance. First, the zone projection could change after token allocation but before desired-state/task persistence; both stores now revalidate the actual node role/assignment, exact zone generation/hash and allocated sequence in the final persistence transaction. Second, the final stale-fence failure was incorrectly mapped to a generic record conflict; the API now preserves `409 NODE_ZONE_DELIVERY_FENCE_STALE`. Safe allocation/generation gaps remain explicit.
- Exact implementation source passed focused expected-red/green coverage, complete Manager and Agent suites, formatting/vet/lint/build, fresh populated zone/change-set PostgreSQL QA through all 37 migrations, strict `190/190` routes, `13/13` version projections, `11/11` Compose renders, `18/18` API fixtures, `122/122` validator self-tests, security/audit/identity/redaction/secret gates and exact cleanup.
- `make frontend-quality-all` passed as `t0395-142f0f39-71653`: all 37 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and `142/142` API/mock browser contracts with zero skipped, flaky or unexpected outcomes. Opaque BFF-cookie and Keycloak browser-bearer/localStorage-free cases remained green. Retained mode-`0600` JSON SHA-256 is `6d3575b97810f764aa33c5f5585fb0fa21dcaa5153f581d66bb7f4d0c5cfea0c`; source fingerprint is `4362762545029e0618197eda314c400d79622b081cd0e3d5dae6f19e17c069f3`; Manager image is `sha256:816a56246491d25df3a985509d76e015d87c6bf14bc1a9afbae838fadf2f29fa`; quality image is `sha256:735d434a14706717fb7ce3af1884aef1e3f1ceee0869f72602055b39b819eaa6`.
- The full `make test-regression` passed Manager/Agent suites, API fixtures, live PowerDNS/Unbound/dnsdist UDP/TCP/refusal paths, Manager provider apply/delete, governed workflow publication, signed leased Agent apply/renewal/dead-letter, service-health/Manager restart, two-site HA and scheduler QA. Final scheduler run `t0370-142f0f39-1784232350-82150` passed `61/61` scenarios across all 37 migrations with retained SHA-256 `2f2833551b84707950cb1ee0d1336136bd36ce01c827c0104c8ddfe1a86d6ca0`. Base lab and temporary image-GC pins were removed; independent cleanup found zero labeled containers, volumes, networks or source mutation.
- Docker Desktop removed the approved Manager/quality images and pinned Bun/Playwright bases between phases. The approval guard failed closed. Exact pinned bases were restored, current-source fixtures rebuilt to the same immutable IDs, and temporary stopped labeled pins protected only the final aggregate from external image GC; no approval or test guard was weakened.
- B0011 and B0013 remain **In Progress**. This is a control-channel anti-replay fence, not a renewable PowerDNS writer lease or stale-writer exclusion mechanism. `zoneIds` is opt-in; there is no authorized cross-node promotion or epoch transition; the mode-`0600` Agent high-water is privileged-rollback vulnerable; independent observation/quorum, multi-Manager/database failover, restart-persistent trusted time, newer-generation recovery and mandatory production mTLS/signing/expiry remain open. Broad UAT is unfinished. T0398 remains deferred/Blocked pending a suitable initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 bounded BFF rate-limit checkpoint

- Expected-red BFF tests first proved the absence of login and authenticated-API request budgets. Commit `399c511` adds process-local fixed-window limits: local login, OIDC initiation and bootstrap share a salted/hashed direct-socket-peer key; authenticated API traffic uses the opaque session hash; logout remains available; denial is generic no-store `429 BFF_RATE_LIMITED` with `Retry-After`; both key maps are bounded, reclaim expiry and fail closed at capacity. Production and Vite configuration accept only positive safe integers and publish explicit 10/60-second login, 600/60-second API and 20,000-key defaults.
- Security review retained the direct socket peer as the only trusted pre-session identity. A real loopback middleware test proves changing `X-Forwarded-For` cannot bypass the budget. This deliberately aggregates clients behind a reverse proxy until an authenticated trusted-proxy/normalization contract exists. The fixed window, process-local reset, distributed enforcement gap and boundary-burst tradeoff remain explicit.
- Focused BFF/OIDC tests pass 25/25, including local/OIDC/bootstrap sharing, per-session API isolation, logout, expiry reset, bounded-map recovery, invalid configuration and forwarded-header spoofing. TypeScript, client/SSR build, zero-error lint, strict 190/190 routes, 13/13 versions, 11/11 Compose renders, 122/122 validators, secret scan and invalid-zero configuration rejection passed.
- The first exact Docker aggregate at `399c511` is rejected evidence: the production-default login budget was correctly exhausted by the full suite's repeated isolated loopback sessions, and the artifact scanner refused to retain credential-bearing error contexts. Exact cleanup removed that run. Commit `70d8fa2` sets an explicit bounded test-only loopback budget of 1,000 for the Playwright web server; production defaults remain unchanged and rate limiting remains active.
- Exact source `70d8fa2dab3f3e5c2e2ef376eefc833b142d3984` passed `make frontend-quality-all` as `t0395-70d8fa2d-8743`: all 37 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, preparation/scans, and 142/142 API/mock browser contracts with zero skipped, flaky or unexpected outcomes. Source stayed unchanged; cleanup found zero run resources. Retained JSON SHA-256 is `0e7a276e79dfd404083954d7c0be265937534069960f64daf220dc19336325ee`; source fingerprint is `dbd923af07dfb0564791081fec35992cbf5d291c9e0bfe9c8a33cd1567f89266`; quality image is `sha256:68d0c2d4b391d0a9dfaf76b551a3401c372fd5a678a32b48afd4a0ce5c217af1`.
- Final synchronization passed 38 canonical documents and 12 ADRs with zero warnings/errors, the 526-row tracker with 88 Done and zero Ready, 386/386 traceability, 122/122 validators, 190/190 routes, 13/13 versions, 11/11 Compose renders, 18/18 API fixtures, Dockerized formatting, secret and diff hygiene. `make test-security` passed redaction, password/session/token hardening, break-glass default, audit integrity, compliance, identity and secret scans. Scoped lab teardown left zero containers/networks; the two documented persistent database volumes remain. The first `fmt-check` attempt was sandbox-denied at the Docker socket; the authorized identical rerun passed.
- B0008 remains **In Progress**. Live Keycloak lifecycle, shared encrypted session/token custody, refresh-token reuse detection, distributed revocation/rate limiting, trusted-proxy client identity, accepted linking/recovery ceremony, strict nonce CSP, MFA/step-up, independent QA/UAT and production monitoring remain open. T0398 remains the sole formal Blocked task pending clean-target ARM64 evidence; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 per-response CSP nonce checkpoint

- Expected-red tests first proved that SSR-generated inline styles were not nonce-bearing, the catastrophic error page used an inline event handler, and malformed nonces were accepted. Commit `930be0df6bc0d89ff63a9c1d65fb044cb4e36cf6` adds a server-owned fresh 32-byte Base64 nonce per response, exact fail-closed validation, trusted SSR-context propagation, forged-header removal, TanStack script/style-element nonce support, nonce-aware catastrophic HTML, `script-src-attr 'none'` and no executable `'unsafe-inline'`.
- Development exposed and corrected a Base64 `+` matcher defect, a cross-realm `Request` reconstruction defect and a client/server import-boundary defect. Senior review then found and corrected a late-failure path that could rewrite headers after streaming had begun; the production wrapper now destroys an already-started response.
- The dedicated error-page tests pass 2/2 and CSP/SSR tests pass 5/5. Focused lint has zero errors and the existing 16 Fast Refresh warnings. `/login` and `/src/router.tsx` both return 200 in the Vite development smoke.
- The actual production console image was exercised on loopback with the explicit insecure-development override while externally constrained to UID/GID 65532, a read-only root, tmpfs, dropped capabilities and `no-new-privileges`. Two responses returned 200 with distinct 256-bit nonces that matched CSP, meta and every script element; `script-src-attr 'none'` was present and the only `'unsafe-inline'` was the isolated `style-src-attr` exception. Logs were clean and temporary resources were removed. The Dockerfile itself does not set a non-root `USER`, and the bounded HTTP smoke is not production TLS evidence.
- The complete security gate passed log redaction, password/session/token hardening, break-glass default, audit integrity, compliance, identity and secret scanning. Full worktree-bound regression passed Manager/Agent, 18 API fixtures, live PowerDNS/Unbound/dnsdist DNS paths, Manager/workflow publication, signed leased Agent delivery, Manager restart/service health, two-site HA and scheduler QA. Scheduler run `t0370-61454296-1784241444-37251` passed 61/61 scenarios across all 37 migrations with retained SHA-256 `c903b49df7152bdfde3fd4a688f7b11600393186708d408799c03ea20cbff0b0` and zero run-owned resources; because its Git head predates the source commit, it remains worktree-bound evidence.
- Exact committed source then passed `make frontend-quality-all` as `t0395-930be0df-42393`: all 37 migrations, client/SSR builds, 2/2 plus 5/5 security tests, lint over 185 files with zero errors and 16 warnings, scans, source stability and 142/142 browser/API/mock contracts with zero skipped, flaky or unexpected results. Retained mode-`0600` JSON SHA-256 is `76559b00cce4bcbde41fae911b1f6aafc9daf8415b57b80245775c952aed1c2b`; source fingerprint is `5c69dbb36d92ca03b9e45d9cc9b41717a77706d05b55d18eed30c88fe09112b2`; cleanup found zero project/runner resources.
- B0008 remains **In Progress** and T0444 remains **Backlog** on its parent dependency. Dynamic style attributes retain one isolated CSP exception. Live Keycloak lifecycle, shared encrypted session/token custody, refresh-token reuse detection, distributed revocation/rate limiting, trusted-proxy identity, accepted linking/recovery ceremony, MFA/step-up, independent QA/UAT and production monitoring remain open. T0398 remains the sole formal Blocked task pending clean-target ARM64 evidence; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 encrypted shared BFF custody checkpoint

- Expected-red integrity coverage first proved that an encrypted payload could be relabelled through a different retained-key alias. Commit `1fabb2d79e495eed8d925184b738a47bb6f5eeee` binds the encryption-key ID plus row identity, kind, authentication mode, revision and expiry metadata into AES-256-GCM authenticated data. Browser cookie/OIDC values remain opaque and only their SHA-256 hashes are stored; Manager and Keycloak access/refresh/ID tokens remain encrypted on the BFF/server side.
- Migration 038 adds the constrained `bff_session_state` table for sessions, one-time OIDC transactions and login reservations. The PostgreSQL store provides shared capacity/reclamation, cross-replica session resolution and logout revocation, atomic callback completion and row-lock-serialized refresh. One active write key plus retained decrypt keys supports bounded rotation without weakening ciphertext integrity.
- Senior security review introduced an excess-privilege failure by granting the BFF capability role access to `audit_events`. Startup auditing was strengthened to reject superuser/creation/replication/RLS-bypass rights, unrelated memberships, relations, column privileges and sequences, as well as missing or excessive store access. The fixed idempotent NOLOGIN role SQL grants only `SELECT`, `INSERT`, `UPDATE` and `DELETE` on `bff_session_state`. Production requires private mode-`0600` non-symlink database/keyring/TLS files, `verify-full` database TLS and bounded pool/query/statement/lock/transaction timeouts.
- Fresh PostgreSQL custody integration passes 6/6 and focused BFF/OIDC tests pass 35/35. Manager/Agent unit, migration, contract and complete security gates pass at their recorded source scopes. No DNS provider, Agent desired state, certificate or serving generation changed.
- The first same-source frontend aggregate is rejected evidence after 141 passes and one API-mode mock-isolation hydration retry. No accepted result was retained. The exact scenario then passed 20/20 in the approved read-only, network-disabled image with retries disabled and no source, test, assertion or timeout changes.
- The clean rerun passed as `t0395-1fabb2d7-64024`: all 38 migrations, PostgreSQL custody 6/6, focused BFF/OIDC 35/35, client/SSR builds, error/CSP tests 2/2 plus 5/5, lint over 188 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped, flaky or unexpected outcomes. Retained JSON SHA-256 is `ba2deb4043283fc1d286cf4859c0e71d4c504ecdf5da8dc13235f59387bb82f2`; source fingerprint is `7d099782057ed310e296f81dea1d7a9f5e89b1911ce5409abab27c9b3e692fcc`; quality image is `sha256:eb80ed4519f7798834f6fc4cb6e3d22abfb4d89071026255ad4b461e2d17520e`; Manager image is `sha256:4e17998eb1ed0b87318c512febcdd85fbe2e36c8f08987f5af99b0cf072e1b89`; PostgreSQL image is `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`. Built-in and independent exact-project cleanup found zero containers, volumes or networks.
- B0008 remains **In Progress** and T0444 remains **Backlog** on its parent dependency. Live Keycloak/lifecycle, accepted linking/recovery, database failover/load/key-rotation drills, refresh-token reuse detection, distributed limits, trusted-proxy identity, MFA/step-up, independent QA/UAT and production monitoring remain open. T0398 remains the sole formal Blocked task pending an initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 shared PostgreSQL rate-limit checkpoint

- Expected-red cross-handler and cross-pool tests proved that the prior process-local login/API budgets could be reset or multiplied across BFF replicas. Commit `3219c2d` and migration 039 add shared PostgreSQL fixed-window counters for `login` and `api` scopes. The store uses PostgreSQL time, row locks for existing keys, per-scope advisory locks for first-key/capacity admission, expiry reclamation, and bounded per-scope capacity.
- Raw direct-peer and opaque-session identifiers are never stored. The BFF derives domain-separated HMAC-SHA-256 identifiers with an independent canonical 32-byte Base64 secret loaded from a private non-symlink file. Forwarded address headers remain untrusted. Storage failure returns a generic no-store `503` before credentials or tokens are forwarded; exhaustion returns no-store `429 BFF_RATE_LIMITED` with `Retry-After`; logout remains available.
- Senior review retained the least-privilege boundary: the fixed BFF capability role receives CRUD only on `bff_session_state` and `bff_rate_limit_state`, while startup rejects unrelated relation, column, sequence, membership, schema, database, ownership, or elevated role privilege. The rate-limit secret must be identical across replicas and must not reuse an AES session key.
- The first aggregate at source `3219c2d` is rejected evidence. PostgreSQL BFF cases passed 8/8 and focused BFF/OIDC passed 39/39, but lint found 29 formatting errors. The scanner also refused an ESLint error artifact containing full test source with a test-only bearer fixture; no production bundle leak was found. Formatting-only commit `9e27b4e` corrected the gate without changing behavior, assertions, selection, timeouts, or security policy.
- Exact source `9e27b4ec8eca646bac330392ad8ffe760b064d50` passed `make frontend-quality-all` as `t0395-9e27b4ec-85283`: all 39 migrations, PostgreSQL BFF integration 8/8, focused BFF/OIDC 39/39, client/SSR builds, error/CSP tests 2/2 plus 5/5, lint over 188 files with zero errors and 16 warnings, scans, and 142/142 API/mock browser contracts with zero skipped, flaky, or unexpected outcomes. Retained JSON SHA-256 is `f568c0450faf6756d3c9e090c312f7853f105a43e898e9b0084d97e856ae3983`; source fingerprint is `ecb06ec78ec46f2e307e4a88fad6350b313f3820444adc523c77a7d3d3534ec9`; context SHA-256 is `198c3ff47b6701f84b77db98202d675c88440f40f0f444645543f98382502b14`; exact cleanup found zero project containers, networks, or volumes.
- B0008 remains **In Progress** and T0444 remains **Backlog** on its parent dependency. Fixed-window boundary bursts, trusted-proxy identity, adaptive/progressive throttling, account lockout/correlation, HMAC-key rotation drills, live Keycloak lifecycle, database failover/load, refresh reuse detection, accepted linking/recovery, MFA/step-up, independent QA/UAT and production monitoring remain open. T0398 remains the sole formal Blocked task pending an initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 rate-limit HMAC-key rotation checkpoint

- Expected-red unit and PostgreSQL cases first proved that changing the HMAC key reset a client's shared budget. A separate senior-review concurrency case then reproduced a mixed old-only/bridge-replica race: a request admitted while the bridge waited for the capacity lock could have its count overwritten. The production correction reselects all aliases after acquiring that lock; the test repeats the mixed phase-two race 12 times and also covers the opposite active-key order.
- Commit `ee01eac9493105f4bc5c60a25717c442f8ca25bd` adds a bounded active/retained HMAC keyring, derives every permitted alias, and consolidates unexpired counters under the active alias using the conservative summed count and maximum expiry. Legacy single-key configuration remains valid. Key IDs and values are unique, canonical Base64 32-byte keys; malformed, duplicate, missing-active, oversized and ambiguous handler configuration fails closed.
- The supported rollout is deliberately four-phase: deploy keyring-capable code with the legacy key; deploy one common old-active/new-retained bridge everywhere; switch that complete bridge everywhere to new-active/old-retained; only after every replica is new-active and the longest configured rate window has elapsed may operators remove the old key. Direct old-only to new-active, divergent bridge sets and premature removal are forbidden. Runtime cannot yet attest another replica's configured bridge set.
- Focused BFF/OIDC tests pass `41/41`; fresh PostgreSQL BFF integration passes `9/9`; Manager and Agent unit suites, formatting, contracts, scans and validator self-tests pass. Exact source `ee01eac9493105f4bc5c60a25717c442f8ca25bd` passed `make frontend-quality-all` as `t0395-ee01eac9-3264`: all 39 migrations, error/CSP tests `2/2` plus `5/5`, lint over 188 files with zero errors and 16 warnings, and `142/142` browser/API/mock contracts with zero skipped, flaky or unexpected outcomes. Retained JSON SHA-256 is `ec4950d1c57cf168e749fcad4bc21ff3a4eacf3afe494e3b7b2be2373bbb88bf`; source fingerprint is `63bc02eca6e6100e19a10282cf14f2aefe590b08fac7c6a263aa3f8441428d01`; context SHA-256 is `959bd4a1f7681ffcfde04876a6351c83e5a5b53e00ee52dba459f96af7a72207`; exact and independent cleanup found zero project containers, networks or volumes.
- Final synchronization passes 38 canonical documents and 12 ADRs with zero warnings/errors, all 526 tracker rows, 386/386 traceability mappings, 123/123 validator tests, 190/190 OpenAPI routes, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, the complete security suite, secret scanning, Dockerized formatting and diff hygiene. The first formatting and one concurrent cleanup inventory attempt were sandbox-denied at the Docker socket; authorized identical read-only reruns passed. Scoped teardown leaves zero lab containers or networks and four documented persistent database volumes; the exact frontend project has zero labeled resources.
- B0008 remains **In Progress** and T0444 remains **Backlog** on its parent dependency. Live Keycloak lifecycle, a real rolling HMAC-key rotation/failover/load drill, cross-replica bridge-set attestation, refresh-token reuse detection, trusted-proxy/adaptive/account controls, accepted linking/recovery, MFA/step-up and independent QA/UAT remain open. T0398 remains the sole formal Blocked task pending an initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 account-scoped local-login checkpoint

- Expected-red tests first proved that changing direct peers bypassed the local-login budget for one account, account-store failure still allowed Manager credential forwarding, and invalid account-limit configuration did not fail startup. A separate senior-review case identified JavaScript/Go Unicode canonicalization divergence. Commit `0826f4454f918e44433eb8be354acb452e63e113` plus migration 040 adds an independent `login_account` scope: bounded bodies are read once and reconstructed unchanged; ASCII usernames trim/lowercase; malformed input shares `invalid`; non-ASCII input shares a conservative `non_ascii` bucket; only domain-separated HMAC aliases reach PostgreSQL.
- Production defaults remain ten direct-peer attempts per 60 seconds and 600 API requests per 60 seconds, with a new independent ten account attempts per five minutes. The account limiter counts every local-login request before authentication and supplements rather than replaces Manager failed-password lockout. Shared invalid/non-ASCII buckets, distributed unknown-account capacity pressure, fixed-window boundary bursts and precise remaining-window responses are explicit fail-closed tradeoffs.
- Fresh PostgreSQL BFF integration passes 11/11 and focused BFF/OIDC passes 44/44. The account cases cover cross-peer sharing, peer/account independence, ASCII equivalence, malformed/control/oversized/non-ASCII grouping, request-body preservation, HMAC non-disclosure, store failure, expiry, capacity, rotation and invalid configuration. The first fresh-capacity test correctly exposed that both independent scopes must expire; its fixture was corrected without weakening production behavior. Quality wiring review also added the production Compose file to the quality context/fingerprint because a static production-default test reads it.
- Exact committed source passed `make frontend-quality-all` as `t0395-0826f445-28484`: all 40 migrations, PostgreSQL BFF 11/11, focused BFF/OIDC 44/44, client/SSR builds, error/CSP tests 2/2 plus 5/5, lint over 188 files with zero errors and 16 warnings, scans, and 142/142 browser/API/mock contracts with zero skipped, flaky or unexpected outcomes. Retained JSON SHA-256 is `9b123e378717ddb677212288b36095cbd5c31dbfa36856e11239d77c8dbac3c6`; source fingerprint is `54b26986ffbf1c71f344bd0f6963b393ecbb46227d0057b4d228b35a2c6c957c`; cleanup found zero exact-project resources.
- Complete committed-source `make test-unit` and `make test-security` pass. The first `make test-regression` stopped before DNS assertions because the supported lab topology was not running; after `make lab-up`, the unchanged full regression passed Manager/Agent, 18 API fixtures, live PowerDNS/Unbound/dnsdist paths, governed workflow publication, signed Agent delivery, service health/Manager restart, two-site HA and scheduler QA. Scheduler run `t0370-0826f445-1784259034-33313` passed 61/61 scenarios across all 40 migrations, retained SHA-256 `900179448bc16d79b3d32d5775f984c4100697e1e59a16d83f591a322b13d6bc`, and cleaned zero-residue exact-project state.
- Final synchronization passes 38 canonical documents and 12 ADRs with zero warnings/errors, all 526 tracker rows with 88 Done and T0398 the sole Blocked row, 386/386 traceability mappings, 123/123 validator tests, 190/190 OpenAPI routes, 13/13 version projections, 11/11 Compose renders with 363 known non-strict hardening findings, 18/18 API fixtures, high-confidence secret scanning, Dockerized formatting and diff hygiene. Exact frontend and scheduler projects have zero labeled resources; scoped lab teardown leaves zero lab containers/networks and four documented persistent database volumes.
- B0008 remains **In Progress** and T0444 remains **Backlog** on its parent dependency. Live Keycloak/lifecycle, accepted linking/recovery, database failover/load/live encryption/HMAC-key rotation and bridge-set attestation, refresh-token reuse detection, trusted-proxy/adaptive controls, a versioned cross-language Unicode canonicalizer, removal/acceptance of the dynamic-style CSP exception, MFA/step-up and independent QA/UAT remain open. T0398 remains the sole formal Blocked task pending an initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 trusted-proxy client-identity checkpoint

- Expected-red tests first proved the absence of an explicit trusted-proxy parser and enforcement contract. Commit `5f8d0bed672bad4e366d5e855e55ac5a60f5ff11` keeps direct socket-peer identity as the default and adds opt-in `HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES`: at most sixteen unique exact numeric last-hop addresses, with no hostname, CIDR, duplicate, zone identifier, broad network, or implicit discovery.
- A matching direct peer must overwrite `X-Forwarded-For` with exactly one bounded numeric client address on every `/api/` request. Missing, malformed, oversized, comma-separated or chained identity receives generic no-store `400 BFF_PROXY_IDENTITY_INVALID` before Manager credentials/tokens are forwarded. An ordinary or unconfigured peer cannot select its limiter identity through a forwarding header. RFC 7239 `Forwarded` and multi-hop chain parsing are intentionally unsupported.
- Senior review retained explicit last-hop trust, bounded header/list sizes, default spoof resistance, strict single-value failure, and a deployment-owned overwrite invariant. The stale BFF TypeScript declarations were corrected to cover the current account scope, encryption/rate-limit keyrings, and trusted-proxy configuration. No migration, Manager intent, certificate, provider, Agent desired state, or DNS serving generation changed.
- Exact committed source passed `make frontend-quality-all` as `t0395-5f8d0bed-48773`: all 40 migrations, PostgreSQL BFF 11/11, focused BFF/OIDC 47/47, client/SSR builds, error/CSP tests 2/2 plus 5/5, lint over 188 files with zero errors and 16 warnings, scans, and 142/142 browser/API/mock contracts with zero skipped, flaky or unexpected outcomes. Retained JSON SHA-256 is `bd9a567c6526c6360a84f612411c454d13765be9d4b7a7284d60ebe9d6c5308c`; source fingerprint is `4351a0e607cf719f530577dae71efb87f63484d0a1e3a31d30ffad5563cb4f14`; context SHA-256 is `3faafafd7acde9bec0c15fad550bdb6ae6d8956cf362a72dc3f06f2a1ba6a364`; cleanup found zero exact-project resources.
- Complete committed-source `make test-unit` and `make test-security` pass. The first `make test-regression` stopped because the supported lab topology was not running and is rejected as an environment-prerequisite result. After `make lab-up`, the unchanged full regression passed Manager/Agent, 18 API fixtures, live PowerDNS/Unbound/dnsdist, governed workflow, signed Agent delivery, service health/Manager restart, two-site HA and scheduler QA. Scheduler run `t0370-5f8d0bed-1784262644-53210` passed 61/61 scenarios across all 40 migrations with retained SHA-256 `b271d74b7fe2de4190d6800506758fe55508b8073823d7c56df9bc36f0a9a180`.
- Final synchronization passes 38 canonical documents and 12 ADRs with zero warnings/errors, all 526 tracker rows with 88 Done and zero Ready, 386/386 traceability mappings, 123/123 validator tests, 190/190 OpenAPI routes, 13/13 version projections, 11/11 Compose renders with 363 known non-strict hardening findings, 18/18 API fixtures, high-confidence secret scanning, Dockerized formatting and diff hygiene. The first formatting and frontend cleanup-verifier attempts were sandbox-denied at the Docker socket; authorized identical reruns passed. Scoped teardown leaves zero lab containers/networks, four documented persistent database volumes, and zero labeled resources for the exact frontend and scheduler projects.
- B0008 remains **In Progress** and T0444 remains **Backlog** on its parent dependency. A live protected proxy-to-BFF link, header-overwrite policy, direct-access denial, proxy failover and common BFF/proxy replica configuration remain unqualified. Live Keycloak/lifecycle, accepted linking/recovery, database failover/load/live key rotation and bridge-set attestation, refresh-token reuse detection, adaptive controls, versioned cross-language Unicode canonicalization, removal/acceptance of the dynamic-style CSP exception, MFA/step-up and independent QA/UAT remain open. T0398 remains the sole formal Blocked task pending an initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — T0473 fail-closed SSR and unknown-role implementation

- Expected-red source-bound run `t0395-32db81ad-75313` reached the new raw-SSR security assertion and failed because the unresolved `/security` response did not contain the required neutral session boundary. The preceding unknown-role browser contract also expected the ordinary forbidden route panel rather than a dedicated safe state.
- Commit `ad51785` separates the mock walkthrough default from the API actor boundary. API mode now starts at `unmapped`; loading/unauthenticated states render a neutral boundary, and an authenticated missing/malformed/unknown role receives no application shell, navigation, search, forbidden-route panel, or route child. Manager RBAC remains authoritative and unchanged.
- Senior review added a held actor-response case and a DOM mutation observer. They prove delayed resolution does not reveal protected content and malformed actor data never mounts the shell transiently. Route review found only the existing index/setup redirects and no protected data loaders that bypass the shell boundary.
- Accepted same-daemon run `t0395-32db81ad-77049` passed all 40 migrations, PostgreSQL BFF 11/11, focused BFF/OIDC 47/47, client/SSR builds, 2/2 error and 6/6 CSP/SSR tests, lint with zero errors, scans, and 143/143 API/mock browser contracts with zero skips/flaky/unexpected results. Retained evidence SHA-256 is `0ac5ba49a15a92daf95f54ef3bf368c5327bccb3b2596f99e1c2eda0939fd299`; source fingerprint is `050cee5a616263145dd4e26ff77cfc9a30ff76496b7edd7258d69f2695ef2fad`; exact cleanup found zero project resources.
- Unit, security and strict route/version/Compose gates pass. The complete regression passes live PowerDNS/Unbound/dnsdist paths, workflow publication, signed leased Agent delivery, service restart/health, two-site HA and scheduler 61/61; scheduler evidence SHA-256 is `abd4b38c5ff9abb776ea2daf098f879331982e5931df59c6ad987eb2324b9ca1` with zero run-owned resources.
- Final synchronization passes 38 canonical documents and 12 ADRs with zero warnings/errors, all 526 tracker rows with 88 Done and T0398 the sole Blocked row, 386/386 requirement mappings, 123/123 validator tests, 190/190 OpenAPI routes, 13/13 version projections, 11/11 Compose renders with 363 known non-strict hardening findings, 18/18 API fixtures, high-confidence secret scanning, Dockerized formatting and diff hygiene. Scoped lab teardown removed all lab containers and its network; persistent database volumes remain intentionally outside that scoped claim.
- T0473 moves from Backlog to Review, not Done. Independent every-role no-JavaScript/failed-bundle QA, live role lifecycle, custom/live-object T0388 security review, broad UAT and T0398 clean-target qualification remain open. Product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 standard OIDC token-revocation checkpoint

- Expected-red coverage first failed exactly four new behaviors: refresh failure did not request provider cleanup, discovered standard revocation was unused, partial provider failure was not reduced to a generic result, and cross-origin revocation metadata was not rejected. No failed-run evidence was accepted.
- Commit `bae932a58cc7b6ab23303deb6e4534594ad1d610` validates optional `revocation_endpoint` metadata against the configured issuer origin, attempts server-held refresh and access tokens separately with exact type hints and server-only confidential-client authentication, and retains direct Keycloak logout only when standard metadata is absent. Both standard attempts run despite one failure, and provider response details never escape.
- Refresh-failure session mutation now returns only a server-internal cleanup value. Shared PostgreSQL deletion commits before best-effort provider I/O. The added live database test queries `bff_session_state` from the revocation callback and observes zero rows, while the final response remains a generic no-store `401` with an expired browser cookie and no Manager request.
- Exact committed-source run `t0395-bae932a5-12082` passed all 40 migrations, PostgreSQL BFF 12/12, focused BFF/OIDC 50/50, client/SSR builds, 2/2 error and 6/6 CSP/SSR tests, lint over 188 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained JSON SHA-256 is `f883735de208974ff9d101a51c102b14530b2c48ff73ce8dfdf06fa5f65989b3`; source fingerprint is `c320cd33f294e0baf1715cc24173a89a0acb8bededdc162b0b37ef7186f97834`; quality image is `sha256:c6334e6bf009fb70a90aed9f7f139792eb1a9cc4b60881501129aacfd788c7e4`; exact cleanup found zero run-owned resources.
- Complete Manager/Agent unit and security gates passed. The first regression invocation passed unit/API contracts but stopped because the security profile had not started Unbound; after the documented `make lab-up` prerequisite, the unchanged gate passed PowerDNS/Unbound/dnsdist, workflow publication, signed Agent delivery, service health/restart, two-site HA, and scheduler 61/61 across all 40 migrations. Scheduler run `t0370-2820c3f0-1784269102-7373` retained SHA-256 `4bc6b62b68af0bbd06020455719d147899c9654eb60292710d391aa2c9e89421` and cleaned all run-owned resources. Scoped lab teardown left zero containers.
- B0008 remains **In Progress** and T0444 remains **Backlog** on its parent dependency. Live Keycloak login/refresh/revocation/logout, outage/key-rotation/clock-skew/HA, refresh-token reuse detection, accepted linking/recovery, MFA/step-up, independent QA/UAT and production monitoring remain open. T0398 remains the sole formal Blocked task pending an initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 OIDC token-binding validation checkpoint

- Expected-red OIDC cases first proved that the BFF accepted a signed ID token without `iat` and accepted a signed but access-token-mismatched `at_hash`. Commit `4df1344` requires integer issued-at within clock skew and, when `at_hash` is present, verifies the canonical RS256/SHA-256 left-half hash against the same server-held access token using a timing-safe comparison. Senior review added and closed a forged non-canonical Unicode hash case.
- The first exact `4df1344` aggregate is rejected: one hydration test retried and the route crawler consistently reported duplicate React keys from repeated identical TSIG custody warnings. A Manager expected-red case with two unencrypted TSIG keys reproduced the response defect. Commit `b94b8b6` deduplicates warnings at `getTSIGCustodyStatus` while preserving first-seen order, numeric counts and custody state.
- Accepted exact source `b94b8b6debab69cebd57349ad271c89b7ad17cf5d` passed aggregate `t0395-b94b8b6d-32714`: all 40 migrations, PostgreSQL BFF 12/12, focused BFF/OIDC 55/55, error/CSP/SSR 2/2 plus 6/6, lint over 188 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained evidence SHA-256 is `e2635ce383c13eff03eff2944f9900b5e0020f928cc880834fb347d909235df1`; source fingerprint is `7bec760109eb51f1aa9ba941187d57840acdfb0d11510b224584fa6e95669ecd`; exact cleanup is zero.
- Complete security and regression gates pass at final source. Regression covers Manager/Agent, 18 fixtures, live PowerDNS/Unbound/dnsdist UDP/TCP/refusal, provider mutations, governed workflow, signed Agent delivery, health/restart, two-site HA and scheduler QA. Scheduler `t0370-b94b8b6d-1784273487-37069` passed 61/61 across all 40 migrations with retained SHA-256 `65e4ed724231036777de5c6a1c2baca1a04c870e89303bb40fde26f5d67eb7a9`. Lab teardown left zero containers/networks and preserved four documented database volumes.
- B0008 remains **In Progress** and T0444 remains **Backlog**. Live Keycloak lifecycle, refresh-token reuse detection, accepted linking/recovery, database/proxy/HA and live key-rotation qualification, MFA/step-up, independent identity QA/UAT and production monitoring remain open. T0398 remains the sole formal Blocked task pending a suitable initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 conservative OIDC invalid-grant containment checkpoint

- Expected-red tests first proved that one provider-rejected refresh removed only the requesting browser session and left other BFF sessions for the same issuer/subject active. Negative cases also established that an outage or an untyped/malformed/non-400 `invalid_grant` must not broaden revocation. No failed-run evidence was accepted.
- Commit `ad0edb1e308873f6f46aaf8f78e9deb078a07989` introduces a typed rejection only for an exact HTTP 400 JSON `invalid_grant`. Migration 041 adds a nullable constrained/indexed domain-separated SHA-256 identity projection. New rows bind it into AES-GCM authenticated data; legacy `NULL` rows remain compatible and require exact decrypted-subject equality.
- Memory and PostgreSQL stores atomically remove every matching OIDC session while preserving unrelated subjects. PostgreSQL uses one transaction-scoped identity advisory lock plus row locks, validates encrypted identity before deletion, and commits deletion before best-effort provider cleanup. Cleanup is bounded to four concurrent requests. Ordinary provider failures remain per-session, and the browser receives only generic no-store `SESSION_REFRESH_FAILED` plus an expired opaque cookie.
- Senior security review retained the standards boundary: OAuth `invalid_grant` has multiple causes. This implementation is conservative containment, not proof of refresh-token reuse/replay, not token-family evidence, and not an accepted compromised-session response workflow.
- Exact committed source passed `make frontend-quality-all` as `t0395-ad0edb1e-64684`: all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 61/61, client/SSR builds, error/CSP tests 2/2 plus 6/6, lint over 188 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained JSON SHA-256 is `56d374ea52514eb25392531b0e6ba76a5aa2dafb5b6add2bebb78a2a42b8add2`; source fingerprint is `c9ca503ccb6207219f3835e20bc4e1aefc35c2ca27344595b584fc90d614afe8`; exact cleanup found zero project resources.
- Complete security passed. The first stable-regression invocation stopped after its completed Manager/Agent/API layers because documented Unbound prerequisites were not running. After `make lab-up`, the unchanged rerun passed PowerDNS/Unbound/dnsdist UDP/TCP/refusal, provider and governed workflow paths, signed Agent application, service health/restart, two-site HA and scheduler 61/61 across all 41 migrations. Scheduler run `t0370-e1f020b5-1784277143-60026` retained SHA-256 `4976f248f8f3c6a2d784d3eb25a30addffb65b3ca47ac3c5b9861837ffd2178e`; scoped teardown left no lab containers.
- B0008 remains **In Progress** and T0444 remains **Backlog**. Live Keycloak lifecycle/provider reuse evidence, mixed old/new replica rollout, accepted linking/recovery, database failover/load/live key rotation, protected proxy/link/HA, adaptive controls, Unicode canonicalization, MFA/step-up, independent identity QA/UAT and production monitoring remain open. T0398 remains the sole formal Blocked task pending a suitable initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 redacted containment-event checkpoint

- Expected-red tests first proved that exact provider-rejected refresh containment produced no operational signal. Commit `1ad67432f35fe8da92dbfcac5ff7a1737e5d53a0` adds one post-commit redacted process event only after identity-scoped deletion succeeds; ordinary provider outages remain silent.
- The frozen event surface contains only `eventType=bff.oidc.invalid_grant_containment` and `affectedSessionCount`. It contains no issuer, subject, identity digest, cookie/session identifier, provider response, or token. A failing event sink is contained and cannot stop provider cleanup or change the generic browser response. Production JSON logging adds only schema version, observation time, severity, event type, and count. This is an operational process log, not a durable Manager audit record or guaranteed delivery.
- The first full aggregate is rejected as evidence because one new PostgreSQL test asserted an event outside its fixture scope. Commit `8335c38d5dffc46e1791a430a0f7a7678d2aac44` corrects only that test scope and its reviewed-source hash; production behavior did not change.
- Accepted exact source `8335c38d5dffc46e1791a430a0f7a7678d2aac44` passed `make frontend-quality-all` as `t0395-8335c38d-75378`: all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 62/62, error/CSP tests 2/2 plus 6/6, lint over 188 files with zero errors and 16 pre-existing warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained evidence SHA-256 is `0c22ecd4340ce44637091ce8e9f282af41e08618257811516480039b7e96b426`; source fingerprint is `61fb2e40f3fc7c56e396efd0560e23388ee8236b22a32ed75f197a1618d70de9`; exact cleanup found zero run-owned resources.
- Complete security passed. Lab-backed regression passed Manager/Agent suites, 18 API fixtures, live PowerDNS/Unbound/dnsdist UDP/TCP/refusal, governed publication, signed Agent application, service health/restart, two-site HA, and scheduler QA 61/61 across all 41 migrations. Scheduler run `t0370-8335c38d-1784280278-79757` retained SHA-256 `4a800f1306488c150ef579fc7c96f9ed304fc43f916a0046bdf9321d96af3a22`; scoped teardown left zero lab containers/networks.
- B0008 remains **In Progress** and T0444 remains **Backlog**. External event collection, alerting, operator response, live Keycloak lifecycle/provider reuse evidence, mixed-version rollout, accepted linking/recovery, database failover/load/live key rotation, protected proxy/link/HA, adaptive controls, Unicode canonicalization, MFA/step-up, and independent identity QA/UAT remain open. T0398 remains the sole formal Blocked task pending a suitable initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 canonical evidence-drift correction

- A post-checkpoint contradiction scan found that PRD-FUNC-001, TRD-SEC-001, the as-built BFF classification, RTM-020/042/056, the identity operations guide, and the release checklist still described older 47/47 or 61/61 current-state checkpoints.
- The current projections now cite accepted source `8335c38d5dffc46e1791a430a0f7a7678d2aac44`, run `t0395-8335c38d-75378`, all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 62/62, and browser/API/mock contracts 143/143. Historical evidence sections remain unchanged.
- This correction changes no product behavior, schema, API, task status, or readiness claim. B0008 remains In Progress; live Keycloak lifecycle and accepted event operations remain the next identity acceptance gaps.

## 2026-07-17 — B0008 live Keycloak lifecycle QA checkpoint

- Commit `b7481ed2ee8255d4909bcd628e44b07653dae8ea` adds an isolated, exact-cleanup Keycloak 26.7.0 QA topology. It exercises a real authorization-code login with PKCE S256, HTTPS discovery/JWKS, BFF refresh, logout/provider cleanup, and rejection of the retained refresh credential after logout. The browser observes only the short-lived `__Host-hexdns_session` cookie and has zero bearer headers, localStorage entries, or sessionStorage entries.
- Expected-red development rejected and corrected isolated topology naming/ownership, executable mode, optimized Keycloak construction, realm database/profile compatibility, formatting, and one cold Vite dev-route timing case. Commit `d1b118902981e1e44d5ccb31c6601dbff477de8c` bounds the shared dev-server render wait at 20 seconds; `02848dc04e3fb51668bb1164131f3a9508ba5571` records the reviewed hashes.
- Exact current-source live run `b0008-live-oidc-02848dc0-27919` passed with retained evidence SHA-256 `1f8be5e3a6f3ef9c88d0ef7f110b7423787d250bff8dd41f3948f8e8283f82ad`, mode `0600`, and zero run-owned resources after cleanup. The exact Keycloak ARM64 digest is `sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0`.
- Exact frontend aggregate `t0395-02848dc0-19155` passed all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 62/62, error/CSP/SSR 2/2 plus 6/6, lint over 190 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained evidence SHA-256 is `3d8598fa5c97682da2686c36cb3102d80b0f5c01703e58e2c3e9611f29cc0d7d`.
- Complete security and lab-backed regression pass. Scheduler run `t0370-02848dc0-1784286590-23529` passed 61/61 scenarios across all 41 migrations with retained SHA-256 `919acada2964fa8a9f7ae11ce065e6becdb93b429ade7e5604884f281f4b7645`. The DNS regression used mutable PowerDNS/dnsdist/Unbound tags and AMD64-emulated Unbound on ARM64, so it is functional evidence rather than immutable offline or native-ARM production qualification.
- This bounded journey uses an in-memory BFF store, public PKCE fixture client, Manager transport stub, and lab TLS trust bypass. Real Manager JWT/binding integration, a production confidential client, PostgreSQL custody in the same journey, restart/failover/load, provider outage/signing-key rotation, protected proxy/HA, MFA/step-up, external event operations, and independent QA/UAT remain open. B0008 stays **In Progress**, T0444/T0457 stay **Backlog**, T0398 stays the sole formal **Blocked** task, and product/release/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 integrated Keycloak/Manager/PostgreSQL acceptance checkpoint

- Commit `9e63077` extends the bounded live-provider harness through a fresh 41-migration PostgreSQL database and real OIDC-configured Manager. Setup bootstraps a Manager user, persists the exact issuer/subject binding through authenticated Manager endpoints, provisions the least-privileged BFF runtime role, verifies denial from the Manager `users` relation, and then runs the production BFF/OIDC/PostgreSQL modules. The evidence schema was advanced to v2 and validator expected-red cases first required Manager/PostgreSQL image identity, real Manager authorization, encrypted session-row lifecycle, and least-privilege denial.
- Senior review found that access-token cleanup could begin while refresh-token revocation was pending, racing the retained-refresh rejection assertion. The expected-red ordering case proves access-token cleanup must not start before refresh-token revocation completes. Commit `30adb6d` serializes the two operations while preserving the requirement to attempt both and return only generic cleanup errors. Commit `e14cb33` contains only the two live-harness formatting corrections required by the exact Docker lint gate.
- Exact source `e14cb33c91c9ee338fe2fed9ba51755662c09eeb` and fingerprint `92eb9bd720afb5f0fda8794fb5f8f7d0a40472833c31f23f5b3eef259af452e9` passed `make frontend-quality-all` as `t0395-e14cb33c-47746`: all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 63/63, client/SSR builds, error/CSP/SSR 2/2 plus 6/6, lint over 191 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained JSON SHA-256 is `386bffc47ed89af89b481b790381381d2454881c4acf49fc53e0b4395115003d`; exact cleanup and unchanged-source verification passed.
- `make live-oidc-smoke` passed as `b0008-live-oidc-e14cb33c-58845` against exact ARM64 Keycloak digest `sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0`. It proves authorization code/PKCE, discovery/JWKS, the bound Platform Admin Manager actor, three OIDC-authorized Manager requests, one encrypted PostgreSQL session row before logout and zero afterward, BFF denial from the Manager users relation, refresh with a changed access token, logout/provider cleanup, retained-refresh rejection, the short-lived Secure/HttpOnly/SameSite=Strict cookie, and zero browser bearer/localStorage/sessionStorage exposure. Retained evidence SHA-256 is `8ff5ce5db959f4f70fbc4cef4f323e561de7c7cc99ccc68880b08f7552c3858b`; exact run-owned cleanup passed.
- `make test-security` passed log redaction, authentication/session/token hardening, break-glass defaults, audit integrity, compliance, identity, and secret scanning. The first regression invocation correctly stopped because the supported DNS lab was absent. After `make lab-up`, a later invocation reached scheduler QA but Docker Desktop had evicted the approved frontend/Manager fixtures while acquiring the missing lab images; no source changed and the approvals remained intact. After exact digest-pinned fixture reacquisition and rebuild, the unchanged `make test-regression` passed Manager/Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, provider mutation, governed publication, signed leased Agent application, health/Manager restart, two-site HA, and scheduler run `t0370-e14cb33c-1784290714-54604` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `033974be6ac20b68e7a95830bd88bb9d7c0631dbb3b8eeabdeda014ba4a0a121`; exact scheduler and final lab cleanup passed. Mutable DNS image tags and AMD64-emulated Unbound make that DNS layer functional laboratory evidence, not immutable offline or native-ARM qualification.
- Final synchronization gates pass: 38 canonical documents and 12 ADRs with zero warnings/errors; 526 tracker rows with 88 Done, zero Ready, and T0398 as the sole Blocked row; 386/386 traceability mappings; 129/129 validator tests; 190/190 OpenAPI routes; 13/13 version projections; 11/11 Compose renders with 363 known non-strict hardening findings; 18/18 API fixtures; high-confidence secret scanning; Dockerized formatting; and diff hygiene. The sandbox-denied first formatting attempt is rejected; the authorized identical rerun passed after pulling the existing mutable `golang:1.22-alpine` tooling image, so that check is networked development evidence rather than offline/air-gap qualification.
- This removes real Manager binding and PostgreSQL custody in the live journey from the current gap list. The public fixture client, internal HTTP BFF-to-Manager link, single-instance topology, lab TLS trust, provider outage/signing-key rotation, restart/failover/load, reuse evidence beyond generic `invalid_grant`, accepted linking/recovery, protected proxy/link/HA, LDAP/group mapping, MFA/step-up, external event operations, independent QA/UAT, and T0398 clean-target qualification remain open. B0008 stays **In Progress**, T0444/T0457 stay **Backlog**, T0398 stays the sole formal **Blocked** task, and product/release/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 confidential-client live-provider qualification

- Expected-red validator cases first rejected the live realm's public client and absence of a server-only client-secret path. Commit `bb52c1f92e1c1698b23be4dbc84827637e7c634d` changes only the bounded live-provider contract: Keycloak imports a random per-run confidential-client secret, the BFF reads it from a private regular mode-`0400` file, the browser/runner receives no client secret, and retained evidence schema v3 records confidential-client authentication without the raw secret.
- Exact aggregate `t0395-bb52c1f9-83188` passed all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 63/63, client/SSR builds, error/CSP/SSR 2/2 plus 6/6, lint over 191 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. Retained SHA-256 is `97be12b173c875977b879d99c45d69b25f46d6b6d429b51749b1e6ddc120ea91`; source fingerprint is `0989bb071a388a7a49eae72f6c46da43566591419f5f19715b1bf7ffcc94abd2`; exact cleanup passed.
- Exact live run `b0008-live-oidc-bb52c1f9-84030` passed against the pinned ARM64 Keycloak digest. It proves confidential-client authentication, authorization code/PKCE, real Manager authorization, encrypted least-privilege PostgreSQL session lifecycle, refresh, logout/revocation, and zero browser bearer/localStorage/sessionStorage exposure. Retained SHA-256 is `e74437ae81fd46b12b8650bc2f77f0ad1a06dbc23b56a825a548459ef5bce05b`; the raw client secret is absent from the evidence; exact cleanup passed.
- Complete security and full lab-backed stable regression pass. Scheduler `t0370-bb52c1f9-1784294071-88055` passed 61/61 across all 41 migrations with retained SHA-256 `72324d5de1d7cf6c6f5b36f522d12807e649acefbc08c1253268ece6132aab54`. Mutable DNS tags and AMD64-emulated Unbound keep that DNS layer bounded to functional laboratory evidence.
- The former public-client gap is closed at bounded laboratory scope. Accepted production secret provisioning/rotation, BFF-to-Manager TLS, restart/replica/database failover/load, provider outage/signing-key rotation, mixed versions, protected proxy/link/HA, LDAP/group mapping, MFA/step-up, external event operations, independent QA/UAT, and T0398 clean-target qualification remain open. B0008 stays **In Progress**, T0444/T0457 stay **Backlog**, T0398 remains the sole formal **Blocked** task, and product/release/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-17 — B0008 BFF-to-Manager mTLS acceptance checkpoint

- Commits `5a6f1c5d71701f404c9d4c924fc26f553019ae4d`, `0eb02d075151422f475130f9d049975accadede1`, and `c3de3b31dfc5f5a3892fd8437706a6f667276111` add separate read-only Manager-server and BFF-client TLS bundles, CA-validated HTTPS with a dedicated BFF client certificate, Manager listener-side client-certificate enforcement, negative no-client-certificate proof, and positive OIDC-authorized Manager calls over mTLS. The browser receives no client certificate or OAuth bearer; it retains only the opaque BFF session cookie.
- Development remained fail-first. Static isolation checks rejected the initial shared private-key volume. The first isolated-volume live run exposed root-owned named-volume initialization, and `0eb02d0` added a non-root initializer. The next live run failed closed because `createManagerTransport` compared `.protocol` on the canonical URL string. A focused Docker test first reproduced rejection of a valid HTTPS complete client-certificate pair; `c3de3b3` parses the validated URL before enforcing HTTPS. `HDNS-B0027` records that defect as Done.
- Exact source `c3de3b31dfc5f5a3892fd8437706a6f667276111` and fingerprint `fb2f5f750037580f7628ae8592669fe3b9a4e183864b5b5e796e29981cfcf545` passed `make frontend-quality-all` as `t0395-c3de3b31-22479`: all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 64/64, client/SSR builds, error/CSP/SSR 2/2 plus 6/6, lint over 191 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained evidence SHA-256 is `61139f11955cb4d7b6382b705a6ac15627f6a2b2e4a7935e6498a2ff30f5f309`; exact cleanup and unchanged-source verification passed.
- `make live-oidc-smoke` passed as schema-v4 run `b0008-live-oidc-c3de3b31-14136` with retained SHA-256 `89492e2220cd4f27f0913ba36b2664db1d036bfdab711bf836c78efb0ddc3974`. It proves confidential-client authorization code/PKCE, discovery/JWKS, the exact bound Manager actor over mTLS, Manager rejection without a client certificate, encrypted least-privilege PostgreSQL session lifecycle, refresh, logout/provider cleanup, retained-refresh rejection, a short-lived Secure/HttpOnly/SameSite=Strict cookie, and zero browser bearer/localStorage/sessionStorage exposure.
- Complete `make test-security` and lab-backed stable regression passed. Scheduler run `t0370-c3de3b31-1784298939-18215` passed 61/61 scenarios across all 41 migrations with retained SHA-256 `86253fe20ceb3e7237b6f375bab80fb3c9e0f85f80662e921251132e26b505d6` and exact cleanup. Mutable DNS tags and AMD64-emulated Unbound keep the DNS portion bounded to functional laboratory evidence.
- Certificate ownership is explicit: the site trust plane, SecureCommKit, or HexShield integration owns application/workload and BFF transport certificate issuance, delivery, renewal, revocation, and CA rollover. HexDNS ACME DNS-01 manages only the DNS proof record; it does not rotate the application certificate. The current BFF and Manager read key material at process startup, so rotation requires a controlled restart. The documented overlap, atomic staging, rolling restart, verification, retirement, CA-rollover and rollback procedure is not yet production-executed evidence.
- B0008 remains **In Progress** and T0444/T0457 remain **Backlog** because production OIDC-secret and certificate lifecycle, restart/replica/database-failover/load, provider outage/signing-key rotation, linking/recovery, protected proxy/link/HA, LDAP/group mapping, MFA/step-up, external event operations and independent security/UAT acceptance remain open. T0398 remains the sole formal **Blocked** task pending an initially empty ARM64 target; product, release and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes: 38 canonical documents and 12 ADRs have zero warnings/errors; the 527-row tracker has 89 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready and T0398 as the sole Blocked row; traceability is 386/386; validator self-tests are 131/131; OpenAPI routes are 190/190; version projections are 13/13; all 11 Compose files render with 363 retained non-strict hardening findings; API fixtures are 18/18; the serial high-confidence secret scan, authorized Dockerized formatting and diff hygiene pass. B0027's first tracker validation correctly rejected incomplete Done-evidence tokens; the corrected row carries the immutable baseline, reviewed implementation head, per-layer results, reasoned N/A outcomes and a reviewed production artifact. The first docs rerun correctly rejected a non-material release-evidence path from the review manifest; that document remains in `evidence_paths` while B0027 binds to reviewed `hexdns-console/server/bff-session.mjs`. The parallel diagnostic secret scan that observed a validator temporary directory disappear is rejected; the serial rerun passed. The first formatting attempt was sandbox-denied at the Docker socket; the authorized identical rerun passed. These governance results do not change the production **NO-GO / UNVERIFIED** status.

## 2026-07-17 — B0028 BFF Manager client-key custody checkpoint

- Expected-red Docker selection against the prior accepted immutable frontend quality image passed only the valid mode-`0600` regular key and failed to reject exposed mode-`0644`, symbolic-link, empty, and oversized keys: 1/4 passed. Commit `f5d35959e16467d853b9d0ad45174d9c8e91153e` opens the key without following a final symbolic link, requires a non-empty regular file no larger than 64 KiB with no group/other permission bits, reads through the verified descriptor, closes it on every path, and emits generic path-free startup errors.
- The corrected focused custody selection passes 4/4. The corrected full-repository-layout BFF/OIDC unit set passes 67/67; an earlier server-only mount omitted `deploy/onprem/images/console-server.mjs`, failed with `ENOENT`, and is rejected rather than counted. Pinned Prettier and ESLint, serial high-confidence secret scanning, and diff hygiene pass. No test was skipped, weakened, or rewritten to accept the unsafe behavior.
- The code does not locally parse the PEM, prove certificate/key correspondence, validate chain or lifetime, hot reload credentials, revoke an old certificate, or coordinate CA rollover. The approved site trust plane, SecureCommKit, or HexShield integration owns application/workload and BFF transport certificate issuance, delivery, renewal, revocation, and CA rollover. HexDNS ACME DNS-01 manages only the authorized proof record.
- Exact reviewed source `8ebca2514316fc8c35eb9c1a10888695c31af38c` passed the current-fingerprint runtime sequence. Frontend run `t0395-8ebca251-52753` passed all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 67/67, client/SSR/error/CSP gates, zero-error lint, scans and 143/143 browser/API/mock contracts with zero skipped/flaky/unexpected; retained JSON SHA-256 is `d546ae02de52e23b53eacf4b10fb78e79795592eb28b168c8321bc8b92f36e23`. Live confidential Keycloak/Manager/PostgreSQL mTLS run `b0008-live-oidc-8ebca251-2947` passed with the mode-`0400` client key, encrypted server-side token/session custody, refresh, logout/revocation, zero browser bearer/local-storage exposure and exact cleanup; retained JSON SHA-256 is `7c3b1fd6faceb5ebe6b5eff27a59624833b7cdb11aa41b5158d69ab3beee802d`.
- Complete security passed. After rejecting environment-only attempts affected by Docker-daemon/tag loss, the exact pinned fixtures were restored and unchanged stable regression passed Manager/Agent suites, API fixtures, PowerDNS/Unbound/dnsdist, governed workflow publication, signed Agent delivery, service health/restart, two-site HA and scheduler `t0370-8ebca251-1784313870-9289` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `b106ead03466fa4fbe3d5614030eedd9352dcd2b68f06eb9f26cda3bda7f2aa0`; scheduler and final lab cleanup are zero. Mutable lab DNS tags, AMD64-emulated Unbound, network-capable fixture acquisition and same-daemon frontend execution remain bounded development/QA evidence, not clean-target offline or production proof.
- `HDNS-B0028` is **Done** at its internal startup-custody scope; UAT is reasoned N/A because the bounded browser login/refresh/logout lifecycle passed and there is no separate user journey for file-open enforcement. The tracker has 528 rows: 90 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and `HDNS-T0398` as the sole formal Blocked row. `HDNS-B0008`, broader independent identity QA/UAT, production certificate provisioning/rotation, and product/release/production/GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes: 38 canonical documents and 12 ADRs with zero warnings/errors; the 528-row tracker passes; traceability is 386/386; validator self-tests pass 131/131; OpenAPI routes are 190/190; versions are 13/13; all 11 Compose files render with 363 known non-strict hardening findings; API fixtures are 18/18; the serial high-confidence secret scan and diff hygiene pass. These governance results do not substitute for broad UAT, clean-target `HDNS-T0398`, or production qualification.

## 2026-07-18 — B0029 BFF Manager client-credential validation checkpoint

- Expected-red Docker execution against the prior immutable quality image produced 0/2: the existing BFF accepted both the malformed-or-mismatched case and the outside-validity-window case without throwing at startup. Commit `fac09fa96cbe0d51d6a934fcfd62942eb63803c4` parses the X.509 client leaf and private key, proves their correspondence, and rejects a not-yet-valid or expired certificate with one generic path-free error. Tests generate real clientAuth credentials at runtime with the pinned image's OpenSSL; no private-key fixture was committed.
- Corrected focused credential/key-custody coverage passes 6/6 and the complete BFF/session-store/OIDC unit set passes 69/69. Production runtime compatibility was checked against the console's `node:22-alpine` image; the exact quality runner uses Node 24. Pinned formatting, ESLint, secret scanning, and diff hygiene pass.
- Exact source `fac09fa96cbe0d51d6a934fcfd62942eb63803c4` and fingerprint `2158a4ccde0bc4980a022232f5d5dbad79bc71571d032f422f7e71f652244d6f` passed frontend aggregate `t0395-fac09fa9-25170`: all 41 migrations, PostgreSQL BFF 14/14, BFF/OIDC 69/69, client/SSR/error/CSP gates, zero-error lint, scans, and 143/143 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. Retained evidence SHA-256 is `9916abcefff21c0637afd29820b0fbbb641734edb8f333d571bc530f047f2518`; exact cleanup passed.
- Live confidential Keycloak/Manager/PostgreSQL mTLS run `b0008-live-oidc-fac09fa9-26148` passed with the real mode-`0400` current credential pair, encrypted server-side token/session custody, refresh, logout/revocation, no-client-certificate rejection, zero browser bearer/localStorage/sessionStorage, and exact cleanup. Retained evidence SHA-256 is `fdad59b991ce7991c6d14f668ee4a58a6338b89db5b39a831dcc68dedf3b5d25`.
- Complete security passed. The first regression attempt passed Manager, Agent, and API layers and stopped before DNS assertions because the complete lab was not running. After `make lab-up`, unchanged regression passed PowerDNS/Unbound/dnsdist UDP/TCP/refusal, direct provider mutation, governed workflow publication, signed Agent delivery, service health/restart, two-site HA, and scheduler `t0370-fac09fa9-1784316983-30404` at 61/61 across all 41 migrations. Retained scheduler evidence SHA-256 is `cd2f531c5a66574336ae69e7d3bceb82433972037deed76fb150e3db03d10bed`; scheduler and final lab cleanup are zero. The initial sandboxed Docker-socket result and absent pinned Keycloak preflight are rejected environment diagnostics; the exact ARM64 fixture was verified after acquisition. Mutable DNS tags, AMD64-emulated Unbound, network-capable acquisition, and same-daemon execution remain bounded QA evidence.
- `HDNS-B0029` is **Done** at local startup parse/pair/validity scope, with UAT reasoned N/A because the internal guard has no separate browser journey and the live login/refresh/logout lifecycle passed. Chain/EKU policy, revocation, hot reload, trusted-time acceptance, production issuance/delivery/renewal/rolling rotation/rollback, and CA rollover remain open and owned by the approved site trust plane, SecureCommKit, or HexShield. HexDNS consumes the staged pair and may manage an authorized DNS-01 proof record; it does not rotate the application certificate.
- The tracker now has 529 rows: 91 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and `HDNS-T0398` as the sole formal Blocked row. `HDNS-B0008`, broader independent identity QA/UAT, clean-target qualification, product, release, production, and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes: 38 canonical documents and 12 ADRs with zero warnings/errors; the 529-row tracker passes; traceability is 386/386; validator self-tests pass 131/131; OpenAPI routes are 190/190; versions are 13/13; all 11 Compose files render with 363 known non-strict hardening findings; API fixtures are 18/18; Dockerized check-only formatting, the serial high-confidence secret scan, and diff hygiene pass. The first docs validation correctly rejected stale reviewed hashes; exact current hashes were recorded and the unchanged gate passed.

## 2026-07-18 — B0030 BFF OIDC authentication-assurance checkpoint

- Expected-red execution against the prior immutable quality image produced 0/12: all 11 new exact signed-assurance selection cases and the original session-cap case failed before correction. Commit `6814b92d9e225464fb40ac397a5d3ea280e9ec1a` requires bounded production maximum authentication age plus an exact ACR or AMR selector, sends `acr_values`/`max_age`, validates signed `acr`/`amr`/`auth_time`, and caps the encrypted BFF session and cookie at the verified deadline.
- Senior review identified the need for a direct non-extension invariant. Commit `f8df6393cb489691626feebbd548cc6fb1a8b582` adds a test proving that a server-side provider-token refresh cannot extend the original assurance deadline. Final targeted coverage is 13/13 and complete BFF/session/OIDC coverage is 82/82 with no skipped or weakened assertion.
- Exact source `f8df6393cb489691626feebbd548cc6fb1a8b582` and fingerprint `96dfecc582374ba9780ecdb591d080ed128f7af2b439789203378770bff49df7` passed frontend aggregate `t0395-f8df6393-55100`: all 41 migrations, PostgreSQL BFF 14/14, BFF/OIDC 82/82, client/SSR/error/CSP gates, zero-error lint, scans, and 143/143 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. Retained evidence SHA-256 is `75a92aace2b5a2f3f7688d29014d1b0a1db9c07af2a6982a2bb82eb6325f56da`; unchanged-source and exact cleanup checks passed.
- Live confidential Keycloak/Manager/PostgreSQL mTLS run `b0008-live-oidc-f8df6393-55733` passed signed authentication-assurance enforcement, authorization code/PKCE, one server-side refresh, three Manager-authorized requests, one encrypted session row before logout and zero afterward, retained-refresh rejection, and zero browser bearer/localStorage/sessionStorage exposure. Retained evidence SHA-256 is `76415f1d355d2558a0dc264445e2f1bfed5bd93ae327621f47abec8fa84823f6`.
- Complete security passed. Full lab-backed unchanged regression passed Manager/Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, governed workflow publication, signed Agent delivery, service health/restart, two-site HA, and scheduler `t0370-f8df6393-1784321539-59794` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `afc288b54c0a1a122eb609eee8daafbc79fba9cb1680e1b43374e6f0f203865a`; exact scheduler and final lab cleanup passed.
- `HDNS-B0030` is **Done** only at bounded provider-signed BFF session-establishment assurance scope. The identity provider owns the actual authentication/MFA ceremony. Provider-ceremony mapping, action-specific step-up, equivalent assurance for direct Manager callers, production identity/HA acceptance, independent UAT, and clean-target ARM64 `HDNS-T0398` evidence remain open. The tracker has 530 rows: 92 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and T0398 as the sole formal Blocked task. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes: 38 canonical documents and 12 ADRs with zero warnings/errors; the 530-row tracker and 386/386 traceability mappings pass; validator self-tests are 132/132; OpenAPI routes are 190/190; versions are 13/13; all 11 Compose files render with 363 retained non-strict hardening findings; API fixtures are 18/18; serial high-confidence secret scanning, authorized Dockerized check-only formatting, and diff hygiene pass. The first tracker attempts correctly rejected prose-only and unbounded UAT/recovery completion tokens; the corrected machine-readable row passed. The first formatting attempt was sandbox-denied at the Docker socket; the authorized identical rerun passed.

## 2026-07-18 — B0032 BFF Manager client-certificate purpose checkpoint

- Expected-red execution against the previously accepted immutable quality image produced 0/3: the old BFF accepted generated serverAuth-only, no-EKU, and CA-marked Manager client certificates. Commit `d7d0be605b27c4b06e49da9839d7db37c35777bb` now requires a non-CA leaf containing the explicit TLS `clientAuth` extended-key usage in addition to the existing private-key custody, parse, exact-pair, and current-validity checks. Every denial retains one generic path-free startup error.
- The first corrected focused run passed 8/9 because the CA fixture asserted `CA:TRUE` without CA key usage; Node correctly classified it as non-CA. The fixture was corrected to include `keyCertSign`/`cRLSign`; the production check and safety assertion were not weakened. Final focused Manager mTLS coverage is 9/9 and complete BFF/session/OIDC coverage is 85/85. Production Node 22 exposes the reviewed `X509Certificate.ca` and `keyUsage` APIs.
- Exact source fingerprint `c802e1ef31c5e4258013ad182a1df3f72821eeb4a83334e775d054390e630964` passed frontend aggregate `t0395-d7d0be60-97603`: all 41 migrations, PostgreSQL BFF 14/14, BFF/OIDC 85/85, client/SSR/error/CSP gates, zero-error lint, scans, and 143/143 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. Retained evidence SHA-256 is `c1fc858a5993309b1512c685127194004b3e20e2a24651063d85b3e1cc9d7f68`; exact cleanup passed.
- Live confidential Keycloak/Manager/PostgreSQL run `b0008-live-oidc-d7d0be60-98281` accepted the generated non-CA `clientAuth` leaf and passed signed BFF/Manager assurance, encrypted server-side custody, refresh, logout/revocation, and zero browser bearer/localStorage/sessionStorage exposure. Retained evidence SHA-256 is `6c9d7a1e5c841439279eefdb453f7e2273fc0a241e7b6c1f2a94562b80191093`; exact cleanup passed.
- Complete security passed. Stable regression passed Manager/Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, direct provider mutation, governed workflow publication, signed Agent delivery, service health/restart, two-site HA, and scheduler `t0370-d7d0be60-1784328271-3052` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `9f1869c914c00c7ef47fe62c6eb8d9b74771d531a03eab6bf8b7f7a61fe25c06`; scheduler and final lab cleanup passed.
- `HDNS-B0032` is **Done** only at bounded startup leaf-purpose scope, with UAT reasoned N/A because the internal guard adds no user control and the live browser journey proves the accepted path. The guard allows additional EKUs and does not locally validate the complete chain, check revocation, hot reload, qualify trusted time, issue/renew/rotate certificates, or coordinate CA rollover. Those lifecycle controls remain owned by the approved site trust plane, SecureCommKit, or HexShield; HexDNS may publish an authorized DNS-01 proof but does not rotate the application certificate.
- The 532-row tracker now has 94 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and `HDNS-T0398` as the sole formal Blocked row. `HDNS-B0008`, broader independent identity QA/UAT, clean-target qualification, product, release, production, and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes: 38 canonical documents and 12 ADRs with zero warnings/errors; tracker and 386/386 traceability mappings pass; validator self-tests are 133/133; OpenAPI routes are 190/190; versions are 13/13; all 11 Compose files render with 363 retained non-strict hardening findings; API fixtures are 18/18; serial high-confidence secret scanning, authorized Dockerized check-only formatting, and diff hygiene pass. The first tracker check correctly rejected an unreasoned `uat=n/a` token; the corrected reasoned token passed. The first formatting attempt was sandbox-denied; the approved identical rerun passed. Final cleanup found zero containers, zero HexDNS run networks, and only the four documented persistent lab database volumes.

## 2026-07-18 — B0033 BFF OIDC browser action-step-up checkpoint

- The initial action-freshness implementation was developed fail-first: 0/5 focused cases exposed stale writes reaching Manager and the absent same-session/same-subject reauthentication path. Separate Strict-cookie callback and contradictory-present-cookie reviews each produced a 0/1 checkpoint before correction. Commits `b1574a9` through `3a26089` added pre-transport stale-write denial, safe-read continuity, validated same-origin return paths, one-time `prompt=login` reauthentication, a transaction-bound SameSite=Lax callback while the primary cookie remains SameSite=Strict, same-issuer/subject/session enforcement, encrypted server-side token replacement, and deliberate retry without automatic mutation replay.
- Live run `b0008-live-oidc-3a260890-22186` completed step-up and the deliberate retry, then exposed post-step-up refresh `401`: revoking the replaced refresh token invalidated Keycloak's active grant. RFC 7009 permits revocation to cascade to related tokens or the grant. A new expected-red assertion passed 91/92 with only the mid-session-revocation behavior failing. Commit `ed86e2152c5923ec1409cf68ab07d07668a70fb3` preserves the active grant during successful step-up; replaced values remain encrypted server-only and logout still revokes the active grant. Final BFF/session/OIDC coverage is 92/92.
- Exact source fingerprint `0a476e594da72cb601cb0663936ed5a9443e6b677678deef79d2ae928e8ba218` passed frontend aggregate `t0395-ed86e215-25252`: all 41 migrations, PostgreSQL BFF 15/15, BFF/OIDC 92/92, client/error 9/9, CSP/SSR 6/6, client/SSR builds, lint over 192 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. Retained evidence SHA-256 is `02437e3b4160a8aefe2e26a72b8960767cb254b08f767ccc44f62a58c2579c5c`; exact cleanup passed.
- Live schema-v7 run `b0008-live-oidc-ed86e215-25941` passed stale-mutation denial without Manager forwarding, password-only Keycloak reauthentication as the same identity, same-origin return, deliberate retry, replacement refresh, Manager mTLS authorization, logout-only provider revocation, retained-refresh rejection after logout, one encrypted session row before logout and zero afterward, and zero browser bearer/localStorage/sessionStorage exposure. Retained evidence SHA-256 is `8c11f93b503698a06f6e5e2f26d338762a7a7031b1aa8d14b584c49563731dfa`; exact cleanup passed. An earlier v7 journey passed but its v6-only host verifier rejected the schema; only the corrected final run is accepted.
- Complete security passed. Stable regression passed Manager/Agent suites, API fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure-Agent, service-health/restart, HA, and scheduler `t0370-ed86e215-1784335357-30000` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `4f97ed9d02a2204bad0fc7f9fbb39f4116110fa207ec36766801e776b26b035a`; scheduler and final lab cleanup passed.
- `HDNS-B0033` is **Done** only at bounded OIDC browser action-freshness scope. The final live journey is bounded relevant UAT; broad product UAT remains unfinished. Provider MFA-ceremony acceptance, local-auth/direct-Manager action assurance, production secret/certificate lifecycle, HA/failover/load/key rotation, broader identity acceptance, and clean-target `HDNS-T0398` remain open. Certificate issuance/rotation remains owned by the site trust plane, SecureCommKit, or HexShield. The 533-row tracker has 95 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and T0398 as the sole formal Blocked row. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes: 38 canonical documents and 12 ADRs with zero warnings/errors; tracker and 386/386 traceability mappings pass; validator self-tests are 133/133; OpenAPI routes are 190/190; version projections are 13/13; all 11 Compose files render with 363 retained non-strict hardening findings; API fixtures are 18/18; frontend fixtures, serial high-confidence secret scanning, Dockerized check-only formatting and diff hygiene pass. The first B0008 tracker update incorrectly used the Blocker field while its status remains In Progress; the corrected row records remaining work in evidence and the unchanged gate passes. The first formatting invocation was sandbox-denied at the Docker socket; the approved identical rerun passed. Final scoped cleanup found zero containers, zero HexDNS run networks, and only the four documented persistent lab database volumes.

## 2026-07-18 — B0034 BFF local browser action-reauthentication checkpoint

- Commit `01d6a78211c4227e5d44da662a5c4ddad9f49a39` validates the local Manager actor/user login projection, retains the immutable user ID, normalized username and authentication time only in encrypted server-side state, denies stale non-safe Manager-bound requests before transport, and exposes a same-origin CSRF-protected password-only reauthentication endpoint. The browser cannot select the username or receive a bearer, the returned Manager actor/user must match the original identity, only the encrypted Manager token rotates, and the denied mutation is never replayed automatically.
- Fail-first server coverage was 92/96 and focused client coverage was 7/13. Senior review found that wrong credentials cleared the browser CSRF value while the server session survived; the correction returns and preserves a renewed CSRF value so the operator can retry the password. Final BFF/session/OIDC coverage is 101/101, client/error is 16/16, and no assertion was skipped or weakened.
- Exact source fingerprint `ea0b33be5a1098b8e61109845b8e97e12fe0a465d25d0b3ce029a1f3586f7dd7` passed frontend aggregate `t0395-01d6a782-57339`: all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, client/SSR builds, zero-error lint, scans, and 144/144 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. Retained evidence SHA-256 is `49ce5288f3a95dcdabb7dc61db616b66cbd22a30f4045c11bde7e8105258027f`; exact cleanup passed.
- Complete security passed. Stable regression passed Manager/Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, provider mutation, governed workflow publication, signed Agent delivery, service health/restart, two-site HA, and scheduler `t0370-01d6a782-1784341563-59237` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `2535a4afcb120d8b9c9c070d27d6da93d0ef2c4a5c803fc9287006f7c77d0558`; exact scheduler and final lab cleanup passed. The first regression attempt reached HA then stopped because the implementation commit intentionally invalidated its pre-commit source-bound fixture approval; that environment-only result is rejected. The supported exact committed fixture rebuild and unchanged rerun passed without bypassing approval.
- `HDNS-B0034` is **Done** only at bounded local-browser action-freshness scope. The Dockerized browser/BFF journey plus independent-pool PostgreSQL proof are bounded relevant component UAT, not broad independent production UAT. Replaced Manager-token revocation remains best effort, the store lock spans the bounded Manager login, and production load/failover is unqualified. Direct-Manager action assurance, provider MFA ceremony, production secret/certificate lifecycle, identity/HA/failover/load/key rotation, protected proxy/link, external event operations, clean-target `HDNS-T0398`, broader identity acceptance, product, release, production, and GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes: 38 canonical documents and 12 ADRs with zero warnings/errors; the 534-row tracker has 96 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and T0398 as the sole formal Blocked row; traceability is 386/386; validator self-tests are 134/134; OpenAPI routes are 190/190; version projections are 13/13; all 11 Compose files render with 363 retained non-strict hardening findings; API and frontend fixtures are 18/18; serial high-confidence secret scanning, Dockerized check-only formatting, and diff hygiene pass. The first tracker attempt correctly rejected non-canonical UAT/recovery completion tokens; the explicit pass/scope fields passed unchanged validation.

## 2026-07-18 — B0035 direct Manager action-reauthentication plan

- Current-code review verified that BFF OIDC and local sessions have bounded non-safe action gates, but the authoritative Manager permission boundary has no equivalent. Local `auth_sessions.created_at` exists in migration 002 but is omitted by `GetSessionByTokenHash`; the OIDC verifier validates signed `auth_time` but returns only issuer, subject, and username. Direct local sessions can therefore mutate for their full normal lifetime, and direct OIDC callers use only the broader token-authentication age.
- `HDNS-B0035` is opened as a bounded P0/Critical defect beneath B0008. The target is a fail-closed five-minute Manager action window for human local/OIDC credentials after authentication and RBAC, with safe-read continuity, no-store 428 denial, redacted audit, deliberate full-authentication retry, no client freshness assertion, and no automatic replay. Existing scoped API tokens remain explicit machine principals; their broader high-risk policy remains separate.
- No schema migration is planned because the immutable local session creation timestamp already exists. The PostgreSQL store must return it, signed OIDC authentication time must remain internal, and exact configuration, unit, PostgreSQL, direct local journey, aggregate, security, regression, documentation, tracker, and recovery evidence are required before closure. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.
- Dockerized behavioral fail-first coverage is valid at planning commit `9b5606c`: a six-minute-old direct local session passed authentication/RBAC, invoked the protected mutation handler, and returned `204`; the new assertion requires non-cacheable `428 ACTION_REAUTHENTICATION_REQUIRED`, zero handler calls, and a user-bound redacted denial audit. The focused result is 0/1 and no production code has changed yet.

## 2026-07-18 — B0035 direct Manager action-reauthentication checkpoint

- Commit `e9b77fdb4fbe8f668cda55c7fe7a6925a3073fc9` preserves immutable local-session creation time and verified OIDC `auth_time` only in internal Manager authentication context, then gates non-safe human requests after authentication and RBAC with a five-minute default. Missing, invalid, stale, and disallowed-future freshness returns non-cacheable `428` before handler execution and writes one redacted denial audit. Safe methods and logout remain available; password change requires freshness; scoped API tokens remain machine principals.
- Senior review found that password change used the general authentication wrapper and therefore missed the first permission-wrapper gate. The final code applies the explicit human-action gate there. Runtime QA proves stale password change returns `428` and the old password still creates the deliberate replacement login; no assertion or policy was weakened.
- Exact source fingerprint `c11d34f91820d6249ff4b1f28bdec8acc02f0586ec9ca4355a6e2d169baea326` passed frontend aggregate `t0395-e9b77fdb-80816`: all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, client/SSR builds, zero-error lint, scans, and 144/144 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. Retained evidence SHA-256 is `21a791e596a41ae17d492c891b2d321f472c954b42247a3f844a6af6fd47dc9b`; exact cleanup and unchanged-source verification passed.
- Focused fresh-PostgreSQL run `b0035-e9b77fdb-1784346297-81524` passed fresh mutation `201`, stale mutation `428`, stale password change `428`, safe read `200`, new-login deliberate retry `201`, old-session retry `428`, exactly two intended persisted zones, three denial audits, no automatic replay, no sensitive output exposure, and zero run-owned resources. Retained evidence SHA-256 is `06f54ac3eb6ad8beb36fa55d756e62ebca93a55f1112708e25ab9e370628d6f8`.
- Complete security passed. Stable regression passed Manager/Agent, 18 API fixtures, PowerDNS/Unbound/dnsdist, provider mutation, governed workflow, signed Agent delivery, service health/restart, two-site HA, and scheduler `t0370-e9b77fdb-1784346806-85676` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `4fc2631165e97b7fdd21c110154e2a3c6da5ef392ca01d8c89a4d1028a0766a4`; scheduler and final lab cleanup passed.
- The first focused QA call and first regression call were rejected environment diagnostics: the restricted Docker socket hid existing approved images, and the partial security lab lacked Unbound. Authorized identical execution and the documented `make lab-up` prerequisite completed without source, assertion, or policy changes.
- `HDNS-B0035` is **Done** only at bounded direct-Manager human-action freshness scope. Provider MFA ceremony, high-risk API-token policy, production trusted time/identity/HA/failover/load/key rotation, production secret/certificate lifecycle, protected proxy/link, external event operations, broad independent UAT, and clean-target `HDNS-T0398` remain open. Certificate lifecycle stays with the approved site trust plane, SecureCommKit, or HexShield; HexDNS publishes only authorized DNS-01 proof. The 535-row tracker has 97 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and T0398 as the sole formal Blocked row. B0008 remains In Progress and product/release/production/GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes 38 canonical documents and 12 ADRs with zero warnings/errors; tracker validation at 535 rows; 386/386 traceability mappings; 135/135 validator self-tests; 190/190 OpenAPI routes; 13/13 version projections; 11/11 Compose renders with 363 retained non-strict hardening findings; 18/18 API and frontend fixtures; high-confidence secret scanning; Dockerized check-only formatting; and diff hygiene. The first Done-row validation correctly rejected evidence that did not explicitly name a reviewed production artifact; adding the exact reviewed `services/manager-api/internal/api/security.go` reference passed without changing implementation or acceptance scope.

## 2026-07-18 — B0036 API-token credential-administration plan

- Current-code review verified an inconsistent principal boundary: `createAPIToken` denies API-token actors, but rotate and revoke routes require only `security:write`. A privileged owner can therefore issue a security-scoped machine token that rotates another credential and receives its replacement raw value or revokes another credential.
- `HDNS-B0036` is opened as a bounded P0/Critical defect beneath B0008 with B0035 Done as its dependency. API-token create, rotate, revoke, and delete will become human-only after authentication and RBAC while retaining the existing human action-freshness gate. Denial must occur before secret generation or store mutation, append only redacted evidence, and preserve the target token.
- Read-only prefix-only inventory and unrelated explicitly scoped machine operations remain unchanged. Broader high-risk policy for identity-provider, break-glass, workflow, restore, DNS apply, topology, TSIG, and deployment routes remains separate reviewed work. No migration, browser token, Agent, certificate, desired-state, provider, or DNS serving change is planned; product/release/production/GA remain **NO-GO / UNVERIFIED**.
- Dockerized fail-first route coverage is 0/4 at planning commit `d1bde5a`: create returned the intended generic `403` but emitted no denial audit; rotate and both revoke forms returned `200`, changed or disabled the target credential, and rotation returned a raw replacement field. The test deliberately omits response bodies and raw values from failure output. No production code has changed yet.
- The corrected route composition requires a human user after authentication and RBAC and before create, rotate, POST revoke, or DELETE revoke handlers. The reviewed focused matrix passes 6/6 route and precedence cases, including no-store generic denial, unchanged target hash/usability, prefix-only machine reads, one redacted audit, and authentication/RBAC precedence. The complete Dockerized Manager suite, Manager/Agent vet, strict OpenAPI 190/190, versions 13/13, Compose 11/11 with 363 retained non-strict findings, and API fixtures 18/18 pass. Aggregate, fresh-PostgreSQL runtime QA, complete security, stable regression, and final acceptance remain pending.
- Implementation commit `216babc7149f14c836a1a5eefd28969b0215ee47` contains the reviewed route guard, expanded security matrix, and truthful OpenAPI descriptions. The first exact image build correctly failed before Docker because the review manifest still pinned pre-B0036 hashes; the three changed reviewed inputs were independently enumerated and pinned without changing production code or tests. The unchanged image and aggregate commands must be rerun after this manifest checkpoint.

## 2026-07-18 — B0036 API-token credential-administration checkpoint

- Commit `216babc7149f14c836a1a5eefd28969b0215ee47` composes a human-principal guard after authentication/RBAC and before API-token create, rotate, POST revoke, and DELETE revoke handlers. Denial is generic non-cacheable `403`, writes one redacted `authz.human_principal_required` event, generates no replacement value, and leaves the target unchanged. Human callers retain action freshness; machine prefix-only inventory and unrelated scoped operations remain unchanged.
- Fail-first was 0/4: create lacked the new denial audit, while rotate and both revoke forms returned `200`; rotation exposed a replacement raw-token field and targets changed or became unusable. Corrected focused route/precedence coverage is 6/6; complete Manager, Manager/Agent vet, strict OpenAPI 190/190, versions 13/13, Compose 11/11 with 363 retained non-strict findings, and API fixtures 18/18 pass.
- Commits `3e0dbce` and `69107c8` add and pin `make lab-api-token-credential-policy-qa`. Fresh-PostgreSQL run `b0036-69107c81-1784350610-24006` applies all 41 migrations, denies four machine operations, proves three target credentials unchanged and usable, preserves machine prefix inventory, completes deliberate human rotate and both revoke forms, retains state `4|2|4|7`, excludes sensitive output, and removes all run-owned resources. Retained SHA-256 is `085f287d0009c8055b1dce9850273a01f5e3e02df1d0862e4d57f7bca9ef1aed`.
- Exact fingerprint `d0ba8bb4bd0c1f25d4711a4a5748da67413a197d7597a4ef1f0d54d92a7423da` passes aggregate `t0395-69107c81-24255`: all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, builds, zero-error lint, scans, and browser/API/mock 144/144. Retained SHA-256 is `b0fb74471e4bb8e6b8d917feda647e9fb17944906a98e3f6b37632cb807663e1`; exact cleanup passes.
- Complete security passes. Stable regression passes Manager/Agent, 18 fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure Agent, service health, two-site HA, and scheduler `t0370-69107c81-1784351449-29615` at 61/61 across 41 migrations. Scheduler evidence SHA-256 is `6b21461d652fe0057136144b0dfe3c751b26337b73692a82cbfdda9b24236243`; final lab cleanup passes. A stale Docker tag lookup was repaired by reasserting the already-present immutable PostgreSQL image ID; no image content, source, assertion, or policy changed.
- `HDNS-B0036` is **Done** only at bounded API-token credential-administration scope. Other high-risk machine routes, provider MFA ceremony, production trusted time/client-secret/certificate lifecycle, protected proxy/link, identity/database HA/failover/load/key rotation, external event operations, broad independent UAT, and clean-target `HDNS-T0398` remain open. Certificate lifecycle remains with SecureCommKit/HexShield or the site trust plane; HexDNS only publishes authorized DNS-01 proof. `HDNS-B0008` remains In Progress and product/release/production/GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes 38 canonical documents and 12 ADRs with zero warnings/errors; the 536-row tracker has 98 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and T0398 as the sole Blocked row; traceability is 386/386; validator self-tests are 135/135; OpenAPI routes are 190/190; version projections are 13/13; all 11 Compose files render with 363 retained non-strict findings; API and frontend fixtures are 18/18; serial high-confidence secret scanning, Dockerized check-only formatting, and diff hygiene pass.

## 2026-07-18 — B0037 OIDC identity-binding administration plan

- Current-code review verified that OIDC binding create and revoke routes require only `security:write`. A privileged owner can issue a security-scoped API token that binds an external provider subject to any existing active HexDNS user, after which Manager authentication resolves that subject to the target user's local roles; the same machine token can revoke an active binding.
- `HDNS-B0037` is opened as a bounded P0/Critical defect beneath B0008 with B0036 Done as its dependency. Create and revoke will require a fresh human principal after authentication and RBAC and before idempotency/body processing or store access. Machine denial must be generic, non-cacheable and redacted; denied create must persist no binding, and denied revoke must preserve the active binding and provider access.
- Metadata-only listing remains on explicit `security:read`. This slice does not accept the out-of-band provider-subject verification/linking or recovery ceremony and does not change immutable binding uniqueness. No migration, browser credential, OAuth-token exposure, certificate, Agent, desired-state, provider-token, or DNS-serving change is planned; broader high-risk machine-route policy and product/release/production/GA remain **NO-GO / UNVERIFIED**.
- Dockerized fail-first route coverage based on planning commit `64facda` is 0/2: machine create returned `201`, persisted a binding and enabled provider authentication as the selected user; machine revoke returned `200`, revoked the active binding and disabled provider authentication. Authentication/RBAC precedence remains 2/2. Failures report only status, count and boolean state, and no production code has changed.
- The reviewed candidate composes the existing human-principal guard after authentication/RBAC and human action freshness on only binding create/revoke. Corrected machine, precedence, stale-human, authorized-human lifecycle and validation coverage passes; the complete Manager suite and Manager vet pass. Senior review added truthful OpenAPI `428` responses and route-specific stale-human state proof. Aggregate, fresh-PostgreSQL QA, security, regression, UAT and final acceptance remain pending.
- A dedicated `make lab-oidc-binding-administration-qa` candidate adds fresh-PostgreSQL machine-deny/human-create/machine-deny/human-revoke proof with exact binding/audit state, credential/subject redaction, immutable image IDs, unchanged-source verification and exact cleanup. The bounded OIDC fixture URL is never contacted; real provider authentication remains separately owned by the pinned Keycloak lifecycle. Shell, Node and Make help syntax pass; runtime evidence awaits the committed exact-source images.

## 2026-07-18 — B0037 OIDC identity-binding administration checkpoint

- Commit `4f6ddd1df8bdedf80086b7313307e745d18333fc` composes the human-principal guard after authentication/RBAC and action freshness and before binding create/revoke handlers. Denial is generic non-cacheable `403`, writes one redacted event, and performs no body, user, or store effect. Metadata-only machine inventory remains separately scoped.
- Fail-first was 0/2: machine create returned `201`, persisted a binding and enabled provider authentication as the selected local user; machine revoke returned `200`, revoked the active binding and disabled provider authentication. Corrected machine, precedence, stale-human, authorized-human lifecycle and validation coverage passes; complete Manager, vet, strict contracts, and 18/18 fixtures pass.
- Commit `247e0acd66e0baad8df5332c11dfff643ca58e0a` adds and pins `make lab-oidc-binding-administration-qa`. Fresh-PostgreSQL run `b0037-247e0acd-1784354817-50273` applies all 41 migrations, denies machine create/revoke, preserves the binding across denied revoke, completes deliberate human create/revoke, retains exact state `1|1|2|2`, excludes sensitive output, and removes all run-owned resources. Retained SHA-256 is `eb82f93b1c0633753d14e93a1e17dff2c17944d95b928dcfc7e9dc36e3e32ca1`.
- Exact fingerprint `0a6be5817bd89103c56d120eebbf960583dc81f9a90071d448f9ee78bbe51c39` passes aggregate `t0395-247e0acd-50516`: all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, builds, zero-error lint, scans, and browser/API/mock 144/144. Retained SHA-256 is `bfe631f1a3434824fbb74e7ee3fa4a6d1149158fda1df2de2d50ba7e400ce146`; exact cleanup passes.
- Pinned Keycloak `b0008-live-oidc-247e0acd-51389` proves the human-created binding, Manager authorization over validated mTLS, authentication assurance and action step-up, encrypted PostgreSQL custody, refresh/logout, zero bearer headers and zero Web Storage entries, and only the short-lived hardened browser cookie. Retained SHA-256 is `35132f5d7b93ecc4d74b0b09a15393fede71a2d220609bcb3d65a537ca87740b`.
- Complete security passes. Stable regression passes Manager/Agent, 18 fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure Agent, service health, two-site HA, and scheduler `t0370-247e0acd-1784356479-58004` at 61/61 across 41 migrations. Scheduler SHA-256 is `5939461925a2f439ec138d05698645a5f10031cb27af36c42e4cd640afd912dd`; final lab cleanup passes. The first regression passed HA and then stopped after Docker evicted approved fixture images; restoring the exact fingerprint and pinned Bun/Playwright digests allowed the unchanged rerun to pass without source, assertion, approval, or policy changes.
- `HDNS-B0037` is **Done** only at bounded human OIDC binding-administration scope. Subject verification/linking/recovery, provider MFA ceremony, trusted time, production secret/certificate lifecycle, identity/database/proxy HA/failover/load/key rotation, protected proxy/link, other high-risk machine routes, broad independent UAT, and clean-target `HDNS-T0398` remain open. Certificate lifecycle remains with SecureCommKit/HexShield or the site trust plane; HexDNS only publishes authorized DNS-01 proof. `HDNS-B0008` remains In Progress and product/release/production/GA remain **NO-GO / UNVERIFIED**.
- Final synchronization passes 38 canonical documents and 12 ADRs with zero warnings/errors; the 537-row tracker has 99 Done, 14 In Progress, 164 Review, 251 Backlog, 8 Deferred, zero Ready, and T0398 as the sole formal Blocked row; traceability is 386/386; validator self-tests are 135/135; OpenAPI routes are 190/190; version projections are 13/13; all 11 Compose files render with 363 retained non-strict findings; API and frontend fixtures are 18/18; serial high-confidence secret scanning, Dockerized check-only formatting, and diff hygiene pass.

## 2026-07-18 — B0038 local password-reset principal boundary opened

- Route audit at exact source `fea0f8a169a28445a1191176c3549d35cc933119` proves `POST /api/v1/security/users/{id}/reset-password` has `security:write` but no human-principal guard. `requirePermission` deliberately continues for a scoped API token, `resetUserPassword` writes a caller-selected password hash, and public login can then issue a fresh `user` session as the target.
- `HDNS-B0038` is opened as a bounded P0/Critical defect beneath B0008 with B0037 Done as its dependency. The route will require a fresh human after authentication/RBAC and before target lookup, body decoding, hashing, or store mutation. Generic machine denial must preserve the target password and original login while a deliberate fresh-human reset remains available.
- The scope excludes password-policy mutation, unlock, session revocation, identity-provider and break-glass routes, existing-session invalidation, BFF cookie/server-token custody, provider tokens, Agent, certificate lifecycle, desired state, database schema, provider writes, and DNS serving state. Fail-first focused proof, independent fresh-PostgreSQL QA, aggregate, security, regression, UAT, recovery, governance, and senior review remain pending; product/release/production/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-18 — B0038 implementation and BFF browser-boundary checkpoint

- Commit `587be20` adds `requireHumanPrincipal` to the local password-reset route after authentication/RBAC and before the handler. `services/manager-api/internal/api/password_reset_principal_test.go` proves generic API-token denial, unchanged target hash, original-login continuity, redacted audit and deliberate human reset behavior. `make test` and `make test-security` pass; fresh-PostgreSQL B0038 QA, independent role UAT and broad recovery acceptance remain open.
- Commit `de89bec` makes the console explicitly BFF-only in API mode: same-origin credentialed requests, legacy bearer-key cleanup from browser storage, and rejection of absolute/protocol-relative Manager URLs. BFF encrypted server-side session custody and the hardened short-lived cookie remain the authoritative boundary. BFF tests pass 101/101, SSR/CSP passes 24 Bun plus 6 Node tests, the API build and focused lint pass, and secret scanning passes.
- `make frontend-quality-image` and `make frontend-quality-all` fail closed before product assertions because the shared ARM64 daemon lacks an approved current Manager fixture/manifest record. This is retained as the `HDNS-T0398` provenance blocker; no same-daemon result is promoted as clean-target proof. Application certificate issuance/renewal/revocation remains owned by SecureCommKit, HexShield or the approved site trust plane; DNS-01 only carries temporary TXT proof.
- Tracker/state/evidence paths are synchronized at the current reviewed source hashes. Product, release, production and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-18 — ARM64 same-daemon frontend quality checkpoint

- At exact committed source `d78a892`, the authorized `make frontend-quality-image` and `make frontend-quality-all` runs completed on the local `linux/arm64` Docker daemon. The Manager fixture image is `sha256:618ae9fb9f85d1b1de547bbc8fc60ce4d6f2b28c70a4187cd2b7763255b1b2a1`; the frontend quality image is `sha256:cedfb38aaf620f9b66a9de389fb6bb4d38782f7873ae78174a54189132b77c0d`; the source fingerprint is `6a117e380244a124bb62e5be011273d736e86ea1f902c55518c57114d7be1d2b`.
- Fresh PostgreSQL BFF custody passed 16/16, the exact browser/API/mock contract aggregate passed 144/144 with zero skipped/flaky/unexpected outcomes, scans passed, and cleanup passed. Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-d78a8927-278.json` with SHA-256 `9d0cd6c94bec81b10c98decc6f1e96497508f4f7fd7448223892f8d369a32a0d`.
- This is a same-daemon ARM64 pass, not `HDNS-T0398` clean-target qualification. The formal blocker remains until an initially empty disposable local-Unix-socket daemon/VM, independent manifest and egress-denial attestations, offline qualification and independent cleanup verification are available. No test guard or provenance requirement was bypassed.

## 2026-07-18 — B0038 fresh-PostgreSQL principal-boundary QA checkpoint

- Added `make lab-password-reset-principal-qa`, backed by `scripts/dev/lab-password-reset-principal-qa.sh` and `scripts/dev/password-reset-principal-client.mjs`. The isolated Dockerized client bootstraps one local target, creates a scoped machine credential, logs out and establishes a fresh human session, attempts the machine password reset, checks original-login continuity and replacement-login denial, performs a deliberate human reset, verifies the new login and old-login denial, checks machine inventory, scans audit/log output, and verifies exact cleanup.
- Current-source run `b0038-999da0db-1784361012-6746` applied all 41 migrations against a fresh PostgreSQL volume. The sanitized result passed machine reset `403`, original login after denial `200`, machine replacement login `401`, human reset `200`, original login after human reset `401`, human replacement login `200`, machine inventory `200`, one redacted denial audit, one successful reset audit, no sensitive output, and no browser surface. Persisted state was `1|1|1|1`; the Manager and quality fixture IDs were immutable; exact project cleanup passed.
- Retained evidence is `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-999da0db-1784361012-6746.json` with SHA-256 `109586efeeae9c0e18f9ad544a4ff4e8bfc17f397deaf96de6706e044bdb4153`. The OpenAPI description now states the human-principal requirement and the new Make target is documented. Independent role UAT, broad recovery acceptance, clean-target `HDNS-T0398`, product, release, production and GA remain **NO-GO / UNVERIFIED**.
- After rebuilding the current source-bound linux/arm64 fixtures, `make frontend-quality-all` passed at `999da0db`: fresh PostgreSQL BFF custody 16/16, browser/API/mock contracts 144/144 with zero skipped/flaky/unexpected outcomes, builds, zero-error lint, preparation, scans and exact cleanup. Manager image is `sha256:618ae9fb9f85d1b1de547bbc8fc60ce4d6f2b28c70a4187cd2b7763255b1b2a1`; frontend-quality image is `sha256:2bb392fd15faae54edd4ff81f621025c1fc9bebc309d400bf3eace60b1dd9320`; source fingerprint is `df42bca3e69632f0f9c77bbd271fa6f4cb3a2168fc118eb7c25d2efba61c58b8`; retained evidence `.hexdns-airgap-work/frontend-quality-evidence/t0395-999da0db-9680.json` has SHA-256 `f174a673e4f09719997c8d398d8c5bd707605c3a0ba2e3c99dc5ae9cda1684ad`. This is same-daemon evidence only and does not close clean-target `HDNS-T0398`.
- Current-source Manager/Agent tests, complete security smokes, formatting, API/frontend fixtures, docs/tracker/traceability validators, OpenAPI/version/Compose contracts, secret scan and diff hygiene all pass after the B0038 QA addition. The validator matrix is 135/135, traceability is 386/386, OpenAPI is 190/190, and all 11 Compose files render with 363 retained non-strict hardening findings. Product, release, production and GA remain **NO-GO / UNVERIFIED**.

## 2026-07-18 — B0012 Agent runtime packaging checkpoint

- Added `services/agent/Dockerfile`: canonical-version validation, static Linux build, Alpine runtime, UID/GID `10001:10001`, writable state directory only, health check, and production-safe default `allowApply=false`/service actions disabled.
- Added an opt-in `agent` profile to `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`. The shadow profile is read-only-root, drops all capabilities, enables `no-new-privileges`, bounds pids/memory/CPU/tmpfs/logs, binds `0.0.0.0:18080` for container health, and persists only the Agent state volume. Node identity and certificate material are not baked into the image.
- Added `HEXDNS_AGENT_LISTEN_ADDR` configuration support and included the Agent image in the on-prem development image builder. `make test-agent`, Docker image build, disposable hardened container `/healthz`, immutable user/read-only-root inspection, and Agent-profile Compose rendering passed.
- This narrows the B0012/R020 packaging gap but does not claim typed activation brokers, effective daemon read-back, mandatory production mTLS/signing, per-zone fencing, independent outage/restart QA, serving continuity, or release provenance. B0012 remains **In Progress**; product, release, production and GA remain **NO-GO / UNVERIFIED**. B0013's separate opt-in certificate-renewal scheduler is tracked independently below.

- The exact current-source Docker aggregate `t0395-d518801c-20933` also passed on the shared `linux/arm64` daemon: Manager `sha256:618ae9fb9f85d1b1de547bbc8fc60ce4d6f2b28c70a4187cd2b7763255b1b2a1`, PostgreSQL `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`, quality `sha256:3c2b46990b26e5ff7146f0081e56cff8b2508aff5439b918f1fd75472d80a8e3`, source fingerprint `15605b97857ee5184a961264dbfdcc54fa05027ed01c9eab6f2fcfca1d4682b7`, 41 migrations, BFF custody 16/16, BFF/session/OIDC 101/101, SSR/CSP 24+6, lint 194 files with zero errors, and 144/144 browser/API/mock contracts with zero skips/flaky/unexpected. Retained evidence `.hexdns-airgap-work/frontend-quality-evidence/t0395-d518801c-20933.json` SHA-256 `7bf96953332266cf5ef199554a467a857a175bb2622ac8c5d9031ef80b5f0e30`; exact cleanup and source stability passed. This is same-daemon proof only; clean-target T0398 and independent egress attestation remain open.

## 2026-07-18 — B0013 opt-in Agent certificate-renewal supervision

- Added `services/agent/cmd/hexdns-agent/certificate_renewal.go` and `certificate_renewal_test.go`. `runAgent` now starts a separate opt-in supervisor when `HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true`; it checks the locally stored node certificate immediately and on a bounded interval, calls the existing authenticated CSR renewal endpoint only inside the configured expiry window, keeps check/Manager/validation/storage failures non-fatal, and attempts to restore the prior certificate/CA when metadata persistence fails after replacement.
- Added strict configuration fields `certificateRenewalEnabled`, `certificateRenewalIntervalSeconds` and `certificateRenewalWindowSeconds` with defaults disabled/3600 seconds/30 days. Interval and window are bounded, and the window cannot be shorter than the interval. `cmdCertRenew` and the supervisor share one renewal implementation so manual and scheduled paths use the same validation and state persistence.
- Focused Dockerized Agent tests pass for config defaults/overrides/invalid bounds and supervisor immediate renewal, retry-after-failure and cancellation. The scheduler is intentionally not a production lifecycle completion: mandatory mTLS/signing/expiry, cross-file certificate-plus-CA activation, live new-identity reconnect, retirement/revocation/cleanup, key rotation, custody and CA rollover remain open under B0013/R027.
- This loop is for Agent node-identity certificates only. Application/workload certificate issuance, installation, renewal and revocation remain owned by SecureCommKit/HexShield or the approved site trust plane; DNS-01 carries only temporary TXT proof.
- At exact committed source `6739fa93a1ee7ec8335aa492ffc4e6a2d8be4d07`, the authorized same-daemon ARM64 frontend aggregate `t0395-6739fa93-41270` passed BFF PostgreSQL custody 16/16, BFF/session/OIDC 101/101, SSR/CSP 24+6, builds, zero-error lint, scans, and browser/API/mock contracts 144/144 with zero skipped/flaky/unexpected results. Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-6739fa93-41270.json` with SHA-256 `38af6016fc5fe4b3ea255f85a4238391d020680b1f8ff4097a3c5c0f3d820cf5`; exact cleanup and source stability passed. This does not close clean-target `HDNS-T0398` or independent egress-attestation requirements.

## 2026-07-19 — B0013 Agent certificate ancestor custody hardening

- Commit `1eb9637` adds `validateDirectoryAncestors` to the Agent mTLS certificate lifecycle. Active generation pointers, legacy bundles, direct certificate/CA reads, private-key reads, expiry checks, rotation journals, generation allocation and atomic replacement now reject symlinked or non-directory existing ancestors. Generation creation validates the directory before and after `MkdirAll` so a symlinked replacement race fails closed.
- New regressions in `services/agent/internal/mtls/mtls_test.go` prove active generation lookup and certificate rotation reject a symlinked `certs/` parent without writing through to the real target. Existing bundle round-trip, traversal, symlink-target, recovery and normal direct-path tests remain green.
- `make test-agent`, full `make test` (Manager and Agent), Dockerized `go vet ./...` in `services/agent`, `make fmt-check` and `git diff --check` pass. Evidence is `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-05/AGENT_CERTIFICATE_ANCESTOR_CUSTODY_IMPLEMENTATION.md`.
- This is local Agent node-identity file custody only. It does not make production mTLS mandatory, prove live reconnect/CA rollover or key custody, or rotate workload certificates. SecureCommKit/HexShield or the approved site trust plane remains the application-certificate lifecycle owner; DNS-01 only carries temporary TXT proof. B0013, B0012, B0008, B0018 and T0398 remain open at their recorded scopes; product/release/production/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-19 — Current frontend quality aggregate after Agent custody hardening

- Authorized `make frontend-quality-image` and `make frontend-quality-all` completed at exact source `d164c3677d89d4d455dfb1e3e02e0c8218f8dbfd` as run `t0395-d164c367-92058` on the shared `linux/arm64` Docker daemon. BFF PostgreSQL custody passed `16/16`; build, zero-error lint, artifact/secret scans and browser/API/mock contracts passed `144/144` with zero skipped, flaky or unexpected tests. Manager image is `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`; frontend-quality image is `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`; PostgreSQL image is `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-d164c367-92058.json` with SHA-256 `4827270ac719e42f4fb866d3ca260a71bc5398efb8aee19f186401674cac3a92`; exact cleanup reported zero project/runner containers, networks and volumes and unchanged source. This is same-daemon ARM64 evidence; the clean-target `HDNS-T0398` qualification and independent egress attestation remain blocked/deferred.
- The browser boundary remains server-side BFF token custody with only a hardened session cookie in the browser. Application/workload certificate lifecycle remains SecureCommKit/HexShield or the approved site trust plane; Agent node identity remains a separate lifecycle.

## 2026-07-19 — B0012 Agent staged-configuration custody hardening

- Commits `7882b4e` and `ad234e9` make the Agent renderer reject unsafe desired-state generation identifiers,
  symlinked staged ancestors, path-escaping rendered files and non-regular
  manifest/config targets before writing. Promotion validates the same
  generation boundary, rejects symlinked roots/manifests/staged trees and
  refuses symlinked or non-regular copied entries.
- Promotion failure recovery now removes a partial active tree and restores the
  prior active generation when staged copying fails. This keeps the last active
  configuration available instead of leaving a partially copied tree.
- `ad234e9` additionally builds the candidate in a temporary generation and
  atomically renames it into `active`, so an interruption during copying cannot
  expose a partial active tree; temporary generations are cleaned up after
  success or failure.
- Commit `91beca4` synchronizes every staged regular file and directory before
  promotion, synchronizes the apply-root directory after the active/previous
  swap or restoration, and synchronizes the last-known-good marker. This adds
  durability to the atomic boundary without changing the normal writer.
- Focused renderer/apply/reconcile tests pass, including traversal, symlink,
  non-regular path, synchronization symlink rejection and failed-copy
  restoration cases. `make test-agent`, full `make test`, Dockerized Agent
  `go vet ./...` and `make fmt-check` pass. Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-05/AGENT_STAGED_CONFIGURATION_CUSTODY_IMPLEMENTATION.md`.
- This remains bounded local path custody and activation recovery. It does not
  claim rollback-resistant fencing, effective daemon read-back, service reload
  success, independent outage/restart QA, serving continuity, mandatory
  production mTLS/signing or closure of B0012/B0013.

## 2026-07-19 — Current frontend quality aggregate after staged-state hardening

- Authorized `make frontend-quality-image && make frontend-quality-all` passed
  at source `b0ca6076d2bb94b32d036fc377d6a36a6c624090` as run
  `t0395-b0ca6076-2553` on the shared `linux/arm64` Docker daemon. BFF
  PostgreSQL custody passed 16/16; builds, artifact/secret scans and browser
  contracts passed 144/144 with zero skipped, flaky or unexpected outcomes;
  lint passed with zero errors across 194 files and 16 warnings.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-b0ca6076-2553.json`
  with SHA-256
  `a76e0ede931de00369367dbc40fb57cae0a8aa063bce69ff5e1b7d6b6eed0907`.
  Exact cleanup and source stability passed. This remains same-daemon ARM64
  evidence; clean-target `HDNS-T0398` and independent egress attestation are
  still blocked/deferred. Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_B0CA6076_EVIDENCE.md`.

## 2026-07-19 — Current frontend quality aggregate after atomic Agent activation

- Authorized `make frontend-quality-image && make frontend-quality-all` passed
  at exact source `5ab18a9897e383cf5679504b885c4507869eebac` as run
  `t0395-5ab18a98-13131` on the shared `linux/arm64` Docker daemon. BFF
  PostgreSQL custody passed 16/16; builds, artifact/secret scans and browser
  contracts passed 144/144 with zero skipped, flaky or unexpected outcomes;
  lint passed with zero errors across 194 files and 16 warnings.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-5ab18a98-13131.json`
  with SHA-256
  `33b3a3b96d48c4ba269909bba3dc37cd0f4101dde1da5194b2eda1f98fd035db`.
  Context SHA-256 is
  `911cf1c4f1a67e801c17225e720cbc83538711ea9e554c5c45358b7c05db1f1e`;
  exact cleanup and source stability passed. This remains same-daemon ARM64
  evidence; clean-target `HDNS-T0398` and independent egress attestation are
  still blocked/deferred. Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_5AB18A9_EVIDENCE.md`.

## 2026-07-19 — Current frontend quality aggregate after durable Agent activation

- Authorized `make frontend-quality-image && make frontend-quality-all` passed
  at exact source `483aebadc7693f41d5a5f000b617dd4f65450679` as run
  `t0395-483aebad-27343` on the shared `linux/arm64` Docker daemon. BFF
  PostgreSQL custody passed 16/16; builds, artifact/secret scans and browser
  contracts passed 144/144 with zero skipped, flaky or unexpected outcomes;
  lint passed with zero errors across 194 files and 16 warnings.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-483aebad-27343.json`
  with SHA-256
  `b3e766a373627557c702e23cec08055b90e6d524d2a19b7a96c28379246bf0e5`.
  Exact cleanup and source stability passed. This remains same-daemon ARM64
  evidence; clean-target `HDNS-T0398` and independent egress attestation are
  still blocked/deferred. Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_483AEBA_EVIDENCE.md`.

## 2026-07-19 — B0012/B0013 secure Agent lab runtime smoke

- The first `make lab-agent-secure-smoke` invocation stopped at its documented
  `manager-db` prerequisite because the lab was not running. After the
  supported `make lab-up` setup, the unchanged
  `make lab-agent-secure-smoke` run passed at committed source `31c8b78`.
- The bounded smoke applied fresh Manager migrations, provisioned the
  development-local CA and desired-state signing key, enrolled a node, pinned
  the Manager verification key, exercised signed/expiring desired-state
  retrieval, health-gated promotion/reporting, dead-letter/retry inventory and
  node-authenticated lease renewal. `make lab-down` then removed the lab
  containers and network.
- This is lab evidence only: the fixture uses Agent `authMode=auto` over HTTP
  compatibility, so it does not prove production mTLS, live reconnect, CA/key
  custody or rollover, effective DNS-daemon activation, or workload
  certificate lifecycle. Unbound ran through the repository's amd64 image
  emulation on the ARM64 host. No production, release or GA claim is made.

## 2026-07-19 — B0013 required-mTLS signed-state guard

- Commit `146e87a` makes `RequireMTLS=true` a complete secure-profile guard:
  configuration now fails closed unless `authMode=mtls`, desired-state
  signature verification, and desired-state expiry enforcement are all enabled.
  The existing explicit lab `auto`/HTTP compatibility path is unchanged.
- Focused config coverage proves a valid required-mTLS profile retains the
  signed/expiring policy and that either missing policy is rejected. Dockerized
  `make test-agent`, `make lint`, and full `make test` pass.
- This closes only the configuration omission. It does not prove live mTLS
  handshake/reconnect, key custody or rotation, CA rollover, durable
  anti-replay/fencing, or workload/application certificate lifecycle; those
  remain open under B0013 and SecureCommKit/HexShield respectively.

## 2026-07-19 — Current frontend/BFF aggregate after required-mTLS policy

- Authorized `make frontend-quality-image && make frontend-quality-all` passed
  at exact source `12e70baf21076e80afe46b83ff72b94ef5c3fcef` as run
  `t0395-12e70baf-42140` on the shared `linux/arm64` Docker daemon.
- PostgreSQL BFF custody passed `16/16`; BFF/session/OIDC passed `104/104`;
  builds, artifact/browser-secret scans, and lint passed with zero errors across
  194 files (16 warnings); browser/API/mock contracts passed `144/144` with
  zero skipped, flaky, or unexpected outcomes.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-12e70baf-42140.json`
  with SHA-256
  `2c84543a1bf6a03b9a7eb2052c80f809232775cce46bbd5c99348ec91ea7563c`.
  Exact cleanup and source stability passed. This remains same-daemon ARM64
  evidence; clean-target `HDNS-T0398`, independent egress attestation, and
  production acceptance remain open. Evidence:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_12E70BA_EVIDENCE.md`.

## 2026-07-19 — B0038 principal-boundary evidence refresh

- The current clean checkpoint `90a6684` reran
  `make lab-password-reset-principal-qa` against fresh PostgreSQL. Run
  `b0038-90a66844-1784407150-47442` applied all 41 migrations and passed
  machine denial `403`, original-login continuity `200`, attempted
  replacement-login denial `401`, deliberate human reset `200`, old-password
  denial `401`, replacement login `200`, machine inventory `200`, redacted
  output checks, and exact cleanup. Persisted state was `1|1|1|1`.
- Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-90a66844-1784407150-47442.json`
  with SHA-256
  `072c68cabc8b98c945bfa74d6f4dd6f666b2565a96345a9609f4746a6f25ad60`.
  The Manager, PostgreSQL, and quality image digests and full source SHA are
  recorded in the implementation evidence. This refresh strengthens the
  coding/QA evidence only; independent role UAT, T0398 clean-target
  qualification, and production/release/GA remain open.

## 2026-07-19 — B0012 health-gated rollback service recovery

- Commit `4435c96` closes a bounded Agent serving-state gap: after a health-gated
  activation fails, `rollbackAfterHealthFailure` restores the previous
  filesystem generation and re-runs configured service reload/status actions
  when service reload is enabled. Apply-result and heartbeat evidence now
  retain those recovery actions and report service-recovery failure separately
  from filesystem rollback.
- New Agent tests prove both successful reload of the restored generation and
  fail-closed reporting when the recovery reload fails. Dockerized
  `make test-agent`, formatting and diff hygiene pass.
- This does not prove effective PowerDNS/Unbound/dnsdist reload, serving
  continuity or independent DNS-client observation. The default service
  controller remains no-op, B0012 stays In Progress, T0398 remains deferred/
  Blocked, and product/release/production/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-19 — B0012 runtime-mode preflight detection

- Commit `a423caf` replaces the Agent `runtime_mode` preflight placeholder with
  truthful container/systemd detection. Container markers or environment report
  a detected container; systemd reports pass only when it is PID 1; mismatched
  or unknown supervisors remain warnings and do not claim service activation.
- New focused tests cover container, systemd PID 1, mismatched supervisor and
  unknown-runtime outcomes. Dockerized Go 1.22 preflight tests, formatting and
  diff hygiene pass.
- This is operational preflight evidence only. It does not enable service
  reload, prove DNS daemon health or serving continuity, or close B0012,
  T0398, UAT or production/release/GA qualification.

## 2026-07-19 — B0012 time-synchronization preflight detection

- Commit `13dfa99` replaces the Agent time-sync preflight placeholder with a
  read-only, two-second-bounded probe. The check prefers `timedatectl` and
  falls back to `chronyc`, reports only pass/warn status, and does not expose
  command output or configure the host clock.
- Dockerized `make test-agent`, Go 1.22 formatting, and diff hygiene pass.
- This is operational time-synchronization evidence only. It does not prove a
  trusted time authority, clock accuracy, certificate validity, DNSSEC timing,
  effective service health, or production acceptance. B0012 remains In
  Progress and T0398 remains deferred/Blocked.

## 2026-07-19 — B0012 explicit systemd unit validation

- Commit `17cd878` wires the existing `allowServiceReload` policy into the
  explicit Agent `systemd` controller and replaces its validation no-op with a
  bounded `systemctl show --property=LoadState --value` check for normalized
  PowerDNS, Unbound, and dnsdist units. Disabled/default no-op behavior is
  unchanged, and non-`loaded` units fail closed before activation actions.
- Dockerized `make test-agent`, Go 1.22 formatting, and diff hygiene pass.
- This proves only unit-load preflight and policy wiring. It does not prove
  daemon configuration syntax, effective reload, serving continuity,
  independent DNS observation, rollback fencing, or production systemd
  acceptance. B0012 remains In Progress and T0398 remains deferred/Blocked.

## 2026-07-19 — B0013 HTTPS certificate-renewal policy guard

- Commit `2137378` makes enabled Agent certificate renewal fail closed for
  HTTPS unless `requireMTLS=true` and `authMode=mtls`. This prevents bearer-only
  renewal from bypassing the post-renewal mTLS reconnect verification. HTTP
  renewal remains available only under explicit `allowInsecureHTTP=true` lab
  compatibility.
- New config tests cover rejection of HTTPS bearer renewal and acceptance of the
  required mTLS/signed-expiring profile. Dockerized `make test-agent`, Go 1.22
  formatting, and diff hygiene pass.
- This is configuration evidence only; live issuance, reconnect, CA/key
  custody, revocation, rollover, production enablement, and independent UAT
  remain open. Workload/application certificate rotation remains outside
  HexDNS under SecureCommKit/HexShield or the site trust plane.
## 2026-07-19 — Frontend quality gate current-source rerun

- The previously unavailable authorized gates now run successfully against the current source. `make frontend-quality-image` built the pinned Manager and quality images for the `linux/arm64` target; `make frontend-quality-all` passed fresh-PostgreSQL BFF custody `16/16`, BFF/OIDC `104/104`, client/SSR builds, artifact/browser-secret scans, lint on 194 files with zero errors and 16 warnings, and the exact Playwright API/mock aggregate `144/144` with zero skipped/flaky/unexpected tests.
- Retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-bdbcd3ca-6408.json` with SHA-256 `4a24e4698ed3fd73a39536362be07d8a25f91f5fa2782c07478b6290bb2acb3a`; source stability and run-owned cleanup pass.
- This clears the local fixture preflight for the bounded frontend evidence, but it remains same-daemon ARM64-targeted execution. `HDNS-T0398` still requires an initially empty clean target and independently supplied egress-denial attestation; no production, UAT, release, or workload-certificate rotation claim is made.
- Evidence artifact: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_BDBCD3CA_EVIDENCE.md`.
## 2026-07-19 — B0013 BFF outbound Manager transport reload

- Added a fail-closed BFF outbound Manager transport reload boundary. The CA, client certificate and client key are loaded and TLS-context-validated as one bundle; `SIGHUP` swaps the bundle only after successful validation, while malformed or incomplete replacements retain the previous valid bundle.
- Focused BFF/OIDC/TLS tests pass `108/108`, including replacement success and invalid-replacement retention. Browser bearer custody remains unchanged: Keycloak tokens stay server-side and the browser receives only the hardened session cookie.
- This does not make HexDNS a certificate issuer. SecureCommKit/HexShield/site PKI still owns workload issuance, installation, renewal and revocation. Manager client-CA rollover, complete-chain/revocation policy, trusted time, production custody, multi-replica rolling acceptance and independent UAT remain open.

## 2026-07-19 — B0013 current-source frontend aggregate after transport reload

- Committed `2eaf1aa` with bounded SIGHUP reload for the Manager and browser-facing console server certificate/key pairs. Commit `0ade9b0` extends that boundary to the BFF outbound Manager CA/client certificate/key bundle; workload certificate lifecycle remains owned by SecureCommKit/site PKI.
- The latest `make frontend-quality-image` and `make frontend-quality-all` passed at exact source `51c6e73eae8e7e85d405d35d9c8cd772c067fa26`: PostgreSQL BFF custody 16/16; BFF/session/OIDC/TLS tests 108/108; build and artifact/browser-secret scans pass; lint 196 files, 0 errors/16 warnings; Playwright/API/mock contracts 144/144 with zero skipped/flaky/unexpected; exact cleanup/source stability pass.
- Retained evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-51c6e73e-27538.json`, SHA-256 `7abf3d5214946707ff18ae9e90710e7d350d2b65c5832f00ec573349178e4b9b`; source fingerprint `1152a952c7129da4c4608f574c76f56be0c2868e6320a739a986bf51b4131853`.
- This remains same-daemon local evidence and does not clear `HDNS-T0398` (clean initially-empty ARM64 target plus independent egress attestation), nor does it prove production PKI issuance/renewal/revocation/CA rollover, Manager client-CA rollover, multi-replica continuity, UAT, or GA.

## 2026-07-19 — B0013 bounded transport server-certificate reload

- The trust-plane ownership boundary remains unchanged: SecureCommKit/HexShield or the approved site CA issues, installs, renews, revokes and retires application/workload and transport certificates; HexDNS only serves the configured files and, where ACME is used, publishes scoped DNS-01 proof.
- Manager now validates and retains the last good server certificate/key pair, serves it through a TLS `GetCertificate` callback, and handles repeated `SIGHUP` reload requests. A malformed or incomplete replacement is rejected without replacing the active pair. The browser-facing console/BFF now bounds regular non-symlink certificate/key files, requires owner-only private-key custody, and applies a valid replacement with `setSecureContext` on repeated `SIGHUP`; failed replacement retains the current context.
- The BFF outbound Manager client certificate/key and Manager client-CA bundle remain startup-only. Client-credential rotation and CA rollover still require the documented atomic staging and rolling restart; workload certificate issuance/rotation remains outside HexDNS.
- Focused Manager reloader coverage and console helper coverage pass; `make test-manager` passes. Evidence: `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/TRANSPORT_CERTIFICATE_RELOAD_IMPLEMENTATION.md`.
- This is a bounded source/unit implementation. It does not claim production CA rollover, issuance, revocation, trusted-time, multi-replica restart/rollback, independent UAT, or application certificate rotation.

## 2026-07-19 — Current-source frontend quality and BFF boundary refresh

- At exact source `ddc50bbc0e4c7ce93a1f25abc826815704834ead`, the authorized
  `make frontend-quality-image` and `make frontend-quality-all` gates passed on
  the available `linux/arm64` Docker host. Fresh-PostgreSQL BFF custody passed
  `16/16`; BFF/session/OIDC/TLS tests passed `108/108`; builds and
  browser-secret/artifact scans passed; lint covered 196 files with zero errors
  and 16 warnings; Playwright API/mock contracts passed `144/144` with zero
  skipped, flaky, or unexpected tests.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-ddc50bbc-81202.json`
  with SHA-256
  `0e1f6ba65b8a798a44528022b279f866e24beddf4b4c7eb5da1ac592b08951f8` and
  source fingerprint
  `8e426a063a9a05048ed43c41a2f4018d2422b8c9114ac77b89a92ebca067532e`.
- The run verifies the requested BFF design: API-mode browser requests use an
  opaque same-origin hardened cookie, while Keycloak access/refresh/ID tokens
  remain server-side; mock-only local role state is isolated to mock mode.
- Exact cleanup and source stability passed. This remains same-daemon ARM64
  evidence; `HDNS-T0398` still requires clean-target and independent
  egress-denial attestation. Production workload certificate issuance,
  renewal, revocation, and CA rollover remain outside HexDNS under
  SecureCommKit/HexShield or the approved site PKI.
- Evidence details:
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_DDC50BBC_EVIDENCE.md`.

## 2026-07-19 — Canonical certificate-boundary documentation correction

- Reconciled the canonical TRD, BFF ADR, security/trust-boundary, and release
  checklist statements with the current source. They now distinguish the
  bounded, source-tested `SIGHUP` reloads for the BFF outbound Manager
  CA/client-certificate/key bundle, Manager client-CA trust, Manager server
  certificate, console server pair, and PowerDNS HTTPS bundle from the still
  unqualified production PKI lifecycle.
- The ownership boundary is unchanged: SecureCommKit/HexShield or the approved
  site PKI issues, installs, renews, revokes, and rolls application/workload
  certificates. HexDNS publishes only the scoped DNS-01 proof record when that
  integration is enabled.
- No runtime behavior changed in this documentation-only correction. Current
  source evidence remains the focused reload tests and the exact frontend
  aggregate recorded in the preceding entry; production CA rollover, trusted
  time, complete chain/revocation policy, multi-replica acceptance, and
  `HDNS-T0398` remain open.

## 2026-07-19 — CI security-project boundary correction

- The first full `make ci` attempt passed static validation, Manager/Agent unit
  tests, DNS/workflow/secure-Agent/service-health/HA regression, and scheduler
  QA (`61/61`), then failed at `security-hardening-smoke` because the CI
  project identity remained ambient even though that smoke intentionally fails
  closed on `COMPOSE_PROJECT_NAME`.
- Corrected `scripts/ci/ci.sh` to run the isolated hardening smoke before the
  shared lab exports its Compose identity, then run the remaining redaction,
  audit, compliance, identity, and secret scans against the shared lab after
  regression. The 139-case validator suite passes against the correction.
- The failed CI attempt performed exact project cleanup; the corrected full
  `make ci` rerun then passed, including the isolated hardening smoke,
  shared-lab regression, scheduler QA (`61/61`), redaction/audit/compliance/
  identity/secret scans, and exact cleanup. No security assertion was weakened.

## 2026-07-19 — Certificate-reload evidence reconciliation

- Reconciled the current sprint-09 transport evidence with the validated source.
  Manager server certificates, Manager client-CA trust, the browser-facing
  console/BFF pair, the BFF outbound Manager CA/client bundle, and the Manager
  outbound PowerDNS HTTPS bundle each have bounded fail-closed `SIGHUP` reload
  behavior with last-known-good retention on invalid replacement material.
- The ownership boundary remains unchanged: SecureCommKit/HexShield or the
  approved site PKI issues, installs, renews, revokes, and retires application,
  workload, and transport certificates. HexDNS only publishes scoped DNS-01
  proof records and consumes staged transport material.
- Updated evidence no longer claims that the BFF outbound bundle or Manager
  client-CA trust pool is startup-only. Production issuance, revocation,
  complete-chain/revocation policy, trusted time, overlap/CA rollover,
  multi-replica acceptance, and independent UAT remain open. `make docs-check`
  and whitespace validation pass.

## 2026-07-19 — Current-head CI after evidence reconciliation

- `make ci` passed at committed source `c95292d`. Static documentation,
  tracker, traceability, and validator gates passed (`139/139`); Manager and
  Agent suites, API fixtures, DNS/provider/workflow, secure-Agent,
  service-health, HA, and security scans passed.
- Scheduler QA passed `61/61` across 41 migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-c95292dd-1784443801-29450.json`
  with SHA-256
  `78f6b80d15fcd6676138221c98871cd5da7b0cd8c7df1a42b085d221e7fc902a`.
- CI used project `hexdns_ci_c95292dd_1784443182_25474` and exact cleanup
  removed its labeled resources. UAT was explicitly skipped. The missing
  `docker-sbom` plugin and AMD64-emulated Unbound images on the ARM64 host
  remain known warnings; `HDNS-T0398` still requires clean-target and
  independent egress-denial evidence.

## 2026-07-19 — Browser BFF storage contract hardening

- Expanded `hexdns-console/e2e/specs/bff-browser-session-contract.spec.ts` and
  `hexdns-console/e2e/specs/bff-keycloak-session-security.spec.ts` so the
  browser contract checks all legacy session, access, and refresh bearer keys
  in both `localStorage` and `sessionStorage`. This is a regression guard for
  the requested BFF boundary; production runtime behavior remains unchanged.
- The first aggregate attempt caught only the expected Prettier formatting
  error in these new assertions. After formatting correction, the authorized
  Dockerized `make frontend-quality-image` and `make frontend-quality-all`
  passed on the current source. Run `t0395-d313b5f5-41345` passed PostgreSQL
  BFF custody `16/16`, BFF/OIDC `108/108`, client/SSR build, lint across 196
  files with zero errors and 16 warnings, and `144/144` API/mock browser
  contracts with zero skipped/flaky/unexpected results. Exact cleanup and
  source stability passed.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-d313b5f5-41345.json`
  with SHA-256
  `b7d6e5fd1ca8a17ae76068e25fb35c8c1116a6f67f1f1c3c32a3421b891a52c8`.
  The run is same-daemon `linux/arm64` evidence only; `HDNS-T0398` still
  requires an initially empty clean target and independently issued
  egress-denial attestation. Production PKI issuance, rotation, and CA
  rollover remain external SecureCommKit/HexShield/site-PKI work.

## 2026-07-19 — Browser-token and bootstrap-writer documentation correction

- Corrected `docs/release/GOAL_MODE_CODEBASE_MAP.md`, which still described the
  retired `hexdns.sessionToken` browser bearer and browser `Authorization`
  headers. The current contract now states that API mode uses the opaque
  same-origin BFF cookie, keeps Manager/Keycloak tokens server-side, sends CSRF
  proof for mutations, and permits only mock-mode `hexdns.demoRole` convenience
  state.
- Clarified `deploy/onprem/.env.example` that
  `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true` is a bootstrap-only compatibility switch.
  Operators must set it false and restart Manager before steady-state operation;
  routine publication remains governed/Agent delivery. The Compose fallback is
  already false when the variable is omitted.
- No runtime or database behavior changed. This correction removes stale
  operator guidance without weakening the guarded direct-apply endpoint.

## 2026-07-19 — Current-head frontend aggregate after documentation correction

- Reacquired and approved the pinned PostgreSQL fixture, rebuilt the current
  Manager and frontend-quality images, and reran the authorized
  `make frontend-quality-all` at commit `fad065d`.
- PostgreSQL BFF custody passed `16/16`; BFF/session/OIDC/TLS tests passed
  `108/108`; client/SSR builds, artifact and browser-secret scans, and lint over
  196 files with zero errors and 16 warnings passed; Playwright/API/mock
  contracts passed `144/144` with zero skipped, flaky, or unexpected tests.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-fad065da-50260.json`
  with SHA-256
  `deb34592590d35b962f89ca00890b78ae47730bfa4124d0b83bd772c8b60f25b` and
  source fingerprint
  `73581c7cbd4b351c1184ff44b26b23ab19900f83671b39ea034d1f662720d796`.
  Exact project cleanup and source stability passed.
- This is current-source same-daemon ARM64 evidence. It does not satisfy the
  clean-target/independent egress attestation for `HDNS-T0398`, production PKI
  lifecycle, broad UAT, or release/GA acceptance.

## 2026-07-19 — Opt-in Agent node-identity key rotation

- Commit `c7cc7e8` adds a bounded B0013 correction for Agent identity key reuse. When
  `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true`, renewal generates a
  fresh ECDSA key in memory, submits the matching CSR, and atomically commits
  the new key with the issued certificate. The default remains disabled, so
  existing enrollment and lab compatibility behavior is unchanged.
- Extended the certificate-rotation journal and recovery path to restore the
  previous private key for pointer, bundle, and split-file activation failures.
  The Manager/Agent mTLS reconnect probe and metadata rollback continue to run
  before the new identity is considered usable.
- `make fmt-check`, Dockerized `make test-agent`, and `git diff --check` passed.
  The subsequent Dockerized `make test` also passed for every Manager and Agent
  package.
  Evidence is documented in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_KEY_ROTATION_IMPLEMENTATION.md`.
- This closes only the bounded local key-generation/atomic-recovery gap;
  SecureCommKit/HexShield still owns workload certificates, and B0013 remains
  In Progress for custody, CA rollover, live reconnect, fencing, and independent
  production/UAT evidence.

## 2026-07-19 — On-prem Agent renewal configuration contract

- Added explicit `HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED` and
  `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED` variables to the VM3 Compose
  profile and `.env.example`, both defaulting to `false` until the site-PKI
  endpoint, live mTLS reconnect, CA rollover, and independent acceptance are
  qualified. The key-rotation flag is documented as effective only when
  renewal is enabled.
- The Dockerized Compose validator rendered all 11 supported profiles with
  zero errors. This is an operator contract and does not claim that workload
  certificates are rotated by HexDNS; SecureCommKit/HexShield remains the
  workload certificate owner.

## 2026-07-19 — Renewal-control regression contract

- Commit `5ea4fd6` adds an `OnPremDataPlaneHardeningTests` regression that
  requires both VM3 Agent renewal controls to remain explicit, default-false,
  and documented as dependent (`key rotation` is effective only with renewal).
- The focused on-prem class passes 5/5, the complete validator suite passes
  140/140, documentation/tracker validation passes, and Compose still renders
  all 11 profiles with zero errors.

## 2026-07-19 — B0038 password-reset boundary-order regression

- Commit `d1f6ae3` adds expected-red API-token cases with malformed JSON and an
  unknown target. The route returns a generic `403` with one redacted
  `authz.human_principal_required` audit event in both cases, demonstrating
  that the human-principal guard executes before request decoding and target
  lookup.
- Dockerized `make test-manager`, `make test-security`, `make fmt-check`, and
  `git diff --check` pass. This strengthens the B0038 security regression but
  leaves independent security-administrator UAT, production recovery, and
  clean-target `HDNS-T0398` open.

## 2026-07-19 — Agent renewal/key-rotation dependency guard

- Commit `d55828d` makes the Agent certificate-control contract fail closed:
  `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true` is rejected unless
  `HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true`. This prevents an enabled
  rotation switch from silently having no effect when the renewal loop is off.
- The expected-red configuration case failed before the guard and passes after
  it. Focused configuration tests, Dockerized `make test-agent`, `make
  fmt-check`, `make lint`, and `git diff --check` pass.
- This remains Agent node-identity evidence only. Workload/application
  certificate issuance, installation, renewal and revocation remain external
  SecureCommKit/HexShield/site-PKI scope; live mTLS reconnect, CA rollover,
  custody, fencing and independent UAT remain open under B0013.

## 2026-07-19 — Current-source frontend/BFF aggregate refresh

- The authorized `make frontend-quality-image` and `make frontend-quality-all`
  run passed at source `38c582e14c640fd6b35edd525fbb3a0b64106876` on
  `linux/arm64`: PostgreSQL BFF custody `16/16`, BFF/OIDC/TLS `108/108`,
  builds and artifact/browser-secret scans, lint across 196 files with zero
  errors and 16 warnings, and browser/API/mock contracts `144/144` with zero
  skipped, flaky, or unexpected tests.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-38c582e1-70915.json`
  with SHA-256
  `e4ecff79e97a4217a56a0569cad2f4a5155b69f63839290beb45a755ed033c05` and
  source fingerprint
  `8c177057071bb255080f71277f112177051376fa5de9ca49016ebf3021642a04`.
  Exact run-owned cleanup and source stability passed.
- This refresh strengthens current-source BFF, permission, mock-isolation,
  compliance-truth and source-freshness evidence; it does not clear the
  clean-target/independent-egress `HDNS-T0398` qualification or production,
  UAT and PKI lifecycle gates.

## 2026-07-19 — Current-source Manager/Agent and security gate refresh

- Dockerized `make test` passed all Manager and Agent packages at source
  `38c582e`; `make fmt-check`, `make lint`, and `git diff --check` also passed.
- The initial `make test-security` attempt was partially completed:
  log-redaction passed, and the audit-integrity, compliance, identity and
  secret-scan phases passed when run individually. The isolated
  security-hardening smoke stopped before startup because Docker reported an
  overlapping address pool with the already-running repository `lab` network.
  This was an environment-only gate, not a source or security assertion
  failure; the subsequent project-scoped rerun is recorded below.
- The formal clean-target ARM64 blocker `HDNS-T0398` remains separate.

## 2026-07-19 — Security gate closed after project-network release

- The unchanged current source `38c582e` was rerun with `make test-security`
  after releasing the repository-owned `lab` Compose project using a
  project-scoped, non-volume `make lab-down` teardown. This removed only the
  labeled lab containers/network and preserved named data volumes.
- Log-redaction, security-hardening, audit-integrity, compliance, identity and
  high-confidence secret-scan smokes all passed. A final `make lab-down`
  removed the lab containers and network; unrelated Docker projects remained
  running. The earlier overlapping-address-pool failure is resolved as an
  environment gate, not a source defect.
- This closes the transient security-network blocker only. `HDNS-T0398`
  still requires an initially empty disposable ARM64 target and independently
  supplied egress-denial evidence; production PKI lifecycle, UAT and GA
  remain open.

## 2026-07-19 — Current-source backup and restore-plan smoke refresh

- The supported sequence (`make lab-up`, `make backup-smoke`,
  `make restore-plan-smoke`, then `make lab-down`) passed at source `afbfa62`.
- Backup creation, archive existence and sanitized-content checks, checksum
  verification, and manifest read-back passed. Restore planning included the
  required manifest-verification step, while restore execution returned the
  expected `RESTORE_DISABLED` guard by default. No destructive restore was
  attempted.
- The lab containers and network were removed; the existing named lab volumes
  were retained by `make lab-down`, and no volume deletion was performed.
  Production backup encryption custody, pgBackRest/WAL/PITR, failover and DR
  acceptance remain open.

## 2026-07-19 — Current-source cross-component regression

- The supported sequence (`make lab-up`, `make test-regression`, then
  `make lab-down`) passed at current source `38c582e`. Manager and Agent suites, API fixtures,
  PowerDNS/Unbound/dnsdist data paths, Manager provider read-back, governed
  workflow, secure-Agent delivery, service-health restart/idempotency, and HA
  DNS paths all passed.
- Scheduler QA passed `61/61` across 41 migrations, including timeout,
  in-flight failure recovery, compare-and-set conflicts, durable automatic
  execution, lease recovery and workflow-outbox restart recovery. Retained
  evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1f1a48f9-1784451874-88035.json`
  with SHA-256
  `fcbcaab05ee6ffab2d5697faab7b2c089e84ecc4bf00888ace64b026418112dc`.
- The lab teardown reported zero containers, volumes and networks. The run
  remains same-daemon evidence and does not clear `HDNS-T0398`, production PKI
  lifecycle, independent UAT or release/GA acceptance.

## 2026-07-19 — Current-source bounded workflow UAT

- `make lab-workflow-scheduler-uat` passed at current source `dee21bc` in both
  phases: worker-disabled manual schedule/unschedule/bodyless `run-due`, then
  Manager restart with automatic durable-worker dispatch. Retained evidence is
  `.hexdns-airgap-work/workflow-scheduler-uat-evidence/t0372-dee21bca-1784452370-94665.json`
  with SHA-256
  `3e53e2ca62b335ccea4b31578772ce4ab0bf259ec888730588e53aa4a909893d`.
- `make lab-workflow-actions-uat` passed at the same source with distinct
  requester/API-token and browser-approver roles. It verified approval,
  rejection, scheduling, unscheduling, explicit execution, six audited
  actions, exact PowerDNS RRset/serial read-back, and direct authoritative UDP
  and TCP answers. Retained evidence is
  `.hexdns-airgap-work/workflow-actions-uat-evidence/t0378-dee21bca-1784452509-95032.json`
  with SHA-256
  `b63f54167728bf487606181a40c450c11c7fc5c51150e267ab28ba1ffd864b48`.
- Both isolated UAT runs report zero containers, volumes and networks after
  cleanup; browser workflow mutations carried no Authorization header and no
  localStorage token material. These are bounded workflow UAT results, not
  broad independent UAT, fleet convergence, production PKI lifecycle,
  clean-target `HDNS-T0398`, or GA evidence.

## 2026-07-19 — Current-source zone change-set/provider-fence QA

- `make lab-zone-change-set-qa` passed at current source `dee21bc` against a
  fresh PostgreSQL project. Migrations 031 through 037 were populated and the
  legacy-033 repair path was exercised.
- The harness passed one-winner/one-stale change-set concurrency, provider-fence
  ambiguity quarantine, exact-success read-only replay, exact-read-back
  single-winner reconciliation release, monotonic node-bound delivery fences
  with stale-commit rejection, stale metadata preconditions, append-only
  change/provider/reconciliation ledgers, redacted audit, and zero-resource
  cleanup.
- This strengthens B0010/B0011 Manager/PostgreSQL and signed-delivery-foundation
  evidence only. Agent publication, PowerDNS-enforced renewable writer fencing,
  independent observation, forward recovery, database failover, and production
  UAT remain open.

## 2026-07-19 — Current-source identity and security QA refresh

- `make lab-manager-action-reauth-qa` passed at source `ba720af` against fresh
  PostgreSQL: stale protected mutations failed closed, fresh local-human
  reauthentication succeeded, audits remained bounded/redacted, and exact
  cleanup passed. Evidence SHA-256:
  `8de83fa2499ef0dae319aeb7dba37457c2b7a40ca00b45793e7759840eb0e15b`.
- `make lab-oidc-binding-administration-qa` passed machine-denial and
  human-only OIDC binding create/revoke with exact state `1|1|2|2`, mTLS and
  redacted audit checks. Evidence SHA-256:
  `f588c6d0f46fedeaabf59fd79f8dcb90656ffb578890fe16a7326efcf9e9a707`.
- `make lab-password-reset-principal-qa` passed machine denial, human reset,
  old-session revocation, replacement login, redacted audit and exact state
  `1|1|1|1`. Evidence SHA-256:
  `d88516b2db699fc08ba2e0410cdfaadcd20295bbd5c580b8429586082bac486a`.
- All three runs applied 41 migrations and removed their isolated containers,
  volumes and networks. These close only bounded identity/security QA scopes;
  provider MFA, production identity HA/trusted time, recovery ceremony, broad
  UAT, clean-target `HDNS-T0398`, and GA remain open.

## 2026-07-19 — Current-source lab E2E smoke refresh

- `make lab-e2e-smoke` passed at source `5892782`: real Manager critical E2E
  passed `11/11`, role visibility passed `7/7`, and the mock aggregate passed
  `21/22` with the documented intentional version-parity skip.
- The script stopped its lab containers and network, but `make lab-down`
  intentionally retained the existing named volumes
  `lab_manager-db-data`, `lab_pdns-db-data`, `lab_pdns-ha-primary-db-data`, and
  `lab_pdns-ha-secondary-db-data`. No volume deletion was performed. This is
  current-lab non-regression evidence only; it is not fresh-volume independent
  authorization, custom-role/live-object security, clean-target `HDNS-T0398`,
  broad UAT, or production acceptance evidence.

## 2026-07-19 — Current-source strict frontend contract refresh

- `make lab-e2e-full-contract` passed at source `cddf690`: encrypted shared
  PostgreSQL BFF custody passed `16/16`, and the Dockerized browser/API/mock
  contract passed `144/144` with zero failures, skips, or unexpected results.
- Version parity passed for `0.22.0-rc3` with the enrolled Agent label
  `frontend-agent-cddf6906-t0395-cddf6906-15172`; the source fingerprint was
  `8c177057071bb255080f71277f112177051376fa5de9ca49016ebf3021642a04` and
  the frontend contract image digest was
  `sha256:a71bce36cbf27010e3718ae7aba1aefa3534f2789b750d2c019c55c54562288b`.
- Containers, networks, and nested quality resources were removed. The four
  existing named `lab_*` volumes remain because `make lab-down` does not delete
  volumes; no destructive volume cleanup was performed. This is current-lab
  same-daemon evidence, not clean-target `HDNS-T0398`, independent egress,
  production identity/PKI lifecycle, broad role UAT, or GA evidence.

## 2026-07-19 — Current-source secure-Agent smoke refresh

- The first `make lab-agent-secure-smoke` invocation correctly failed closed on
  its documented `manager-db` precondition. The supported three-step sequence
  (`make lab-up`, then `make lab-agent-secure-smoke`, then `make lab-down`)
  passed at source `cddf690`.
- The smoke proved Agent enrollment, pinned signed desired-state verification,
  sanitized dead-letter inventory/retry, node-authenticated lease renewal,
  desired-config verification, and health-gated promotion/reporting. The lab
  uses HTTP bearer authentication; it does not prove live mTLS reconnect,
  production certificate issuance/renewal/revocation, PowerDNS writer fencing,
  independent DNS observation, clean-target `HDNS-T0398`, or GA readiness.
- `lab-down` removed the lab containers and network but retained the named lab
  volumes by design; no destructive volume deletion was performed.

## 2026-07-19 — Current-source live OIDC/BFF custody refresh

- The first `make live-oidc-smoke` invocation failed closed because its exact
  pinned ARM64 Keycloak image was absent. The official digest
  `quay.io/keycloak/keycloak@sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0`
  was acquired explicitly; no floating tag or substitute image was used.
- The rerun passed at source `9ce3a4c` as
  `b0008-live-oidc-9ce3a4c2-20115`. Evidence is retained at
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-9ce3a4c2-20115.json`
  with SHA-256
  `9d42e02ccf6ac56b7de373b5dad67003b601a211ce5830ce739237d09ba36dd2`.
- Keycloak confidential authorization-code/PKCE, discovery/JWKS, assurance,
  refresh rotation, stale step-up denial with deliberate retry, and refresh
  revocation passed. Manager authorization used CA-validated mTLS; PostgreSQL
  session rows were encrypted and runtime relation access was denied. Browser
  bearer headers, localStorage and sessionStorage were all zero; the
  `__Host-hexdns_session` cookie was HttpOnly, Secure, SameSite=Strict and
  short-lived (maximum observed bound 121 seconds).
- Exact owned container, volume, network and runtime-image cleanup passed.
  This closes the live lab BFF/OIDC custody boundary only; production PKI
  issuance/renewal/revocation/CA rollover, trusted time, multi-replica
  acceptance, workload certificate lifecycle, independent broad UAT, and GA
  remain open.

## 2026-07-19 — Current-head live OIDC/BFF custody refresh

- `make live-oidc-smoke` passed at source
  `b59f9979ab3b830e86afae2098f987bbf77a8e28` as
  `b0008-live-oidc-b59f9979-88881`. Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-b59f9979-88881.json`
  with SHA-256
  `8c4a8bceda3a6fba3f38e79ce5cc111c42bd9bdb1ab140bc0f0ab7bd658ff25e`.
- The isolated Keycloak 26.7.0 run passed confidential authorization-code/PKCE,
  discovery/JWKS, authentication assurance, refresh rotation, stale action
  denial without Manager forwarding, same-identity step-up and deliberate
  retry, Manager authorization over required mTLS, encrypted PostgreSQL
  session custody, logout/revocation, and retained-refresh rejection.
  Browser bearer headers, localStorage and sessionStorage were zero; the
  `__Host-hexdns_session` cookie was HttpOnly, Secure, SameSite=Strict and
  short-lived. Exact cleanup passed.
- This strengthens the current BFF boundary evidence but does not close
  production secret/certificate lifecycle, provider MFA ceremony,
  multi-replica/failover/clock-skew acceptance, independent broad UAT,
  `HDNS-T0398`, or release/GA acceptance.

## 2026-07-19 — Current-source record-publication QA refresh

- `make lab-record-publication-qa` passed at source `6478314` against a fresh
  PostgreSQL/Manager project. Positive create, edit, disable and API read-back,
  malformed input, unauthenticated/forbidden no-mutation, duplicate conflict,
  pre-commit timeout with zero retry, redacted audits, 41 migrations and exact
  cleanup all passed.
- Retained evidence is
  `.hexdns-airgap-work/record-publication-qa-evidence/t0381-6478314-1784453501-4010.json`
  with SHA-256
  `b3c63280bfb3590f1b353ecb8f5599fa34b0d4e01619cdec9e4e1882f57f5b2a`.
  The harness uses a process-local mock provider; it does not prove DNS
  publication, Agent convergence, independent observation, production PKI,
  clean-target `HDNS-T0398`, or GA readiness.

## 2026-07-19 — Current-source API-token credential policy QA refresh

- `make lab-api-token-credential-policy-qa` passed at source `cfeeba5` in an
  isolated fresh-PostgreSQL Manager project. Machine-credential denial and
  human-only API-token administration boundaries passed with exact state
  `4|2|4|7`, 41 migrations, redacted audit checks, and zero labeled resources
  after cleanup.
- Retained evidence is
  `.hexdns-airgap-work/api-token-credential-policy-qa-evidence/b0036-cfeeba57-1784453668-6506.json`
  with SHA-256
  `5b86316c47816deaf88625494d040b2200253504ccff9d8f91024aed478da720`.
  Provider MFA, independent role UAT, production identity HA, clean-target
  `HDNS-T0398`, and release/GA acceptance remain open.

## 2026-07-20 — Current-source workflow decision and scheduling QA refresh

- `make lab-workflow-decision-qa` passed at current source `cb15fbc` against a
  fresh PostgreSQL/Manager project. Optional-body and note persistence,
  strict input/body-size rejection, authentication/RBAC/requester separation,
  durable conflict reservation, and pre-commit cancellation passed: 4 positive
  cases, 26 input/auth negatives, 3 conflict responses across 5 sequence
  steps, 2 pre-commit timeouts, 12 denied audits, decision/key/audit/event
  counts `6|6|6|6`, and 41 migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-decision-qa-evidence/t0364-cb15fbcf-1784456118-26952.json`
  with SHA-256
  `af31c984379b8065e4778135064ed46d1ea23f4e427bf690d4f1c0f380c634b3`.

- `make lab-workflow-schedule-qa` passed 61/61 scenarios across 41 migrations
  at the same source. The run covered strict schedule/bodyless-body decoding,
  auth/RBAC/idempotency precedence, due-query and truthful conflicts,
  disabled-scheduler/manual execution, PostgreSQL schedule/unschedule and
  execution compare-and-set, authenticated timeout and in-flight failure
  recovery, global execution-key collision, migration backfill, durable
  automatic scheduling, expired-lease recovery, and workflow-outbox startup
  recovery. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-cb15fbcf-1784456174-28626.json`
  with SHA-256
  `830201f5cc1bdb85d3a93bf4334562088b5f89ac52762c223bffa4356282c41c`.

- Both isolated harnesses reported exact zero-container, zero-volume,
  zero-network cleanup. These are bounded Manager/API and process-local mock
  provider checks; they do not claim DNS publication, production scheduler
  operations, PKI/certificate lifecycle, broad role UAT, clean-target
  `HDNS-T0398`, or GA readiness.

## 2026-07-20 — Current-source non-destructive DR drill

- `make lab-dr-drill` passed at source `cb15fbc`: the lab started, backup
  archive creation/checksum/manifest verification passed, and restore-plan
  verification completed with restore execution guarded. No destructive
  restore was attempted.
- `make lab-down` removed the lab containers and network without deleting the
  existing named lab volumes. The run emitted the known AMD64 Unbound image
  emulation warning on the ARM64 host. Production encrypted backup custody,
  pgBackRest/WAL/PITR, failover, destructive restore, independent DR and GA
  acceptance remain open.

## 2026-07-20 — Current-source zone change-set/provider-fence QA refresh

- `make lab-zone-change-set-qa` passed at source `2d69a2d` against a fresh
  PostgreSQL container. Migrations 031 through 037 and the legacy-033 repair
  path passed one-winner/one-stale change-set concurrency, provider-fence
  ambiguity quarantine, exact-success read-only replay, exact-read-back
  single-winner reconciliation release, monotonic node-bound delivery fences
  with stale-commit rejection, stale metadata preconditions, append-only
  change/provider/reconciliation ledgers, redacted audit, and exact
  zero-resource cleanup.
- The current incremental source fingerprint was
  `8c177057071bb255080f71277f112177051376fa5de9ca49016ebf3021642a04`.
  This strengthens Manager/PostgreSQL and signed-delivery-foundation evidence
  only; Agent publication, PowerDNS writer fencing, independent observation,
  forward recovery, database failover, production UAT, `HDNS-T0398`, and GA
  remain open.

## 2026-07-20 — Current-source record-publication QA refresh

- `make lab-record-publication-qa` passed at source `e77630c` against a fresh
  PostgreSQL/Manager project. Positive create, edit, disable, API read-back,
  malformed input, unauthenticated/forbidden no-mutation, duplicate conflict,
  pre-commit timeout with zero mutation retries, redacted audits, 41
  migrations, and exact cleanup passed; final record counts were
  `2|2|4|0|0|0`.
- Retained evidence is
  `.hexdns-airgap-work/record-publication-qa-evidence/t0381-e77630c9-1784457017-39418.json`
  with SHA-256
  `52fbe289959f84ca4476f7590546d0a71a52cfba139ab7ee69410c83f4126b6d`.
  The process-local mock provider means this does not prove DNS publication,
  Agent convergence, independent observation, production PKI, `HDNS-T0398`,
  or GA readiness.

## 2026-07-20 — Current-source privileged-action reauthentication QA refresh

- `make lab-manager-action-reauth-qa` passed at source `5e6901a` against a
  fresh PostgreSQL/Manager project with 41 migrations. The protected-action
  stale/fresh authentication boundary and redacted audit behavior passed, and
  the isolated project removed all labeled containers, volumes, and networks.
- Retained evidence is
  `.hexdns-airgap-work/manager-action-reauth-qa-evidence/b0035-5e6901ac-1784457167-41994.json`
  with SHA-256
  `c316eb78727e3fc36f5c8443524e39ca96038f1ba8e5fba05db5820a22e4ec62`.
  Provider MFA, production trusted time/identity HA, independent role UAT,
  `HDNS-T0398`, and GA acceptance remain open.

## 2026-07-20 — Current-source Docker regression refresh

- The supported `make lab-up`, `make test-regression`, `make lab-down`
  sequence passed at source `70e5e64`. Manager and Agent Go packages, API
  contract fixtures, PowerDNS/Unbound/dnsdist data paths, Manager provider
  read-back, governed workflow, secure-Agent delivery, service-health
  restart/idempotency, HA DNS topology, and scheduler QA all passed.
- The embedded scheduler QA passed `61/61` across 41 migrations. Retained
  evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-70e5e649-1784457622-45403.json`
  with SHA-256
  `92ebe8c8ce27103ea3baeb3d12ee7439ae675bc48247dd22d835f205a91afeef`.
- Lab and HA containers/networks were removed; named lab volumes were retained
  by design. The run emitted the known AMD64 Unbound emulation warning on the
  ARM64 host. This same-daemon regression does not prove production PKI,
  Agent-only writer fencing, independent DNS observation, failover/PITR, broad
  UAT, `HDNS-T0398`, or GA readiness.

## 2026-07-20 — Current-source security gate refresh

- `make test-security` passed at source `0debd19`: log-redaction,
  isolated security-hardening (password policy, session listing, token
  rotation and break-glass defaults), audit-integrity, compliance,
  identity-provider boundary, and high-confidence secret-scan phases all
  passed.
- The final `make lab-down` removed the shared lab containers and network
  without removing unrelated resources. This is current-source lab security
  evidence only; production MFA, identity HA/trusted time, PKI lifecycle,
  independent UAT, `HDNS-T0398`, and GA acceptance remain open.

## 2026-07-20 — Current-source frontend cold-route flake correction

- The first current-source `make lab-e2e-full-contract` run passed 143 tests
  but correctly failed the aggregate on one cold `/secure-dns` page-health
  timeout that passed on retry. This was treated as flaky evidence, not
  promoted as a pass and not hidden by disabling retries.
- `hexdns-console/e2e/utils/ui.ts` now gives the shared page-health assertion a
  45-second cold-render/hydration budget instead of 20 seconds. The route,
  heading, hydration, crash-pattern, mutation, and raw-secret assertions are
  unchanged. The exact validator marker was updated with the same contract.
- After rebuilding the source-bound ARM64 fixtures, the committed-head
  `make frontend-quality-contract` run `t0395-917fe239-72156` passed BFF PostgreSQL
  custody `16/16` and browser/API/mock contracts `144/144` with zero skipped,
  flaky, or unexpected results. Frontend image is
  `sha256:6312a1aee644d35c1785b061f67270776c0bb58bfb93690f798b38520aa150bf`;
  Manager image is
  `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`;
  PostgreSQL image is
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
  Artifact scans, source stability, and exact cleanup passed. Review evidence
  is `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/FRONTEND_PAGE_RENDER_TIMEOUT_CORRECTION.md`.
- At committed code source `917fe239fae357ea60d45f22279080bf055784a1`,
  `make test-security` passed all six security phases. The committed-source
  sequence `make lab-up`, then `make test-regression`, then `make lab-down`
  passed Manager/Agent,
  API, DNS, workflow, secure-Agent, service-health, HA DNS, and scheduler QA
  `61/61` across 41 migrations. Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-917fe239-1784461398-76588.json`
  with SHA-256
  `fb50855412efcc8bda0435c7f99ba04f7244c0adde4d4e43c0a4fc9ad6c05b84`;
  source fingerprint is
  `f85de339d5343bbd8e8192f8aace1e9f887b0e920f5c440c6f26776955456ec7`;
  exact teardown passed.
- The run emitted the known AMD64 Unbound emulation warning on the shared
  ARM64 host. Clean-target `HDNS-T0398`, independent egress attestation,
  production PKI, broad UAT, release, and GA remain open.

## 2026-07-20 — Clean-worktree frontend aggregate refresh

- At source `6f7f88efb964ccf07d328d51034629d74fd46f97`, the authorized
  `make frontend-quality-all` run `t0395-6f7f88ef-82849` passed BFF custody
  `16/16`, BFF/OIDC/TLS `108/108`, client/SSR builds, frontend unit/CSP tests,
  lint across 196 files with zero errors and 16 warnings, artifact/browser
  secret scans, exact cleanup, and browser/API/mock contracts `144/144` with
  zero skipped, flaky, or unexpected results.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-6f7f88ef-82849.json`
  with SHA-256
  `28eba247433fdc03682522cf1a43fd6475ee9263028dea5bd87772ce1fc0f629`;
  source fingerprint is
  `f85de339d5343bbd8e8192f8aace1e9f887b0e920f5c440c6f26776955456ec7` and
  the quality image is
  `sha256:6312a1aee644d35c1785b061f67270776c0bb58bfb93690f798b38520aa150bf`.
- This remains same-daemon ARM64 evidence. The known AMD64 Unbound emulation
  warning and the deferred clean-target `HDNS-T0398`, independent egress,
  production PKI, broad UAT, release, and GA gaps remain unchanged.

## 2026-07-19 — B0013 certificate-renewal rollback key-pair correction

- Commit `6964904` fixes a failure-path defect in Agent node-identity renewal.
  When opt-in private-key rotation was enabled, a failed post-renewal mTLS
  reconnect or state-metadata write previously attempted to restore the old
  certificate and CA without restoring the old private key. The corrected path
  captures the prior key before renewal and restores the complete certificate,
  CA, and matching key through the existing journaled activation boundary.
- `TestRestorePreviousCertificateIdentityRestoresRotatedKey` proves that a
  replacement identity can be installed, the previous identity restored, the
  old fingerprint recovered, and the resulting TLS key pair loaded. Dockerized
  `make test-agent`, `make test-manager`, `make fmt-check`, `make lint`,
  `make test-security`, and `git diff --check` passed at the committed source.
- This is a bounded local rollback correction under `HDNS-B0013`. It does not
  claim production mTLS/reconnect, CA rollover, revocation, key custody,
  multi-replica continuity, independent UAT, or workload/application
  certificate issuance. SecureCommKit/HexShield or the approved site PKI
  remains the application/workload certificate lifecycle owner.

## 2026-07-19 — Current-source B0013 regression refresh

- The supported Docker sequence `make lab-up; make test-regression;
  make lab-down` passed at source `2584836c` after the renewal rollback fix.
  Manager and Agent packages, API fixtures, PowerDNS/Unbound/dnsdist paths,
  governed workflow, secure-Agent, service-health, HA DNS, and scheduler QA
  all passed; scheduler QA was `61/61` across 41 migrations.
- Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-2584836c-1784464901-995.json`
  with SHA-256
  `914c925b2f6ef6f44843b6a6b49b1d71525436df35513e8a75baa60046c55044`.
  Exact lab teardown passed. Known AMD64 Unbound emulation warnings remain on
  the ARM64 host; this does not close clean-target `HDNS-T0398`, production
  PKI, Agent writer fencing, independent observation, failover/PITR, or GA.

## 2026-07-19 — T0443 mock-role storage boundary refresh

- Commit `4d25d55` makes the demo-role browser storage boundary explicit: the
  role provider reads, synchronizes and writes `hexdns.demoRole` only when
  `isMockMode()` is true, while API mode derives the effective role from the
  Manager actor. The login route no longer duplicates the localStorage write.
  This key remains a non-sensitive mock walkthrough convenience; OAuth and
  Manager bearer credentials remain server-side under the BFF session boundary.
- The committed-source Docker sequence `make frontend-quality-image && make
  frontend-quality-all` passed at source
  `4d25d551108767f7bee0febd46833d6c2cb20358` as run
  `t0395-4d25d551-8685`: fresh-PostgreSQL BFF custody `16/16`, BFF/OIDC/TLS
  `108/108`, client/SSR build, lint `196` files with zero errors and `16`
  warnings, scans, exact cleanup, and API/mock browser contracts `144/144`
  with zero skipped/flaky/unexpected results. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-4d25d551-8685.json`
  (SHA-256
  `1f4e74ce2b2a29823e732c77419286b9c7bfd2f242de4330e150ae212cd46cca`);
  source fingerprint is
  `4edfbeec3d3782a41db325b731200755302dabf9edda664d331e9141e38c7088`.
- This refresh is same-daemon ARM64 evidence. Independent QA/UAT, production
  attestation, clean-target `HDNS-T0398`, and release/GA acceptance remain
  open.

## 2026-07-20 — Current-source BFF and frontend quality refresh

- At source `e0e94042438dfb2da1c61cf88759c2ffd1077a1e`, the authorized
  `make frontend-quality-all` run `t0395-e0e94042-26726` passed fresh-PostgreSQL
  BFF custody `16/16`, BFF/OIDC/TLS `108/108`, client/SSR builds, lint with
  zero errors, artifact/browser secret scans, and browser/API/mock contracts
  `144/144` with zero skipped/flaky/unexpected results. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-e0e94042-26726.json`
  (SHA-256
  `ddd0540c57801564f26d7488a8cb5c876abba175041ee0de96cae019ede74af4`),
  source fingerprint
  `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387`, and
  quality image
  `sha256:8671b155f9aca46ffe41a495a63a81f992d51e412c610c4d141db08f6ed15059`.
- At the same source, `make live-oidc-smoke` passed run
  `b0008-live-oidc-e0e94042-27307`: Keycloak 26.7.0 confidential
  authorization-code/PKCE-S256, refresh rotation, same-identity step-up,
  logout/revocation, Manager mTLS, encrypted PostgreSQL custody, zero browser
  bearer headers, zero local/session-storage entries, and a
  `__Host-hexdns_session` cookie with HttpOnly/Secure/SameSite=Strict and a
  maximum observed age of 121 seconds. Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-e0e94042-27307.json`
  (SHA-256
  `01fcba76695c2ca87e019b44ea3582c80937354d695a0f84529a91ab70ddebd`).
- These are same-daemon ARM64 fixture results. The known Unbound emulation,
  clean-target `HDNS-T0398`, independent egress/UAT, production PKI and
  certificate lifecycle, failover, release provenance, and GA gaps remain
  unchanged.

## 2026-07-20 — Current execution and readiness audit

- At commit `5a9eddd79a2e13d0f3a8d062d52b442a27458415`, Docker remained
  available (`29.5.3`, `aarch64`, Compose `v5.1.4`) and the canonical tracker
  still contained 545 rows with 100 Done, 172 Review, 13 In Progress, 251
  Backlog, 8 Deferred, 1 Blocked, and 0 Ready. No task was selected for code
  implementation because the governing execution loop requires a Ready task
  with completed dependencies.
- Current-source `make docs-check`, `make tracker-check`, traceability, and
  all 140 validator tests passed. `make test-uat` was intentionally executed
  without bypassing the repository guard and exited 2 because broad
  Dockerized browser UAT is explicitly unfinished.
- Audit evidence is
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CURRENT_EXECUTION_AUDIT_5A9EDD_EVIDENCE.md`.
  The formal `HDNS-T0398` clean-target ARM64 qualification and the independent
  UAT/production lifecycle gaps remain open.

## 2026-07-20 — Current Docker-first CI refresh

- At source `29b99f97a93baf0bfb3c4ae0b98abc95594303c0`, `make ci` passed the
  documentation/tracker/traceability/validator, OpenAPI/version/Compose,
  Dockerized Manager and Agent, API contract, PowerDNS/Unbound/dnsdist,
  governed workflow, secure-Agent, service-health, HA DNS, scheduler,
  redaction, audit-integrity, compliance, identity, and secret-scan gates.
- Scheduler QA passed `61/61` across 41 migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-29b99f97-1784500249-44725.json`
  with SHA-256
  `5756fc61b5fb4c6d8a70488332b414a58c533e43790f03132d4df0f7c2250c76`.
  The isolated CI project cleaned up to zero labeled containers, volumes, and
  networks.
- CI explicitly skipped broad browser UAT, and the known ARM64 Unbound
  emulation, optional SBOM-plugin absence, 364 Compose hardening baseline
  findings, clean-target `HDNS-T0398`, independent egress/UAT, production
  lifecycle, release, and GA limitations remain unchanged.

## 2026-07-20 — Current broad UAT gate recheck

- At source `54c4c419459e8ad8bf0216c9870c3a529d9398da`, `make test-uat` was
  rerun without bypassing the repository guard and exited `2` with the
  explicit message that broad Dockerized browser UAT remains unfinished.
- The bounded `frontend-quality-contract` path remains the supported exact
  contract; this does not prove independent broad UAT or production
  acceptance. Evidence is
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/UAT_GATE_CURRENT_54C4C41_EVIDENCE.md`.

## 2026-07-20 — Current frontend quality after storage-boundary documentation

- The quality image was rebuilt after the reviewed manifest was updated for the
  mock-only role-storage clarification. `make frontend-quality-image` and
  `make frontend-quality-all` passed at source `d8b7da5ff97876d68a9e074077a5b5752a1ab732`.
- Run `t0395-d8b7da5f-80892` passed PostgreSQL BFF custody `16/16`, BFF/OIDC/TLS
  `108/108`, browser/API/mock `144/144` with zero skipped/flaky/unexpected,
  builds, scans, lint with zero errors, and exact cleanup. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-d8b7da5f-80892.json`
  (SHA-256
  `4ce779230fb331fd0622d2a53677abab6ee065a6bb778cad97ec72ca116fd805`).
- This remains same-daemon ARM64 evidence; broad UAT, clean-target `HDNS-T0398`,
  independent egress, production PKI/identity lifecycle, failover/PITR,
  release provenance, and GA remain open.

## 2026-07-20 — Current frontend quality refresh

- At source `363350375bb229bddfa0f8735e5be4c35510b5e0`, the explicitly
  authorized `make frontend-quality-image` and `make frontend-quality-all`
  passed after explicitly acquiring the declared ARM64 `postgres:16-alpine`
  fixture. The aggregate run `t0395-36335037-55601` passed BFF custody `16/16`,
  BFF/OIDC/TLS `108/108`, builds, lint, scans, and browser/API/mock contracts
  `144/144` with zero skipped, flaky, or unexpected tests.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-36335037-55601.json`
  with SHA-256
  `b8ee25c5b22580708b66a7724dcdb1bb12f7b44af1cfd2a94f74f121bb496c28`.
  Exact isolated cleanup passed. This remains same-daemon ARM64 evidence;
  broad UAT, clean-target `HDNS-T0398`, independent egress, production
  certificate/identity lifecycle, failover, release, and GA remain open.

## 2026-07-20 — Current-source CI refresh

- At source `05148f9d4111e51420cfe0f1052dfb3c5e5ae48f`, `make ci` passed the
  documentation/tracker/traceability/validator, OpenAPI/version/Compose,
  Dockerized Manager and Agent, API contract, PowerDNS/Unbound/dnsdist,
  governed workflow, secure-Agent, service-health, HA DNS, redaction,
  audit-integrity, compliance, identity, and secret-scan gates.
- Scheduler QA passed `61/61` across 41 migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-05148f9d-1784502251-65829.json`
  with SHA-256
  `045ec621dff01ba4aed9a4897163229a3a093ef378b51b3e24ea6a7e9121fa18`.
  Exact isolated cleanup reported zero labeled containers, volumes, and
  networks.
- CI explicitly skipped broad browser UAT. The known linux/amd64 Unbound
  emulation, optional SBOM-plugin absence, 364 Compose hardening baseline
  findings, clean-target `HDNS-T0398`, independent egress/UAT, production
  lifecycle, release, and GA limitations remain unchanged.

## 2026-07-20 — Current execution audit after storage-boundary commit

- At commit `a5c0924bd9e828da394ed30527b532cdedb06cd1`, Docker remains
  available (`29.5.3`, `aarch64`, Compose `v5.1.4`) and the tracker remains at
  545 rows: 100 Done, 172 Review, 13 In Progress, 251 Backlog, 8 Deferred,
  1 Blocked, and 0 Ready.
- Current-source `make docs-check`, `make tracker-check`, traceability, and
  the 140-test validator suite pass. Current-source `make test-uat` exits `2`
  on the explicit broad-UAT guard; no bypass was used.
- No implementation task or tracker status was invented because the Ready set
  is empty. Audit evidence is
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CURRENT_EXECUTION_AUDIT_A5C0924_EVIDENCE.md`.
  Clean-target `HDNS-T0398`, independent UAT, production PKI/identity
  lifecycle, failover/PITR, release provenance, and GA remain open.

## 2026-07-20 — Current Docker-first CI after fixture approval

- The first current-source `make ci` attempt failed closed only at the
  frontend fixture preflight because the Manager image had no local approval
  record. The supported `make frontend-quality-image` path approved the
  PostgreSQL fixture and rebuilt the Manager and quality images; no gate was
  bypassed.
- The second `make ci` at source `a1fbb7c1ddba984fc560f0449e3f7739a204f464`
  passed static governance, validator `140/140`, OpenAPI `191/191`, version
  and Compose checks, Dockerized Manager/Agent tests, DNS data-path,
  workflow, secure-Agent, service-health, HA DNS, scheduler QA `61/61` across
  41 migrations, audit, compliance, identity, secret scan, and exact isolated
  cleanup. Scheduler evidence is retained at
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_A1FBB7C_EVIDENCE.md`.
- Broad browser UAT remained explicitly skipped; ARM64 Unbound emulation,
  unavailable optional SBOM tooling, known Compose hardening findings,
  clean-target `HDNS-T0398`, production lifecycle, release provenance, and GA
  remain open.

## 2026-07-20 — Current frontend quality at 791a209

- The explicitly authorized `make frontend-quality-image` and
  `make frontend-quality-all` run passed at source
  `791a209f843c17307a734415cec3f16374987aac` as
  `t0395-791a209f-12038`. Fresh-PostgreSQL BFF custody passed `16/16`,
  BFF/OIDC/TLS passed `108/108`, client/SSR builds and browser artifact/secret
  scans passed, and lint passed across 196 files with zero errors and 16
  warnings.
- Browser/API/mock contracts passed `144/144` with zero skipped, flaky, or
  unexpected tests. The run retained
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-791a209f-12038.json`
  with SHA-256
  `3d1509c89434a916a2372dbf9e88a864bc5c72a033524f53399391fb43f1ee84`.
  Exact isolated cleanup and source stability passed.
- Evidence is same-daemon `linux/arm64` contract coverage. Broad independent
  UAT, clean-target `HDNS-T0398`, independent egress attestation, production
  identity/PKI lifecycle, failover/PITR, release provenance, and GA remain
  open; no tracker status was changed because the canonical Ready set is
  empty.

## 2026-07-20 — Current live Keycloak BFF smoke at 4e8b875

- `make live-oidc-smoke` passed at the current committed source
  `4e8b875c5c6696cc16d37f76bcee4a2983b5ddcf` as
  `b0008-live-oidc-4e8b875c-16486`.
- The run verified Keycloak 26.7.0 confidential authorization-code/PKCE-S256,
  discovery/JWKS, authentication assurance, refresh rotation, same-identity
  action step-up, logout cleanup, retained-refresh rejection, Manager mTLS,
  encrypted PostgreSQL session custody, and direct Manager relation denial.
- Browser isolation remained exact: zero bearer request headers, zero
  localStorage/sessionStorage token entries, and a `__Host-hexdns_session`
  cookie with HttpOnly, Secure, SameSite=Strict, and maximum observed age of
  121 seconds. Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-4e8b875c-16486.json`
  with SHA-256
  `8235e22e9d4c4ed44be0cebc17fd4ca83ddd7230cd406816fac965094ab919a9`.
- This is bounded same-daemon ARM64 fixture evidence. Production IdP/MFA,
  multi-replica identity continuity, provider outage/key rotation, production
  certificate lifecycle/CA rollover, broad UAT, clean-target `HDNS-T0398`,
  release provenance, and GA remain open.

## 2026-07-20 — Architecture guide current-source re-review at 00daf28

- The existing architecture/developer guide was revalidated against the
  current frontend-quality and live Keycloak BFF evidence without changing
  product code, schema, or tracker status. The addendum is
  `HEXDNS_ARCHITECTURE_GUIDE_CURRENT_00DAF28_EVIDENCE.md`.
- The guide continues to record the requested browser cookie-only/server-side
  token boundary, SecureCommKit/HexShield/site-CA ownership of
  application/workload certificates, HexDNS-only ACME DNS-01 TXT publication,
  and operator-staged transport SIGHUP reloads.
- Broad independent UAT, clean-target `HDNS-T0398`, production PKI/CA
  rollover, multi-replica/failover, independent observed-state, release
  provenance, and GA remain open. No Ready task exists, so no tracker status
  was changed.

## 2026-07-20 — Current Docker-first CI at 1b57e47

- `make ci` passed at source
  `1b57e474b4559b4ddef9d7b165f3f9e6f26c8448`. Static governance, validator
  `140/140`, OpenAPI `191/191`, version/Compose checks, Dockerized Manager and
  Agent tests, API fixtures, PowerDNS/Unbound/dnsdist, governed workflow,
  secure-Agent, service-health, HA DNS, scheduler QA, redaction, audit,
  compliance, identity, and secret scanning all passed.
- Scheduler QA passed `61/61` across 41 migrations. Evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1b57e474-1784507928-28486.json`
  with SHA-256
  `ae25d3f4fbc983771362ede5019ba9bf12d4b0b4e18fb3e55beca8eedabe2496`.
  CI cleanup verified zero labeled containers, volumes, or networks.
- Broad browser UAT remained explicitly skipped. Linux/amd64 Unbound emulation,
  unavailable SBOM tooling, 364 Compose hardening baseline findings,
  clean-target `HDNS-T0398`, independent UAT/egress, production
  PKI/failover, release provenance, and GA remain open.

## 2026-07-20 — Current DNSSEC and secure-DNS smokes at 072efe3

- `make lab-dnssec-smoke` passed with DNSSEC disabled by default, expected
  `DNSSEC_DISABLED` enable denial, unsigned-zone validation
  (`not_signed/provider=powerdns/supported=true`), and no private DNSSEC
  material in responses or metrics.
- `make lab-secure-dns-smoke` passed classic DNS routing and external recursion
  refusal/blocking. DoT and DoH remained planned/disabled, and DoQ reported
  unsupported honestly; secret/private-key redaction checks passed.
- Supported `make lab-down` removed the lab containers and network, and the
  post-teardown project query returned no resources. Production DNSSEC
  signing/key rollover, DoT/DoH/DoQ serving, workload certificate lifecycle,
  independent observation, UAT, `HDNS-T0398`, and GA remain open.

## 2026-07-20 — Current BFF browser-token custody audit at b8cd6e6

- Re-audited the current frontend and BFF source after the requested browser
  architecture update. API mode removes legacy first-party bearer keys,
  strips browser `Authorization`, uses same-origin cookie credentials, and
  derives permissions from the Manager actor contract. The only remaining
  browser-storage key is the non-sensitive mock-only `hexdns.demoRole`.
- BFF secure mode emits a bounded `__Host-hexdns_session` cookie with
  `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, and `Max-Age`; Manager and
  Keycloak credentials remain server-side. No production code change was
  required because the existing focused, browser, and live OIDC evidence
  already proves this boundary.
- Added
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BFF_BROWSER_TOKEN_CUSTODY_CURRENT_B8CD6E6_EVIDENCE.md`.
  Production IdP/MFA, certificate lifecycle/CA rollover, reverse-proxy and
  multi-replica acceptance, clean-target `HDNS-T0398`, broad UAT, and GA remain
  open.

## 2026-07-20 — Current Docker-first CI and frontend quality at b181631

- `make ci` passed at current source `b18163187acd63a77f09bd6854dafa148ac4a62e`.
  The Dockerized Manager/Agent/DNS/workflow/security suite passed, including
  validator `140/140` and scheduler QA `61/61` across 41 migrations. Retained
  scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-b1816318-1784509843-52917.json`
  with SHA-256
  `9062974645667e30feaa772d967e3e34b3b8a828d4df253eb08c8774a5f2623b`.
- Authorized `make frontend-quality-image` and `make frontend-quality-all`
  passed run `t0395-b1816318-59805`: BFF custody `16/16`, lint 196 files
  with zero errors, and browser/API/mock contracts `144/144` with zero
  skipped/flaky/unexpected. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-b1816318-59805.json`
  with SHA-256
  `aa846bcab50440c7d8711698f639ec08d146ea2c8b6952761d67d052465f249f`.
- Both runs are same-daemon ARM64 evidence. Broad UAT, independent egress,
  clean-target `HDNS-T0398`, production PKI/failover, release provenance and
  GA remain open; no tracker status was changed because the Ready set is empty.

## 2026-07-20 — Current B0038 password-reset principal QA at d66982b

- `make lab-password-reset-principal-qa` passed at current source
  `d66982bf8ffd692c489a30c5cfe5cf2d9ecdc3a0` in a fresh PostgreSQL project
  `hexdns_b0038_d66982bf_1784510917_67419`, applying all 41 migrations.
- The machine credential was denied reset (`403`) and could not obtain a
  replacement human session (`401`); the original password remained valid
  after denial (`200`). A fresh human reset succeeded (`200`), invalidated the
  old password and both existing sessions (`401`), and allowed only the
  replacement login (`200`). Machine inventory remained available (`200`),
  persisted state was `1|1|1|1`, sensitive-output checks passed, and exact
  cleanup passed.
- Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-d66982bf-1784510917-67419.json`
  with SHA-256
  `7822f36e43438e5a8c1671bb97c97ebe9c38ceedc10ab14330fa3b6393a51303`.
  This is same-daemon ARM64 evidence only; independent security-administrator
  UAT, production recovery ceremony, clean-target `HDNS-T0398`, and
  release/GA acceptance remain open. The tracker row remains In Progress for
  those acceptance boundaries.

## 2026-07-20 — Current Agent runtime smokes at d66982b

- The first `make lab-agent-secure-smoke` invocation correctly failed closed
  because the documented `make lab-up` precondition was absent. After
  `make lab-up`, the secure-Agent smoke passed enrollment, pinned signed
  desired-state verification, sanitized dead-letter/retry handling,
  node-authenticated lease renewal, health-gated promotion/reporting, and
  exact cleanup.
- `make lab-service-health-smoke` then passed migration-027 upgrade backfill,
  desired-state trust-key pinning, enrollment, Manager restart with an active
  claim, retained-delivery idempotency, and fail-closed unissued/mismatched
  reports. The chained `make lab-down` removed the lab containers and network.
- The run is documented in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_RUNTIME_CURRENT_D66982B_EVIDENCE.md`.
  It is same-daemon ARM64 evidence only; production mTLS/CA rollover,
  workload certificate lifecycle, PowerDNS writer fencing, independent DNS
  observation, failover, clean-target `HDNS-T0398`, independent UAT, release,
  and GA remain open.

## 2026-07-20 — Current frontend/Manager role-parity smoke at d66982b

- `make lab-e2e-smoke` passed real Manager API critical E2E `11/11`, mock
  role-visibility `7/7`, and the mock suite `21/22` with one intentional
  version-parity skip.
- The real API cases covered login/session, DNS persistence, workflow, fleet,
  backup/DR, no-secret exposure, and record-persistence boundaries. Mock cases
  covered role visibility, mock isolation, source/freshness labels, restricted
  actions, and version labels.
- The harness cleaned its lab containers and network. Its documented
  `make lab-down` behavior retains pre-existing named lab database volumes;
  no volume deletion was performed.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_ROLE_PARITY_E2E_CURRENT_D66982B_EVIDENCE.md`.
  This is not independent live custom-role authorization, broad UAT,
  clean-target `HDNS-T0398`, production, release, or GA evidence.

## 2026-07-20 — Current live Keycloak BFF custody at 2276752

- `make live-oidc-smoke` passed run `b0008-live-oidc-2276752c-78389` against
  Keycloak `26.7.0`: confidential authorization-code/PKCE, discovery/JWKS,
  authentication assurance, refresh rotation, same-identity action step-up,
  logout/revocation, Manager mTLS, encrypted PostgreSQL session custody, and
  least-privilege Manager relation denial all passed.
- Browser evidence showed zero bearer request headers, zero localStorage
  entries, zero sessionStorage entries, and only a
  `__Host-hexdns_session` cookie with `HttpOnly`, `Secure`, `SameSite=Strict`,
  and maximum observed age 121 seconds.
- Retained evidence is
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-2276752c-78389.json`
  with SHA-256
  `88c50e1d9f5dfddcd62de86016b13855e842fb67e97b0404e6ddb599cd012fa9`.
  Same-daemon ARM64 fixture evidence only; production identity HA/failover,
  external MFA, client-secret/certificate lifecycle, CA rollover, trusted
  time, independent UAT, clean-target `HDNS-T0398`, release, and GA remain
  open.

## 2026-07-20 — Current zone change-set/provider-fence QA at 2494f19

- `make lab-zone-change-set-qa` passed against fresh PostgreSQL. Migrations
  `031` through `037` populated successfully, including the legacy-033 repair
  path.
- QA passed one-winner/one-stale change-set concurrency, provider-fence
  ambiguity quarantine, exact-success read-only replay, exact-readback
  single-winner reconciliation release, monotonic node-bound delivery fences
  with stale-commit rejection, stale metadata precondition rejection,
  append-only change/provider/reconciliation ledgers, redacted audit, and
  zero-resource cleanup.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ZONE_CHANGE_SET_QA_CURRENT_2494F19_EVIDENCE.md`.
  This remains Manager/PostgreSQL and signed-delivery-foundation evidence;
  Agent-only PowerDNS writing, independent DNS observation, forward recovery,
  failover/PITR, production UAT, clean-target `HDNS-T0398`, release, and GA
  remain open.

## 2026-07-20 — Current Docker-first CI at de5d60e

- `make ci` passed at current HEAD `de5d60e4369466386d0f0d6552d8178602b40f2b`:
  documentation/tracker/traceability, validator `140/140`, OpenAPI `191/191`,
  version/Compose, Manager and Agent suites, API fixtures, PowerDNS/Unbound/
  dnsdist, governed workflow, secure-Agent, service-health, HA DNS, scheduler
  QA `61/61` across 41 migrations, log redaction, audit integrity, compliance,
  identity and secret scan.
- Scheduler evidence is retained at
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-de5d60e4-1784513456-90617.json`
  with SHA-256
  `7fae9ae51c27958678265644c4bdc955feef1a04a20044a324e295bb8cc57bac` and
  zero labeled containers, volumes, or networks after cleanup.
- Broad browser UAT was explicitly skipped by the repository gate. The known
  linux/amd64 Unbound emulation warning and unavailable optional Docker SBOM
  plugin remain limitations; clean-target `HDNS-T0398`, independent egress/
  UAT, production PKI/failover, release provenance, and GA remain open.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_DE5D60E_EVIDENCE.md`.

## 2026-07-20 — Current broad UAT gate at ae765a8

- `make test-uat` was run at current HEAD `ae765a89c6a9ea4b1390b39bb8fee19d3e675246`.
  It returned the repository's explicit exit code `2` and message that broad
  Dockerized browser UAT remains unfinished; the frontend-quality contract is
  the bounded substitute.
- No bypass, test weakening, production-code change, or tracker status change
  occurred. Broad independent UAT remains required before release or GA,
  separate from clean-target `HDNS-T0398`, production PKI/identity lifecycle,
  failover/PITR, release provenance, and GA gates.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/UAT_GATE_CURRENT_AE765A8_EVIDENCE.md`.

## 2026-07-20 — Current compliance walkthrough boundary at 7e43d48

- The committed B0016/T0445 frontend correction labels mock Security &
  Compliance data `Walkthrough · Unverified`, states that the fixed training
  fixture is not compliance evidence, and hides report/anchor actions outside
  API mode. API mode continues to render Manager-returned fields and uses the
  existing backend permission boundary.
- The authorized `make frontend-quality-image && make frontend-quality-all`
  run passed at source `7e43d48fd0537429e17c84cf592d1707059deab0`: BFF
  custody `16/16`, BFF/OIDC/TLS `108/108`, builds/scans, lint across 196 files
  with zero errors and 16 warnings, and browser/API/mock contracts `145/145`
  with zero skipped, flaky, or unexpected results. Exact evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-7e43d48f-46609.json`
  (SHA-256
  `f1900cb54b7774c17826658ab8706e0807e97f769a80d34fb2dc6d8af1ed9047`);
  source fingerprint is
  `dc7187bc24d32cd0229e6216c6bd7182baa0c823150dc0b813f21e3df9ee262a`.
- This is same-daemon linux/arm64 current-source evidence only. B0016 and
  T0445 remain In Progress; independent QA/UAT, canonical live per-value
  freshness, production compliance retention/anchoring, clean-target
  `HDNS-T0398`, production PKI/failover, release provenance, and GA remain
  open. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/COMPLIANCE_WALKTHROUGH_BOUNDARY_CURRENT_7E43D48.md`.

## 2026-07-20 — Current repository-wide CI at 39b6c11

- `make ci` passed at committed source
  `39b6c110f9427a3013226607075d13f456e273b7`: docs/tracker/traceability,
  validator `140/140`, OpenAPI `191/191`, version/Compose, Manager and Agent
  suites, API fixtures, PowerDNS/Unbound/dnsdist, governed workflow,
  secure-Agent, service-health, HA DNS, scheduler QA `61/61` across 41
  migrations, log-redaction, audit-integrity, compliance, identity and secret
  scan all passed.
- Scheduler evidence is retained at
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-39b6c110-1784534667-53025.json`
  with SHA-256
  `4d5a38e981fba2a7dda4293eb6cfb4e58f51c6f8b2235f88560e805940518b80`;
  isolated CI teardown reported zero labeled containers, volumes or networks.
- Broad browser UAT was explicitly skipped by the repository guard. The known
  linux/amd64 Unbound emulation warning and unavailable optional Docker SBOM
  plugin remain limitations; clean-target `HDNS-T0398`, independent egress/
  UAT, production PKI/identity and failover/PITR, release provenance, and GA
  remain open. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_39B6C11_EVIDENCE.md`.

## 2026-07-20 — Current lab frontend full contract at 4a1dc01

- `make lab-e2e-full-contract` passed against committed source
  `4a1dc011a0dde25546ca1f03f851edf5ea7104a9`. The isolated run started a fresh
  Manager database/API under project `hexdns_frontend_4a1dc011_t0395-4a1dc011-62227`
  and completed exact teardown.
- PostgreSQL BFF custody passed `16/16`; browser/API/mock contracts passed
  `145/145` with zero skipped, flaky, or unexpected tests. Compliance API and
  mock-walkthrough boundary cases passed, including the `Walkthrough · Unverified`
  label and hidden evidence actions outside API mode.
- Browser artifact scanning, source stability, frontend contract image, and
  version parity passed with source fingerprint
  `dc7187bc24d32cd0229e6216c6bd7182baa0c823150dc0b813f21e3df9ee262a`.
- This is bounded same-daemon ARM64 lab evidence only. The known linux/amd64
  Unbound emulation warning remains; independent broad role UAT, clean-target
  `HDNS-T0398`, production identity/PKI lifecycle, and GA remain open. Evidence is
  recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/FRONTEND_LAB_E2E_FULL_CONTRACT_CURRENT_4A1DC01_EVIDENCE.md`.

## 2026-07-20 — Current repository-wide CI at 7745258

- `make ci` passed against committed source `7745258ec7497e2ab4d67b1c013e66c3befeb5df`
  in isolated project `hexdns_ci_7745258e_1784536234_64747`: validator
  `140/140`, OpenAPI `191/191`, Compose `11/11`, Manager and Agent suites,
  API/DNS/workflow/secure-Agent/service-health/HA smokes, scheduler QA `61/61`
  across 41 migrations, log-redaction, audit-integrity, compliance, identity,
  and secret scan all passed.
- Scheduler evidence is retained at
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-7745258e-1784537024-68803.json`
  with SHA-256
  `95f2e1c7aec50515ab3f43ca505dda2b74fc66568d7e425431122c3d294f0502`; exact
  CI teardown reported zero labeled containers, volumes, or networks.
- Broad browser UAT was explicitly skipped by the repository guard. The known
  linux/amd64 Unbound emulation and unavailable optional Docker SBOM plugin
  warnings remain; clean-target `HDNS-T0398`, independent egress/UAT,
  production PKI/identity and failover/PITR, release provenance, and GA remain
  open. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_7745258_EVIDENCE.md`.

## 2026-07-20 — Secure DNS certificate fixture boundary at fc151d3

- The mock Secure DNS page now labels certificate metadata `Walkthrough ·
  Unverified`, changes the issuer to `Site PKI fixture (unverified)`, and
  states `fixture, not bound`. The notice explicitly assigns application and
  secure-DNS certificate issuance, installation, renewal, and revocation to
  site PKI/SecureCommKit/HexShield; HexDNS only publishes temporary
  `_acme-challenge` TXT proof for authorized DNS-01 automation.
- Focused ESLint passed; the mock compliance contract passed `2/2` and the API
  backup/Secure DNS permission contract passed `5/5`. This correction changes
  only walkthrough truthfulness; it does not claim live certificate rotation or
  listener binding. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/SECURE_DNS_CERTIFICATE_FIXTURE_BOUNDARY_FC151D3_EVIDENCE.md`.

## 2026-07-20 — Current Dockerized frontend quality at 1dc7e26

- The explicitly authorized `make frontend-quality-image` and
  `make frontend-quality-all` passed at committed source
  `1dc7e265ca11a668601834511114b9ac1af4dd9a` as run
  `t0395-1dc7e265-80728`. The run first acquired and approved the exact
  `linux/arm64` PostgreSQL fixture (`sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`),
  then rebuilt the current Manager and frontend quality images without source
  changes. PostgreSQL BFF custody passed `16/16`; BFF/OIDC/TLS passed
  `108/108`; client/SSR builds, lint across 196 files with zero errors and 16
  warnings, artifact/browser-secret scans, and API/mock browser contracts
  `146/146` with zero skipped/flaky/unexpected all passed.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-1dc7e265-80728.json`
  with SHA-256
  `658b2d240da2365ed20e7d25b8ea20eb9d25c5c8db266bb28905c8560f9e3f42`;
  exact project cleanup and source stability passed. The new mock Secure DNS
  certificate-boundary regression is included in the 146 contracts.
- This remains same-daemon ARM64 evidence only. Clean-target `HDNS-T0398`,
  independent egress attestation, broad role UAT, production identity/PKI and
  certificate lifecycle, failover/PITR, release provenance, and GA remain open.
  Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/FRONTEND_QUALITY_CURRENT_1DC7E26_EVIDENCE.md`.

## 2026-07-20 — Current repository-wide CI at ccc3de2

- `make ci` passed against committed source `ccc3de29` in isolated project
  `hexdns_ci_ccc3de29_1784539148_83230`: docs/tracker/traceability,
  validator `140/140`, OpenAPI `191/191`, version consistency `13/13`,
  Compose `11/11`, security-hardening, Dockerized Manager and Agent suites,
  API fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure-Agent,
  service-health, HA DNS, scheduler QA `61/61` across 41 migrations,
  log-redaction, audit-integrity, compliance, identity, and secret scan all
  passed.
- Scheduler evidence is retained at
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-ccc3de29-1784539724-87135.json`
  with SHA-256
  `a0651ae883526c1219108358740400dd3845ca7759af32999d40ded0f3e0a183`.
  Exact CI teardown reported zero labeled containers, volumes, or networks.
- Broad browser UAT was intentionally skipped by the CI guard. The known
  linux/amd64 Unbound emulation warning, 364 non-strict Compose hardening
  findings, and unavailable optional Docker SBOM plugin remain limitations;
  clean-target `HDNS-T0398`, independent egress/UAT, production identity/PKI
  and certificate lifecycle, failover/PITR, release provenance, and GA remain
  open. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_CCC3DE2_EVIDENCE.md`.

## 2026-07-20 — Independent ACME DNS-01 observation and current gates at 39a86a6

- Commit `39a86a6d0c2b137cabbde163fce54f439e2d6530` adds an optional explicit
  authoritative DNS-01 TXT probe. Provider `ExportZone` exact owner/type/value
  evidence remains mandatory; when
  `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER` is configured, the independent
  `dnsprobe` query must also pass. Focused Manager tests verify fail-closed
  behavior, endpoint/query wiring, and redacted diagnostics. This is an
  observation gate, not workload certificate issuance or rotation.
- Dockerized `make test-manager`, `make fmt-check`, `make docs-check`, and
  `make tracker-check` passed at the committed source.
- The authorized frontend gates passed in project
  `hexdns_frontend_39a86a6d_t0395-39a86a6d-5133`: BFF PostgreSQL custody
  `16/16`, BFF/OIDC/TLS `108/108`, browser/API/mock contracts `146/146` with
  zero skipped/flaky/unexpected tests, builds/scans, lint (196 files, zero
  errors and 16 warnings), source stability, and exact cleanup. Retained
  evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-39a86a6d-5133.json`
  (SHA-256 `cd6bccd35d93bcedf06c0d67471d3ebfc07b34fbff39125a0d0ce9e647d01a76`).
- `make ci` passed in isolated project
  `hexdns_ci_39a86a6d_1784542509_5696`, including scheduler QA `61/61` across
  41 migrations and exact zero-resource teardown. Retained scheduler evidence
  is `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-39a86a6d-1784543097-9675.json`
  (SHA-256 `aa7a520eb13f6daea5966f89917d94760c9573c11e7fe77b17cfee336fc61875`).
- UAT was intentionally skipped by the CI guard. Same-daemon ARM64 evidence,
  linux/amd64 Unbound emulation, 364 non-strict Compose hardening findings,
  unavailable optional Docker SBOM support, clean-target `HDNS-T0398`,
  independent egress/role UAT, production PKI/certificate lifecycle,
  failover/PITR, release provenance, and GA remain open. SecureCommKit/HexShield
  runtime issuance or rotation was not exercised; B0018 remains In Progress.

## 2026-07-20 — Current zone-change and record-publication QA at 489abdd

- `GO_IMAGE=1699c10032ca make lab-zone-change-set-qa` passed at committed source
  `489abddd4ea04fc118768c3afdb3c9dcff82aee4` against a fresh PostgreSQL
  container. Migrations `031` through `037` and legacy migration-033 repair
  passed generation/hash concurrency, provider-fence ambiguity quarantine,
  exact-success replay, exact-readback reconciliation, node-bound delivery
  fences, stale metadata rejection, append-only ledgers, redacted audit, and
  zero-resource cleanup. The repository-approved PostgreSQL fixture was
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- `make lab-record-publication-qa` passed in isolated project
  `hexdns_t0381_489abddd_1784544065_20832`: positive create/edit/disable/read-
  back `4`, malformed `1`, auth/forbidden no-mutation `2`, duplicate conflict
  `1`, live pre-commit timeout with zero mutation retries `1`, 41 migrations,
  records `2|2|4|0|0|0`, redacted audits, and exact cleanup. Retained evidence
  is `.hexdns-airgap-work/record-publication-qa-evidence/t0381-489abddd-1784544065-20832.json`
  (SHA-256 `aa5d8d371d24a313821e1adca9a8eb1b221d4746d2880a5f60faa77ee8df7297`).
- These are current Manager/PostgreSQL and bounded fixture-provider results.
  They do not close B0010/B0011's Agent-only PowerDNS writer cutover, renewable
  PowerDNS fencing, independent DNS observation, forward recovery, failover/PITR,
  production PKI, broad UAT, `HDNS-T0398`, release, or GA requirements.

## 2026-07-20 — Agent PowerDNS management boundary at 8e7de01

- Commit `8e7de01d9a57baebd26f1a9006335cfd8ad9858c` makes the Agent-rendered
  PowerDNS management boundary explicit: `webserver-address=127.0.0.1` and
  `webserver-allow-from=127.0.0.1/32`. The authoritative DNS listener remains
  separately configurable; this is not a DNS listener bind change.
- `make test-agent`, `make fmt-check`, and `make test-security` passed at the
  committed source. The Agent smoke passed enrollment, desired-state render,
  health/reporting, and exact cleanup after `make lab-up`.
- The supported `make lab-up && make test-regression && make lab-down` sequence
  passed at this commit: Manager/Agent suites, API fixtures,
  PowerDNS/Unbound/dnsdist, governed workflow, secure-Agent, service-health,
  HA DNS, and scheduler QA `61/61` across 41 migrations. Retained scheduler
  evidence is `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-8e7de01d-1784545266-28307.json`
  (SHA-256 `e0e7cdf00bd3a6b0d35dad378b56cd743d81961c085918a03c61247d145d5f2b`);
  teardown removed zero containers, volumes, or networks.
- This bounded security slice does not prove the target node-local writer
  gateway, PowerDNS-enforced renewable lease, Agent-only record publication,
  independent observed-state service, forward recovery, failover/PITR,
  production PKI, broad UAT, `HDNS-T0398`, release provenance, or GA.
  Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/POWERDNS_MANAGEMENT_BOUNDARY_8E7DE01_EVIDENCE.md`.

## 2026-07-20 — Frontend/BFF quality gates at ebe8715

- The authorized `make frontend-quality-image` and
  `make frontend-quality-all` runs passed at committed source
  `ebe871584f1d0f581c98d5749e95105fe81222a8`. PostgreSQL-backed BFF custody
  passed `16/16`; BFF/OIDC/TLS passed `108/108`; and browser/API/mock contracts
  passed `146/146` with zero skipped, flaky, or unexpected tests. Builds, lint,
  artifact scans, browser-secret scans, version parity, source stability, and
  exact cleanup also passed.
- The run built the Manager fixture
  `sha256:35f9aadebfaaae632ad5c175d378fb9bcc426b421d4765258dbc1bcd120b56bd`
  and frontend quality image
  `sha256:a2fbbc057adbb57ab7d21abf103cea2e6bb84e582964cb647ac5c5a7e00f33e8`.
  Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-ebe87158-37722.json`
  (SHA-256
  `380d1a92c9dab51df94848fb40e7cc965a3aaf0b32ad47c719a1c432775f7cf8`).
- This is current-source same-daemon ARM64 evidence. It does not close clean
  target `HDNS-T0398`, independent egress/UAT, production PKI or certificate
  lifecycle, Agent-only PowerDNS writer fencing, failover/PITR, release
  provenance, or GA. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_EBE8715_EVIDENCE.md`.

## 2026-07-20 — Complete Docker-first CI at e61ae87

- After removing a stale repository-owned `lab_lab` test network that caused a
  Docker subnet-overlap precondition failure, the unchanged `make ci` gate
  passed at `e61ae873afeaa8dae41fb21382e1e1cde84fbffa`. Static checks, 140
  validator tests, OpenAPI `191/191`, version `13/13`, Compose `11/11`,
  Manager/Agent suites, DNS, workflow, secure-Agent, service-health, HA DNS,
  redaction, audit, compliance, identity, and secret scanning all passed.
- Scheduler QA passed `61/61` across 41 migrations in isolated project
  `hexdns_t0370_e61ae873_1784547462_46348`. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-e61ae873-1784547462-46348.json`
  (SHA-256
  `beb32d586e344350e8a8968194d3f7430046bd2fdfb4c67405ac2865f4c02a28`), with
  source fingerprint
  `4dc186e39f4f7163666cc598388e4d86536bb7eea0de629442af2ded23d43ca8` and
  exact zero-resource teardown.
- The CI guard intentionally skipped browser UAT. Known linux/amd64 Unbound
  emulation, unavailable optional SBOM tooling, 364 non-strict Compose
  hardening findings, clean-target `HDNS-T0398`, independent egress/UAT,
  production PKI/certificate lifecycle, Agent-only writer fencing,
  failover/PITR, release provenance, and GA remain open. Evidence is recorded
  in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_E61AE87_EVIDENCE.md`.

## 2026-07-20 — On-prem direct DNS apply Agent-fence boundary at 9c1e03a

- Commit `9c1e03a` makes the on-prem signed/expiring Agent delivery policy
  effective at the Manager compatibility provider route. When
  `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true`, only an unmanaged
  `create_zone` bootstrap action is allowed; steady-state zone and RRset
  actions return `DIRECT_DNS_APPLY_AGENT_REQUIRED` before provider planning or
  dispatch and append a denied audit event. Fence-disabled lab/developer
  profiles retain their existing compatibility behavior.
- Manager tests, formatting, security, strict OpenAPI/version/Compose
  contracts, and the lab DNS/workflow/secure-Agent/service-health/HA portions
  of the supported regression sequence passed. The aggregate stopped at the
  existing frontend Docker fixture approval-record precondition, so no full
  regression claim is made. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/DIRECT_DNS_APPLY_AGENT_FENCE_9C1E03A_EVIDENCE.md`.
- This closes only the Manager compatibility writer boundary. Agent-only
  PowerDNS publication, renewable PowerDNS lease and epoch promotion,
  independent serving observation, forward recovery, failover/PITR, broad UAT,
  production PKI/certificate lifecycle, `HDNS-T0398`, release provenance and
  GA remain open; `HDNS-B0011` stays **In Progress**.

## 2026-07-20 — Current frontend quality aggregate at 4bfc052

- The explicitly authorized `make frontend-quality-image` and
  `make frontend-quality-all` runs passed at committed source
  `4bfc0521924fa88e03f351db2396df7e0d060c8a` after the supported local
  linux/arm64 PostgreSQL fixture approval. PostgreSQL-backed BFF custody passed
  `16/16`; BFF/OIDC/TLS passed `108/108`; and browser/API/mock contracts passed
  `146/146` with zero skipped, flaky, or unexpected tests. Client/SSR builds,
  lint (`196` files, zero errors, 16 warnings), artifact/browser-secret scans,
  version parity, source stability, and exact cleanup passed.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bfc0521-60939.json`
  (SHA-256
  `58ef1a14947649b5634b995899b7f9cc762b148c4b68da0a88bbf65628835579`). The
  run reported zero project/runner resources and removed its transient run
  root. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_4BFC052_EVIDENCE.md`.
- This is same-daemon ARM64 evidence. Clean-target `HDNS-T0398`, independent
  egress/UAT, production identity/PKI and certificate lifecycle, Agent-only
  PowerDNS writer fencing, failover/PITR, release provenance, and GA remain
  open; `HDNS-B0011` remains **In Progress**.

## 2026-07-20 — Complete Docker-first regression at 9f23acd

- After the supported frontend fixture approval was established, the complete
  `make lab-up && make test-regression && make lab-down` sequence passed at
  committed source `9f23acd47b6448c49ce0284837cdc401feb3eb41`. Manager and
  Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist paths, external
  recursion refusal, Manager provider read-back, governed workflow,
  secure-Agent delivery, service-health restart/idempotency, two-site HA DNS,
  and scheduler QA `61/61` across 41 migrations all passed.
- Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-9f23acd4-1784550401-64648.json`
  (SHA-256
  `e6b8c9230ae979dd717635fb4ede64ff8b839e224dcf82eb59f2e0e51f281d97`). The
  supported teardown removed the lab containers and network; the isolated
  scheduler project reported zero containers, volumes, and networks with
  unchanged source. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CURRENT_HEAD_REGRESSION_9F23ACD_EVIDENCE.md`.
- Known linux/amd64 Unbound emulation ran on the shared ARM64 Docker daemon.
  This closes the prior frontend fixture precondition for the regression
  sequence, not clean-target `HDNS-T0398`, independent egress/UAT, production
  PKI/certificate lifecycle, Agent-only PowerDNS writer fencing, failover/PITR,
  release provenance, or GA; `HDNS-B0011` remains **In Progress**.

## 2026-07-20 — External Secure DNS certificate lifecycle boundary at 77c6b35

- Commit `77c6b35` adds a typed Manager `certificateLifecycle` contract and a
  matching console boundary. Application/workload HTTPS, DoT, and DoH
  issuance, installation, renewal, and revocation are explicitly owned by
  approved site PKI or SecureCommKit/HexShield. HexDNS is limited to metadata
  and temporary ACME DNS-01 `_acme-challenge` TXT proof; it does not expose a
  false certificate-rotation action.
- The API contract, Manager test, and API-mode browser contract cover the new
  ownership signal. The browser/BFF documentation now states that Keycloak and
  Manager bearer credentials stay encrypted on the server and that the browser
  retains only an opaque secure session cookie.
- Docker-first Manager, security, formatting, strict contract, docs, tracker,
  frontend image, and frontend aggregate gates passed. The retained frontend
  run is `.hexdns-airgap-work/frontend-quality-evidence/t0395-08fe5283-73010.json`
  (SHA-256
  `cf4c4bd624e542504373a24f3f6283dbb0c8687d341be14859161ff7161b29c7`):
  PostgreSQL BFF `16/16`, BFF/OIDC/TLS `108/108`, browser/API/mock `146/146`,
  lint `196` files with zero errors and 16 baseline warnings, and exact
  cleanup. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/SECURE_DNS_CERTIFICATE_LIFECYCLE_BOUNDARY_77C6B35_EVIDENCE.md`.
- This does not prove live SecureCommKit/HexShield issuance, renewal,
  installation, revocation, CA rollover, Agent mTLS rotation, independent
  production UAT, clean-target `HDNS-T0398`, or GA; those remain open.

## 2026-07-20 — ACME provider audit lane at 868afe2

- Commit `868afe2` classifies provider-mutation audit events created by the
  narrow ACME DNS-01 automation reason as
  `acme_dns01_provider_mutation`. Human and governed workflow provider
  mutations retain `dns_provider_mutation`, making temporary
  `_acme-challenge` publication distinguishable from ordinary DNS changes and
  application certificate issuance.
- The focused Dockerized ACME idempotency suite and full Manager suite passed;
  formatting, audit-integrity, compliance, identity, secret-scan and strict
  contract checks passed. The isolated security-hardening smoke could not
  start because the active repository lab network owns the fixed
  `172.28.53.0/24` subnet; this is an environment precondition, not a code
  assertion failure.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_PROVIDER_AUDIT_LANE_868AFE2_EVIDENCE.md`.
  Asynchronous ACME generation/outbox, independent production observation,
  and SecureCommKit/HexShield workload certificate lifecycle remain open under
  `HDNS-B0018`; product/release/production/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-20 — Durable provider-mutation ownership lanes at 22f5755

- Commit `22f5755` adds migration `042_zone_provider_mutation_lanes.sql` and
  persists a constrained ownership lane in every Manager compatibility-provider
  mutation attempt. New compatibility writes default to `human`; DNSSEC writes
  use `dnssec`; ACME DNS-01 writes use `acme_dns01`; pre-migration rows are
  conservatively labelled `legacy` unless their operation is unambiguously
  DNSSEC. Lane data participates in idempotency matching, PostgreSQL transitions,
  and redacted audit metadata.
- The focused ACME replay/lane tests, complete Dockerized Manager suite,
  `make fmt-check`, strict OpenAPI/version/Compose contracts, and fresh
  PostgreSQL `make lab-zone-change-set-qa` passed. The QA now reports migration
  coverage through 042 and verifies the legacy backfill without provider or
  DNS-state mutation.
- `make audit-integrity-smoke`, `make compliance-smoke`, `make identity-smoke`,
  and `make secret-scan` passed. The aggregate `make test-security` remains
  environment-blocked at the isolated security-hardening network creation
  because the pre-existing `lab_lab` network owns the fixed subnet; no security
  sub-gate was weakened or skipped to obtain a pass.
- This is durable lane metadata, not the complete ACME automation lane.
  Asynchronous generation/outbox, Agent-only writer fencing, independent DNS
  observation, forward recovery, workload certificate lifecycle, independent
  UAT, production PKI/CA rollover, `HDNS-T0398`, release, and GA remain open.

## 2026-07-20 — ACME intent stays pending until verified provider activation at daf1936

- Commit `daf1936` stages newly presented ACME DNS-01 TXT intent as Manager
  `pending` before provider dispatch. The existing provider fence and exact
  read-back remain the authority for publication; only a verified result can
  promote the Manager RRset to `active`.
- Provider failure or an ambiguous outcome leaves durable pending intent rather
  than exposing the value as active. Activation is restricted to automation-owned
  `_acme-challenge` TXT records, is idempotent for active replay, and is covered
  in both SeedStore and PostgreSQL integration tests. This is a truthful
  projection boundary, not a distributed transaction.
- Dockerized `make test-manager`, focused ACME/store tests, `make fmt-check`,
  strict contracts, fresh-PostgreSQL `make lab-zone-change-set-qa`,
  audit-integrity, compliance, identity, and secret-scan passed. The fresh QA
  now reports `acme-pending-activation=provider-verified-before-manager-active`
  and exact cleanup.
- `make test-security` still stops at security-hardening network creation because
  the pre-existing `lab_lab` network owns the fixed subnet. `make
  lab-record-publication-qa` did not start because the current frontend Manager
  fixture lacks a local approval record. These are environment/fixture
  preconditions; no gate was weakened or falsely marked green.
- Asynchronous ACME outbox, Agent-only writer fencing, independent observation,
  forward recovery, production/UAT evidence, and SecureCommKit/HexShield
  workload certificate lifecycle remain open under `HDNS-B0011`/`HDNS-B0018`;
  product/release/production/GA remain **NO-GO / UNVERIFIED**.

## 2026-07-20 — ACME cleanup finalizes after provider verification at 469bc28

- Commit `469bc28` corrects the cleanup half of the ACME DNS-01 provider
  boundary. Normal and stale cleanup now send the provider an RRset with the
  targeted automation value excluded, verify the provider read-back, and only
  then disable the Manager projection. Provider failure leaves the Manager
  value active for retry; a Manager finalization failure after provider success
  is reported as `DNS_APPLY_OUTCOME_UNKNOWN`.
- Stale cleanup uses a record-scoped provider idempotency key so multiple stale
  values in one RRset cannot collide after earlier Manager finalization. The
  focused cleanup/redaction/idempotency tests and full Dockerized Manager
  suite passed. Fresh-PostgreSQL `make lab-zone-change-set-qa`, `make
  fmt-check`, and strict OpenAPI/version/Compose contracts also passed.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_CLEANUP_PROVIDER_FIRST_469BC28_EVIDENCE.md`.
  This remains a bounded two-system ordering correction rather than a
  distributed transaction. Asynchronous ACME outbox processing, Agent fencing,
  independent observation, forward recovery, production/UAT, and the external
  SecureCommKit/HexShield workload-certificate lifecycle remain open under
  `HDNS-B0011`/`HDNS-B0018`; product/release/production/GA remain **NO-GO /
  UNVERIFIED**.

## 2026-07-20 — Production Agent requires complete zone delivery fences at 2b9c112

- Commit `2b9c112` adds the Agent `RequireZoneDeliveryFences` policy. When
  enabled, an auth-primary desired-state envelope must carry a valid signed,
  expiring fence for every internal zone; config-only and partial fence sets
  fail closed before delivery retention or apply. Lab defaults remain
  compatible, while the on-prem VM3 Compose profile and `.env.example` enable
  `HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES=true` to match the Manager's
  production fence requirement.
- Focused Agent configuration/verification tests, full Dockerized
  `make test-agent`, `make fmt-check`, `make lint`, and all 11 Compose renders
  passed. The policy does not claim a PowerDNS-enforced renewable writer lease,
  promotion authority, independent observation, failover, or production UAT.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_COMPLETE_ZONE_FENCE_POLICY_2B9C112_EVIDENCE.md`.
  B0011/B0012/B0013 remain In Progress and product/release/production/GA
  remain **NO-GO / UNVERIFIED**.

## 2026-07-20 — ACME cleanup preserves provider-only TXT siblings at 65b7e63

- Commit `65b7e63` corrects the Manager-absent ACME cleanup retry. The retry now
  reads the provider RRset and removes only the requested stale challenge value,
  preserving other provider values that are not represented in Manager state.
- `TestACMEDNS01CleanupRetryPreservesProviderOnlyTXTValues`, the Dockerized
  Manager suite, `make fmt-check`, `make lint`, and fresh-PostgreSQL
  `make lab-zone-change-set-qa` passed.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_CLEANUP_PROVIDER_ONLY_SIBLINGS_65B7E63_EVIDENCE.md`.
  This remains a bounded retry-preservation correction; asynchronous ACME
  outbox, Agent fencing, independent observation, production PKI/SecureCommKit
  acceptance, workload certificate lifecycle, broad UAT, release, and GA remain
  open.

## 2026-07-20 — ACME independent observation can be required at 7caf693

- Commit `7caf693` adds `HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE`. When enabled,
  configuration fails closed without `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER`,
  and propagation checks require both provider-export evidence and an
  independent authoritative TXT query. Capabilities and OpenAPI documentation
  expose the policy; on-prem examples keep it disabled until an approved
  authoritative endpoint is available.
- Focused ACME/config tests, Dockerized `make test-manager`, `make fmt-check`,
  `make lint`, strict contract checks, tracker validation, and traceability
  validation passed. Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_AUTHORITATIVE_OBSERVATION_POLICY_7CAF693_EVIDENCE.md`.
- `make test-security` reached and passed log redaction, then remained blocked
  before security-hardening execution by the pre-existing Docker `lab_lab`
  network subnet overlap; no security gate was weakened.
- This is a bounded observation gate. SecureCommKit/HexShield or approved
  site-PKI still owns application/workload certificate issuance, renewal,
  installation, revocation, and CA rollover; HexDNS only publishes temporary
  ACME DNS-01 TXT proof. Independent production DNS observation, asynchronous
  outbox processing, Agent fencing, production certificate lifecycle, UAT,
  release, and GA remain open; product/release/production/GA remain **NO-GO /
  UNVERIFIED**.

## 2026-07-20 — PowerDNS zone metadata updates are no longer a no-op at 45f9fe6

- Commit `45f9fe6` closes the explicit `PowerDNSProvider.UpdateZone` no-op.
  Non-dry-run zone-kind changes now call the PowerDNS HTTP API with `PUT` and a
  payload containing only the Manager-owned `kind` field. Provider-owned
  masters, nameservers, RRsets, and other metadata are not synthesized or
  cleared by this operation.
- `TestPowerDNSProviderUpdateZoneUsesPUTForManagerOwnedKind`, the focused
  Dockerized PowerDNS tests, full Dockerized `make test-manager`,
  `make fmt-check`, `make lint`, and strict OpenAPI/version/Compose contracts
  passed. The Compose validator still reports the documented 364 non-strict
  hardening baseline findings.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/POWERDNS_ZONE_METADATA_UPDATE_45F9FE6_EVIDENCE.md`.
  This remains a bounded provider correction: Agent-only PowerDNS publication,
  a renewable writer lease, independent observation, forward recovery,
  failover/PITR, production/UAT, HDNS-T0398, release, and GA remain open.

## 2026-07-20 — Offline bundle signing can be required at 90fde7a

- Commit `90fde7a` adds `HEXDNS_BUNDLE_SIGNING_REQUIRED=true`. When enabled,
  offline bundle creation fails before build work unless signing is enabled,
  `sign-bundle.sh` refuses to write the unsigned placeholder, and
  `verify-bundle.sh` rejects an unsigned manifest before executable probing.
  The developer/lab checksum-only default remains unchanged.
- The focused release validator tests cover both the signing and external
  verification guards, and all three shell scripts pass `bash -n`. The policy
  requires approved external Ed25519 key custody; it does not place private
  keys in bundles or claim signed SBOM/dependency provenance.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BUNDLE_SIGNING_REQUIRED_90FDE7A_EVIDENCE.md`.
  Production key custody, mirrored dependencies/images, clean-target ARM64
  provenance, broad UAT, release approval, and GA remain open.

## 2026-07-20 — Backup archive names fail closed at 099ed28

- Commit `099ed28` hardens backup archive creation. Absolute paths, Windows
  drive paths, backslash traversal, `.`/`..` segments, NUL bytes, and duplicate
  canonical entry names are rejected before an archive is opened or written.
  The previous silent-skip and `../` stripping behavior is no longer used.
- `internal/backup` focused tests and the Dockerized `make test-manager` suite
  passed. The source and test hashes are recorded in the execution state.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BACKUP_ARCHIVE_PATH_BOUNDARY_099ED28_EVIDENCE.md`.
  Restore execution is still plan-only; encrypted custody, PITR/failover,
  PowerDNS reconciliation, production UAT, HDNS-T0398, release, and GA remain
  open.

## 2026-07-20 — Backup output base names are bounded at ae14c29

- Commit `ae14c29` extends the backup boundary correction to the output base
  name. The writer rejects absolute, Windows-drive, separator-containing,
  dot-segment, and NUL names before creating the configured backup or support
  bundle directory, preventing output-path escape.
- Focused Dockerized backup tests and `make test-manager` passed. The reviewed
  source hashes and evidence path are recorded in the execution state.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/BACKUP_OUTPUT_BASE_BOUNDARY_AE14C29_EVIDENCE.md`.
  Restore execution remains plan-only; encrypted custody, PITR/failover,
  PowerDNS reconciliation, production UAT, HDNS-T0398, release, and GA remain
  open.

## 2026-07-20 — Frontend quality aggregate passes at a4bd40e

- Authorized `make frontend-quality-image` and `make frontend-quality-all`
  passed at source `a4bd40e`. The pinned linux/arm64 same-daemon fixture
  proved PostgreSQL BFF custody 16/16, BFF/API/security tests 108/108,
  browser/API/mock contracts 146/146, lint with zero errors, and exact cleanup
  with zero retained project containers, networks, or volumes.
- Evidence is retained at
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_ALL_A4BD40E_EVIDENCE.md`.
  This remains bounded same-daemon evidence; clean-target HDNS-T0398,
  independent egress/UAT, production PKI/identity/failover, release, and GA
  remain open.

## 2026-07-21 — Agent routes fenced RRsets through the node-local writer at 7447886

- Commit `7447886` connects the explicit Agent `zoneWriterEnabled` path to the
  bounded Unix-socket writer gateway. After service validation/reload succeeds,
  each complete Manager RRset projection is sent with its signed per-zone
  generation/epoch/recovery/token fence; the writer backend performs exact
  PowerDNS read-back and returns only hashes/SOA serial metadata to the Agent.
  Renderer-only profiles remain fail closed, and writer rejection fails the
  health gate without exposing PowerDNS credentials.
- Dockerized `make fmt-check` and `make test-agent` pass. This closes only the
  Agent-side transport wiring. Durable PowerDNS idempotency/fencing, response-
  loss recovery, service supervision/Compose wiring, promotion/epoch changes,
  independent observation, rollback-resistant recovery, production UAT,
  release/GA, and `HDNS-T0398` remain open; product status remains
  **NO-GO / UNVERIFIED**.

## 2026-07-29 — Air-gap installer custody preflights at 19777416

- Commit `19777416` hardens the offline installer entry points. Installer
  preflight now rejects unsafe bundle controls before Docker/Compose probing,
  install rejects unsafe bundles before invoking bundle-provided verifier
  scripts, and verify-install rejects unsafe installed manifest/binary controls.
  The production bundle builder also avoids the macOS Bash 3.2 empty-array
  expansion failure when no evidence run ID is configured.
- Focused expected-red installer custody regressions failed before
  implementation and pass after the fix; the full `VersionAndArtifactIdentity`
  validator class, shell syntax checks, source gates, `make airgap-bundle-smoke`,
  and direct installer preflight/dry-run checks against the generated
  production-style bundle pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_INSTALLER_CUSTODY_CURRENT_EVIDENCE.md`.
  Production offline bundle completion still requires locally available release
  images; production signing, approved mirrors, legal SBOM/license/vulnerability
  evidence, clean-target import, public-egress denial, UAT, release, and GA
  remain open.

## 2026-07-29 — Air-gap installer lifecycle custody at 263ac570

- Commit `263ac570` extends installer custody preflights across upgrade,
  rollback, and acceptance. Upgrade now rejects unsafe bundles before verifier
  execution and checks install/backup targets before copy; rollback rejects
  unsafe rollback manifests before dry-run or restore; acceptance rejects unsafe
  bundle and output-directory paths before creating or writing acceptance
  artifacts.
- Focused expected-red lifecycle regressions failed before implementation and
  pass after the fix; the full `VersionAndArtifactIdentity` validator class,
  shell syntax checks, `make airgap-bundle-smoke`, direct lifecycle dry-runs
  against the generated production-style bundle, and standard source gates pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_INSTALLER_LIFECYCLE_CUSTODY_CURRENT_EVIDENCE.md`.
  Production offline bundle completion still requires locally available release
  images; production signing, approved mirrors, legal SBOM/license/vulnerability
  evidence, clean-target import, public-egress denial, UAT, release, and GA
  remain open.

## 2026-07-29 — Air-gap HA installer custody at 293e5521

- Commit `293e5521` hardens the HA installer planning/runbook boundary.
  Topology and HA inventory validators now reject symlinked, hardlinked,
  non-regular, or writable inputs before reading them, and HA preflight and
  acceptance reject unsafe work roots before creating runbook outputs.
- Focused expected-red HA custody regressions failed before implementation and
  pass after the fix; the full `VersionAndArtifactIdentity` validator class,
  shell syntax checks, HA plan/upgrade/rollback smoke targets, direct HA
  preflight/acceptance dry-runs, and standard source gates pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_HA_INSTALLER_CUSTODY_CURRENT_EVIDENCE.md`.
  Production signing, approved mirrors, legal SBOM/license/vulnerability
  evidence, clean-target import, public-egress denial, UAT, release, and GA
  remain open.

## 2026-07-29 — Bundled installer helpers resolve locally at 362a934c

- Commit `362a934c` makes HA installer scripts portable after they are copied
  into an offline bundle. HA plan, preflight, acceptance, drill, and top-level
  acceptance scripts now resolve validators from their own script directory
  instead of hard-coded source-tree paths.
- Focused expected-red bundle-layout regressions failed before implementation
  and pass after the fix; HA failover, replication, and cutover dry-runs also
  gained work-root custody preflights. The full `VersionAndArtifactIdentity`
  validator class, shell syntax checks, HA smoke/dry-run commands, standard
  source gates, and `make airgap-bundle-smoke` pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_BUNDLED_INSTALLER_HELPERS_CURRENT_EVIDENCE.md`.
  Production bundle creation is still environment-limited here by the missing
  local `golang:1.22-alpine` builder image; production signing, approved
  mirrors, legal SBOM/license/vulnerability evidence, clean-target import,
  public-egress denial, UAT, release, and GA remain open.

## 2026-07-29 — Installer copy trees preflight custody at 8c7ccede

- Commit `8c7ccede` makes mutating installer and upgrade copy operations reject
  unsafe bundle tree entries before recursive copy. The installer checks bundle
  `bin`, `deploy`, `scripts`, and `docs`; upgrade checks bundle `scripts` and
  `bin`.
- Expected-red fixtures using the pre-change scripts showed install and upgrade
  could return success while placing symlinked binaries into the install tree.
  Focused regressions, shell syntax checks, the full air-gap/version validator
  class, standard source gates, and `make airgap-bundle-smoke` pass after the
  fix.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_INSTALLER_COPY_TREE_CUSTODY_CURRENT_EVIDENCE.md`.
  Production signing, approved mirrors, legal SBOM/license/vulnerability
  evidence, clean-target import, public-egress denial, UAT, release, and GA
  remain open.

## 2026-07-29 — Installer manifest destinations preflight custody at af9eeba9

- Commit `af9eeba9` makes mutating upgrade and rollback operations reject unsafe
  existing `install-manifest.json` destinations before copy. Existing manifest
  destinations must be regular, non-symlink, single-link, and not group/world
  writable.
- Expected-red fixtures using the pre-change scripts showed upgrade and
  rollback could return success while overwriting an outside file through a
  symlinked install manifest destination. Focused regressions, shell syntax
  checks, the full air-gap/version validator class, standard source gates, and
  `make airgap-bundle-smoke` pass after the fix.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_INSTALLER_MANIFEST_DESTINATION_CUSTODY_CURRENT_EVIDENCE.md`.
  Production signing, approved mirrors, legal SBOM/license/vulnerability
  evidence, clean-target import, public-egress denial, UAT, release, and GA
  remain open.

## 2026-07-29 — Installer path ancestry preflights before mutation at 7770fb1f

- Commit `7770fb1f` makes install, upgrade, and rollback reject unsafe install
  directory ancestry before creating directories, creating backups, or copying
  manifests. User-controlled symlinked path components and unsafe directory
  modes are rejected before mutation.
- Expected-red fixtures using the pre-change scripts showed install, upgrade,
  and rollback could return success while writing through a symlinked install
  parent. Focused regressions, shell syntax checks, the full air-gap/version
  validator class, standard source gates, and `make airgap-bundle-smoke` pass
  after the fix.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AIRGAP_INSTALLER_PATH_ANCESTRY_CUSTODY_CURRENT_EVIDENCE.md`.
  Production signing, approved mirrors, legal SBOM/license/vulnerability
  evidence, clean-target import, public-egress denial, UAT, release, and GA
  remain open.

## 2026-07-29 — ACME DNS-01 Postgres transition timestamp guard at 03be57c1

- Commit `03be57c1` aligns the Postgres ACME DNS-01 retained intent
  transition path with the seed-store timestamp advance boundary. Mutating
  present, Agent, observation, expiry, cleanup, and cleaned transitions reject
  a retained row whose `updated_at` is later than the transition timestamp
  before state mutation or audit writes.
- The expected-red live-Postgres regression failed before implementation
  because `MarkACMEDNS01ChallengeIntentDesired` accepted a retained future
  `updated_at`; the focused regression now passes against a disposable
  Postgres container. The ACME DNS-01 store/API subsets, full store package,
  `make test-manager`, source gates, and candidate checker pass after the
  HexShield candidate is repinned.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_POSTGRES_TIMESTAMP_ADVANCE_GUARD_CURRENT_EVIDENCE.md`.
  Production DNS/VIP behavior, production independent observer evidence,
  production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
  acceptance, UAT, release, and GA remain open.

## 2026-07-29 — ACME DNS-01 expired updatedAt proof at 2ed7b73a

- Commit `2ed7b73a` makes ACME DNS-01 terminal expiry proof require retained
  `updatedAt` coverage. Expired intents whose `updatedAt` predates `expiresAt`
  no longer replay as valid terminal expiry proof, and public status projects
  those rows as `ambiguous` instead of normal `expired`.
- The expected-red focused store/API regressions failed with the guard
  temporarily removed because stale terminal expiry proof replayed and
  projected as normal expired status. Focused expiry/status regressions,
  `make test-manager`, source gates, and standalone HexShield candidate
  validation pass after repinning the candidate manifest to `2ed7b73a`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_EXPIRED_UPDATED_AT_PROOF_CURRENT_EVIDENCE.md`.
  Production DNS/VIP behavior, production independent observer evidence,
  production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
  acceptance, UAT, release, and GA remain open.

## 2026-07-29 — Restore job status progression guard at 913d2a3a

- Commit `913d2a3a` makes Manager restore-job updates enforce explicit forward
  status progression before mutating retained state or appending audit evidence.
  Seed and Postgres stores now reject `running -> planned`, unknown target
  statuses, and terminal/current status updates. The Postgres update also uses
  the retained status in the SQL compare-and-set predicate so concurrent status
  changes fail closed.
- The expected-red seed-store regression failed before implementation because a
  running restore job could be moved back to planned. Focused seed/Postgres
  restore-job regressions pass, with the Postgres integration regression
  compiling and skipping when `HEXDNS_POSTGRES_INTEGRATION_URL` is unset.
  Full store package, backup/restore API subset, `make test-manager`, and the
  standard source gates pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_JOB_STATUS_PROGRESSION_GUARD_CURRENT_EVIDENCE.md`.
  PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
  recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
  stale-writer rejection after restored database state, forward recovery
  generation, production backup custody, clean-target HDNS-T0398, UAT, release,
  and GA remain open.

## 2026-07-29 — Restore job creation lifecycle guard at d9b655b2

- Commit `d9b655b2` makes Manager restore-job creation reject invalid initial
  lifecycle evidence before row or audit mutation. Seed and Postgres stores now
  reject unknown initial restore statuses and terminal restore jobs whose
  started/completed timestamps are missing, malformed, or ordered backwards.
  Non-terminal restore jobs cannot be created with completed timestamps.
- The restore API now captures `startedAt` before archive rehearsal starts, so
  terminal dry-run rehearsal jobs preserve `startedAt <= completedAt`.
  Expected-red seed regressions showed the pre-change store accepted both an
  unknown initial status and a terminal timestamp rewind. Focused store/API
  regressions, full store and backup packages, `make test-manager`, and the
  standard source gates pass after the fix.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/RESTORE_JOB_CREATION_LIFECYCLE_GUARD_CURRENT_EVIDENCE.md`.
  PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
  recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
  stale-writer rejection after restored database state, forward recovery
  generation, production backup custody, clean-target HDNS-T0398, UAT, release,
  and GA remain open.

## 2026-07-29 — ACME DNS-01 protected-value list clock guard at a9565ef7

- Commit `a9565ef7` makes ACME DNS-01 requested and cleanup protected-value list paths reject zero or future caller `now` values before SeedStore state lookup, Postgres database use, protected-value disclosure, retained intent mutation, or audit writes. Requested-list expiry filtering uses the accepted UTC-normalized instant.
- The expected-red focused regression failed before implementation because the Postgres requested-list future-clock path reached nil database use instead of returning `ErrConflict`. Focused SeedStore/PostgresStore regressions now pass; the adjacent ACME DNS-01 store subset, full Dockerized Manager store package, and `make test-manager` pass.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_PROTECTED_VALUE_LIST_CLOCK_GUARD_CURRENT_EVIDENCE.md`. Production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.

## 2026-07-29 — ACME DNS-01 active conflict retained proof at 55cc3646

- Commit `55cc3646` makes ACME DNS-01 duplicate active-value conflict
  detection require retained publication identity proof before a retained row
  can block a new same-value create request. SeedStore now checks the same
  retained proof boundary used by publication/replay paths, and PostgresStore
  scans locked active-value candidates until it finds a proven retained
  publication identity.
- The expected-red focused regression failed with the guard temporarily removed
  because a corrupted retained protected-value-key proof still returned
  `conflict`. The focused store regression now passes, as do the adjacent ACME
  DNS-01 store/API subsets and `make test-manager`; standard source gates pass
  with the expected pre-repin HexShield candidate stale diagnostic.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_ACTIVE_CONFLICT_RETAINED_PROOF_CURRENT_EVIDENCE.md`.
  Production DNS/VIP behavior, production independent observer evidence,
  production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
  acceptance, UAT, release, and GA remain open.

## 2026-07-29 — ACME DNS-01 observed retained proof at 8c47a016

- Commit `8c47a016` makes ACME DNS-01 observed transition and observed replay
  require retained publication identity proof before a retained row can be
  advanced, replayed, audited, or returned as observed. SeedStore and
  PostgresStore now skip observation-pending or observed retained rows with
  corrupted publication identity proof.
- The expected-red focused regression failed with the guard temporarily removed
  because a corrupted retained protected-value-key proof advanced to
  `observed`. The focused observed retained-proof regression now passes, as do
  the adjacent ACME DNS-01 store/API subsets and `make test-manager`; standard
  source gates pass with the expected pre-repin HexShield candidate stale
  diagnostic.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ACME_DNS01_OBSERVED_RETAINED_PROOF_CURRENT_EVIDENCE.md`.
  Production DNS/VIP behavior, production independent observer evidence,
  production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
  acceptance, UAT, release, and GA remain open.

## 2026-07-29 — Agent writer partial result zone identity at 13dddc0e

- Commit `13dddc0e` makes Manager Agent writer result validation match partial
  failed writer evidence by exact delivered `zoneId` instead of by sorted
  delivery position. Truthful terminal partial evidence for any delivered zone
  can now be retained, while duplicate or unknown zone writer results still
  fail closed before node state mutation.
- The expected-red focused Manager store regression failed before implementation
  because valid partial failed writer evidence for the second delivered zone
  returned `ErrDeliveryResultInvalid`. The focused regression, adjacent
  delivery-result store regressions, `make test-manager`, and standard gates
  passed after the fix.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_WRITER_PARTIAL_RESULT_ZONE_IDENTITY_CURRENT_EVIDENCE.md`.
  PowerDNS-native renewable CAS lease, split-brain-proof authority-token proof
  across hosts, production PowerDNS/PostgreSQL compatibility, production
  VIP/independent observer evidence, clean-target HDNS-T0398, external
  acceptance, independent UAT, release, and GA remain open.

## 2026-07-29 — Agent pending apply status replay guard at 71233e63

- Commit `71233e63` makes Agent pending apply-result replay reject retained
  `status` values that are not exactly `succeeded`, `failed`, or `dry_run`
  before contacting Manager. Corrupted retained values such as `verified` or
  padded ` succeeded ` now fail at local decode time.
- The expected-red focused Agent regression failed before implementation
  because malformed retained statuses reached
  `POST /api/v1/agent/config-apply-result`. The focused regression, adjacent
  pending replay/status subset, `make test-agent`, and standard source gates
  passed after the fix.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_PENDING_APPLY_STATUS_REPLAY_GUARD_CURRENT_EVIDENCE.md`.
  Live production Agent mTLS reconnect, external signing-key custody or
  rotation, CA rollover, revocation distribution, rollback-resistant
  multi-replica state, production service-manager behavior, clean-target
  HDNS-T0398, external acceptance, independent UAT, release, and GA remain
  open.

## 2026-07-29 — Manager Agent apply dry-run evidence guard at ddc5a379

- Current worktree makes Manager Agent apply-result ingestion reject
  contradictory `result.dryRun` proof before node state or audit mutation.
  `result.dryRun` must be boolean when present, and `dryRun:true` must use
  Manager status `succeeded`; the Manager API, SeedStore, and PostgresStore now
  enforce the same boundary.
- The expected-red focused Manager regression failed before implementation
  because the store accepted non-boolean and failed-status dry-run proof while
  the API returned HTTP 200 and retained malformed submissions. The focused
  store/API regression, adjacent apply-result subsets, and `make test-manager`
  now pass.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/MANAGER_AGENT_APPLY_DRY_RUN_EVIDENCE_GUARD_CURRENT_EVIDENCE.md`.
  Live production Agent mTLS reconnect, external signing-key custody or
  rotation, CA rollover, revocation distribution, rollback-resistant
  multi-replica state, production service-manager behavior, clean-target
  HDNS-T0398, external acceptance, independent UAT, release, and GA remain
  open.

## 2026-07-29 — Agent apply-result top-level evidence keys at c0bfc262

- Current worktree closes top-level Agent apply-result `result` evidence to a
  source-backed key set across retained Agent replay, Manager API ingestion,
  Manager store persistence, and Manager OpenAPI. Unsupported evidence such as
  `result.operatorNote` now fails before Manager node state or audit mutation.
- The allowlist preserves current Agent dry-run, manifest, validation, service,
  DNS probe, recovery, lease, error/reason, and `zoneWriter` evidence. Focused
  Manager store/API and Agent retained-replay regressions pass; adjacent
  Manager apply-result and Agent replay/status subsets pass; `make test-agent`
  and `make test-manager` pass. Source gates before candidate repin pass:
  `make fmt-check`, `make docs-check`, `make tracker-check`,
  `make secret-scan`, `git diff --check`, and active-index validation.
  `make contract-check-strict` fails before candidate repin with the expected
  stale `hexdns_commit_sha` diagnostic for
  `services/manager-api/openapi/openapi.yaml`; it passes after
  `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is
  repinned to source commit
  `c0bfc2629bb41e6941175c216a862854b0d84a46` with manifest SHA-256
  `45ad21c19e1e100ae9e6203eeccc6be55fa2f894cbcf535dd6d95ad0e0aaf55a`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_APPLY_RESULT_TOP_LEVEL_EVIDENCE_KEYS_CURRENT_EVIDENCE.md`.
  Live production Agent mTLS reconnect, external signing-key custody or
  rotation, CA rollover, revocation distribution, rollback-resistant
  multi-replica state, production service-manager behavior, clean-target
  HDNS-T0398, external acceptance, independent UAT, release, and GA remain
  open.

## 2026-07-29 — Agent apply-result evidence type guard pending

- Current worktree rejects top-level Agent apply-result `result` evidence type
  contradictions across retained Agent replay, Manager API ingestion, Manager
  store persistence, and Manager OpenAPI. Non-boolean lease proof, object
  service reload proof, scalar service plans, and scalar service-action entries
  now fail before Manager node state or audit mutation.
- The runtime and OpenAPI shapes preserve current Agent evidence: string
  message/error/reason/service markers, boolean dry-run/noop/recovery/lease
  markers, object `validation`, `servicePlan`, and `zoneWriter` evidence, plus
  nullable object-array service and DNS probe evidence. Focused Manager
  store/API and Agent retained-replay regressions pass; adjacent Manager
  apply-result and Agent replay/status subsets pass; `make test-agent` and
  `make test-manager` pass. Source gates before candidate repin pass:
  `make fmt-check`, `make docs-check`, `make tracker-check`,
  `make secret-scan`, `git diff --check`, and active-index validation.
  `make contract-check-strict` fails before candidate repin with the expected
  stale `hexdns_commit_sha` diagnostic for
  `services/manager-api/openapi/openapi.yaml`; it passes after
  `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is
  repinned to source commit
  `70d7d4b6d1240889bcb13944e5cc4f51fc71e647` with manifest SHA-256
  `0d06313b0ab79f386c665aae8bde96f1d3d2f054e9f1dd8b0296945abd5e75f1`.
- Evidence is recorded in
  `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_APPLY_RESULT_EVIDENCE_TYPES_CURRENT_EVIDENCE.md`.
  Live production Agent mTLS reconnect, external signing-key custody or
  rotation, CA rollover, revocation distribution, rollback-resistant
  multi-replica state, production service-manager behavior, clean-target
  HDNS-T0398, external acceptance, independent UAT, release, and GA remain
  open.

## 2026-07-29 - Agent writer unresolved retry SOA proof at f1400125

- Commit `f1400125` makes Agent writer exact read-only recovery for unresolved durable fences require retained desired-SOA serial proof to match the retried request before recovery is allowed. Current tampered unresolved retry proof now fails before backend read or mutation, while internally marked legacy v1/v2 unknown-SOA migration compatibility remains covered.
- The expected-red focused Dockerized Agent writer regression failed before implementation because `CanRecoverUnresolved` returned true for mismatched desired-SOA proof. Focused unresolved retry SOA proof, sentinel, legacy migration and exact recovery regressions pass after the guard; the adjacent durable-fence recovery/load/replay subset and `make test-agent` also pass.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_WRITER_UNRESOLVED_RETRY_SOA_PROOF_CURRENT_EVIDENCE.md`. HDNS-B0011, HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent writer source-test hardening, not PowerDNS-native CAS enforcement, split-brain authority-token proof, production PowerDNS/VIP/independent observer proof, production Agent mTLS/signing lifecycle, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 - Agent writer stable authority-marker recovery at 23aeaaee

- Commit `23aeaaee` makes Agent writer read-only committed replay, exact unresolved recovery and forward recovery require backend authority-marker evidence to remain stable across the serving-state read before returning or persisting success. Marker drift after the first marker read is rejected before mutation or recovered fence persistence.
- The expected-red focused Dockerized Agent writer regressions failed before implementation because committed replay, unresolved recovery and forward recovery accepted a changed authority marker. Focused stable-marker drift regressions plus marker-aware replay/recovery tests pass; the adjacent durable-fence recovery/load/replay subset and `make test-agent` also pass.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_WRITER_STABLE_AUTHORITY_MARKER_RECOVERY_CURRENT_EVIDENCE.md`. HDNS-B0011, HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent writer source-test hardening, not PowerDNS-native CAS enforcement, split-brain authority-token proof across hosts, production PowerDNS/VIP/independent observer proof, production Agent mTLS/signing lifecycle, rollback-resistant multi-replica Agent state, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 - Agent writer marker compare requirement at 12fc0d40

- Commit `12fc0d40` makes the Agent writer durable fence store fail closed before backend mutation when a backend exposes authority-marker reads but does not implement compare-at-replace support. This prevents a non-atomic marker precheck from authorizing empty-fence or advancing writer mutations.
- The expected-red focused Dockerized Agent writer regression failed before implementation because a marker-reader-only backend reached `Replace` after one marker read. Focused marker-compare and adjacent marker-aware mutation/replay/recovery tests pass; the adjacent durable-fence and PowerDNS authority-marker subset and `make test-agent` also pass.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_WRITER_MARKER_COMPARE_REQUIRED_CURRENT_EVIDENCE.md`. HDNS-B0011, HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent writer source-test hardening, not PowerDNS-native CAS enforcement, split-brain authority-token proof across hosts, production PowerDNS/VIP/independent observer proof, production Agent mTLS/signing lifecycle, rollback-resistant multi-replica Agent state, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.

## 2026-07-29 - Agent writer post-mutation marker stability at 8c7b6de2

- Commit `8c7b6de2` makes the Agent writer durable fence store verify the newly committed backend authority marker after marker-aware replacement succeeds and again after independent serving-state readback. Post-replace marker drift now quarantines the pending fence as uncertain before committed fence persistence.
- The expected-red focused Dockerized Agent writer regression failed before implementation because a marker-aware replacement with a drifted post-replace marker returned success. Focused post-mutation marker stability tests pass; the full Dockerized Agent writer package and `make test-agent` also pass.
- Evidence is recorded in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_WRITER_POST_MUTATION_MARKER_STABILITY_CURRENT_EVIDENCE.md`. HDNS-B0011, HDNS-B0013 and HDNS-S005 remain In Progress: this is bounded Agent writer source-test hardening, not PowerDNS-native CAS enforcement, split-brain authority-token proof across hosts, production PowerDNS/VIP/independent observer proof, production Agent mTLS/signing lifecycle, rollback-resistant multi-replica Agent state, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.
