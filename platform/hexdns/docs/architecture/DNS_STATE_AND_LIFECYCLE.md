---
title: HexDNS V1 DNS State and Lifecycle
status: proposed-human-acceptance-pending
scope: DNS intent, deployment, observation, convergence, drift and recovery
owner_role: DNS Engineer and Principal Architect
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [FRD, TRD, NFR, GA]
related_adrs: [ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026]
---

# DNS State and Lifecycle

## 1. State domains

| Domain | Meaning | Mutated by |
|---|---|---|
| Draft intent | Editable proposed content | Authorized human or scoped automation principal |
| Approved desired state | Immutable generation allowed by policy | Manager workflow transaction |
| Delivery state | Queue, claim, attempt and evidence state | Manager dispatcher and Agent |
| Serving state | Effective PowerDNS zone/RRsets and SOA serial | Fenced Agent through local hidden-primary API |
| Observed state | Read-only evidence of primary, secondaries and resolver paths | Independent observer |
| Recovery state | Newer generation containing selected LKG content | Normal governed recovery workflow |

No domain is inferred solely from another. In particular, desired does not imply served and provider success does not imply observed convergence.

### 1.1 Current compatibility CRUD versus publication

The current `POST /api/v1/zones/{id}/records`, `PATCH /api/v1/records/{id}` and `DELETE /api/v1/records/{id}` operations validate a scalar record value and commit Manager PostgreSQL record plus audit state. A CRUD response proves only Manager persistence. It does not create a change request, invoke the provider, publish or withdraw an RRset, establish propagation, or supply independent serving evidence. Manager record `active` is not serving-state Active; it is only the current administrative status stored on the Manager record row.

Provider mutation is a different command and authority boundary. The current compatibility `POST /api/v1/dns/apply` path requires `dns:apply`, an idempotency key and `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true`, then reads Manager state and calls the configured provider. When `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true` (the on-prem profile), the compatibility lane is limited to an unmanaged bootstrap `create_zone`; steady-state zone/RRset actions are denied with `DIRECT_DNS_APPLY_AGENT_REQUIRED` before provider planning or dispatch. Workflow execution and rollback are separate commands, but the same fence policy now denies their Manager-side provider writes with `WORKFLOW_DNS_EXECUTION_AGENT_REQUIRED` and `WORKFLOW_ROLLBACK_AGENT_REQUIRED` until a supported fenced Agent publication path exists. Commit `4767cbe` makes governed workflow zone and record changes require exact synchronous structured provider read-back; commit `11297e7` reuses the record verifier for compatibility direct apply and workflow rollback. This remains the same Manager observing the same provider endpoint and is insufficient for target serving-state Active, which requires independent read-back and DNS-path evidence.

The same on-prem fence denies Manager-side provider mutation lanes when the fenced Agent prerequisites are incomplete: DNSSEC enable/disable returns `DNSSEC_AGENT_REQUIRED`, and ACME DNS-01 present/cleanup/cleanup-stale returns `ACME_DNS01_AGENT_REQUIRED` before provider or Manager projection mutation. When ACME DNS-01 Agent prerequisites are configured, present, cleanup, and cleanup-stale record durable Agent intents instead of mutating the provider directly; those `202` responses are Manager durable intent truth only and still require Agent delivery plus authoritative observation before DNS liveness or cleanup absence is proved. DNSSEC validation and ACME propagation checks remain read-only. Workload certificate issuance and rotation still belong to SecureCommKit/HexShield or the approved site trust plane.

The target governed human path is draft intent -> approval -> desired generation -> fenced Agent delivery -> provider read-back -> independent verification. Until that path exists, console CRUD outcomes must say only that Manager control-plane state was stored or disabled and must direct users to a separately authorized publication workflow without implying it already occurred.

Commit `29178d9` adds a bounded Manager-side zone change-set lane. `GET /api/v1/zones/{id}/desired-state` derives a deterministic generation-zero baseline for a compatibility zone and returns its complete canonical RRsets and desired-zone hash. With `HEXDNS_ENABLE_ZONE_CHANGE_SETS=true`, `POST /api/v1/zones/{id}/change-sets` requires the exact expected generation/hash, a bounded immutable `hexdns-zone-change-set-v1` request, an idempotency key and `records:write`. A real change persists the complete resulting projection at exactly the next generation plus an append-only command ledger; an equal after-state is a no-op without a generation increment, an exact retry replays its retained result, and stale generation/hash or changed-key reuse returns `409` without mutation. The feature defaults false, so enablement is an explicit per-environment canary decision.

The first real change set opts only that zone into the guarded lane. Manager zone/record CRUD, workflow persistence, compatibility direct apply, rollback/provider helpers and ACME mutation paths reject later writes to an opted-in zone. Migration 033 also serializes covered legacy provider dispatch with first opt-in under the same zone-row lock and leaves uncertainty quarantined. Migration 034 permits only a privileged fresh-read exact-success decision for one ambiguous attempt; mismatch/unavailability cannot clear the quarantine or retry the mutation. This prevents covered Manager lanes from silently overwriting or racing the persisted projection, but it is not yet a distributed PowerDNS writer fence enforced by the Agent and data plane. Owner/type moves can now be expressed as one bounded zone change set, while legacy scalar operations continue to fail closed for that two-RRset transition.

Commits `4767cbe` and `11297e7` consume bounded canonical hashes before Manager record mutation. The shared direct/workflow/rollback helper derives the intended complete RRset or exact absence and a zone-bound expected hash; after provider-reported success it calls structured `ReadZone`, requires exact TTL/value/set equality or absence, validates zone identity/kind, and records status, expected/observed hashes, observed serial and time. Unavailable, invalid, duplicate, extra or different read-back becomes ambiguous `DNS_APPLY_OUTCOME_UNKNOWN`, preventing false success and blind retry. Governed workflow zone create/update retains its separate metadata verifier; migration 033 fences covered compatibility zone and ACME paths, and commit `c4c633c` adds governed workflow zone creation to that reservation after its generated Manager UUID commits in the workflow outbox. Manual Agent operations do not share these controls. Observation remains synchronous same-writer state, not an Agent/PowerDNS-enforced fence, secondary/resolver quorum or independent convergence proof.

## 2. RRset identity and canonical form

An RRset is uniquely identified by canonical zone, owner and type. Its content includes a single TTL and the complete unique value set. Canonical form must specify:

- lowercase canonical FQDN representation with terminal dot where applicable;
- type-specific normalized values;
- stable numeric rendering for priority, weight and port fields;
- deterministic sorting and duplicate removal;
- an explicit canonicalizer version;
- an unambiguous length-delimited or canonical-JSON hash input.

Hash comparison is valid only when canonicalizer versions are compatible.

The current Manager-only `hexdns-dns-v1` foundation encodes compact UTF-8 JSON with fixed field order, disabled HTML escaping and no trailing newline. An RRset preimage contains `canonicalizerVersion`, canonical relative `name`, uppercase `type`, positive `ttl` and sorted unique canonical `values`. A zone preimage contains `canonicalizerVersion`, canonical absolute `zone` and sorted entries containing RRset `name`, `type`, `ttl` and RRset `hash`. The implementation normalizes every currently supported type; it permits an empty value list only as a standalone explicit delete target and rejects empty or duplicate RRsets in a complete zone snapshot. Commit `29178d9` persists the complete projection and hashes for opted-in Manager zones under the separate `hexdns-zone-change-set-v1` API schema and verifies both the stored JSON projection and underlying record tables before read or mutation. The Agent and observer still do not negotiate or consume these vectors, and the projection is not signed or serving-state evidence.

Evidence:

- `services/manager-api/internal/dns/canonical.go`
- `services/manager-api/internal/dns/canonical_test.go`

## 3. Generations, serials and epochs

| Value | Authority | Purpose |
|---|---|---|
| Zone deployment generation | Manager | Monotonic ordering for every change set in one zone; there is no independent RRset generation |
| Expected zone generation/hash | Client/workflow | Required optimistic-concurrency key and before-state validation |
| RRset canonical hash | Manager/Agent/observer canonicalizer | Complete TTL/value-set identity for one owner/type |
| Desired-zone hash | Manager/Agent/observer canonicalizer | Deterministic hash of the complete resulting canonical zone snapshot |
| Zone epoch | Manager/signing authority | Invalidates former writer authority after ownership change |
| Fencing token | Lease allocator | Rejects stale concurrent writers within an epoch |
| Recovery epoch | Restore/recovery authority | Invalidates pre-restore delivery and Agent state |
| Effective SOA serial | PowerDNS | DNS transfer and serving serial |
| Observed serial | Observer/Manager evidence | Propagation and secondary convergence evidence |

Generation or epoch values never move backward. Recovery of old content creates a new generation and an effective serial newer than the failed state. A request whose canonical desired-zone hash equals the current hash is an audited no-op: it does not allocate a generation, deployment/outbox item or serial change. A stale expected zone generation or expected desired-zone hash returns HTTP `409` without mutation.

The zone change-set endpoint itself stops at Manager PostgreSQL. Migration `032_zone_change_sets.sql` adds one mutable latest projection in `zone_desired_states` and one append-only `zone_change_sets` row per accepted command. The zone row is locked while the exact expected generation/hash and actual record-table projection are checked, so concurrent writers yield one winner and one typed stale conflict. The command ledger retains operation and before/after hashes but audit metadata stores only hashes and counts. No outbox, Agent task, PowerDNS operation, SOA serial change, activation, independent observation, propagation status or recovery generation is created by this endpoint; those remain later lifecycle stages.

Migration `033_zone_provider_mutation_fence.sql` closes the first-opt-in race for covered compatibility Manager-to-provider paths. Before calling PowerDNS, the Manager locks the same zone row and persists a `dispatching` attempt containing complete Manager-state, zone-metadata and expected provider-state hashes. The first change set and later covered provider writes reject an unresolved attempt. Exact read-back finishes success; a provider error, read-back mismatch, response uncertainty, or local finalization failure leaves an `ambiguous` quarantine and prevents blind retry. Migration `034_zone_provider_mutation_reconciliations.sql` adds an append-only decision ledger and a single safe transition from `ambiguous` to `succeeded` after fresh exact same-provider RRset/zone presence-or-absence read-back. Exact replay is read-free; a changed decision, mismatch, unavailable/wrong provider, or non-ambiguous attempt conflicts and retains quarantine. Migration 035 forward-repairs the metadata-hash column for an earlier applied migration-033 shape. Migration 036 covers DNSSEC enable/disable, and commit `c4c633c` covers governed workflow zone creation with a durable generated-zone identity. Migration 037 adds the signed Agent zone deployment generation/epoch/token fence, and migration 078 adds Manager-side lease expiry: live competing nodes are rejected, post-expiry same-node renewal advances the recovery epoch, and post-expiry replacement advances zone and recovery epochs. PowerDNS-native lease enforcement, Agent-only publication, independent observation and recovery drill evidence remain open.

Evidence:

- `services/manager-api/migrations/032_zone_change_sets.sql`
- `services/manager-api/internal/models/zone_change_set.go`
- `services/manager-api/internal/api/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set_postgres.go`
- `services/manager-api/internal/store/zone_change_set_postgres_integration_test.go`
- `services/manager-api/migrations/033_zone_provider_mutation_fence.sql`
- `services/manager-api/internal/store/zone_provider_mutation.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`
- `scripts/dev/lab-zone-change-set-qa.sh`

## 4. Human workflow state

| State | Entry evidence | Allowed exits |
|---|---|---|
| Draft | persisted editable intent | Submitted, Cancelled |
| Submitted | immutable proposed change set and validation snapshot | Approved, Rejected, Cancelled |
| Approved | required distinct approvals and policy snapshot | create a separate Queued deployment while retaining immutable Approved state; Superseded if replaced by linked successor intent |
| Rejected | distinct approver decision and reason | terminal; a new request is required |
| Cancelled | authorized cancellation before publication | terminal; a new request is required |
| Superseded | approved intent replaced before it produced the current generation | terminal; linked successor retained |

Approval does not change DNS by itself. Submit-time validation runs before the state transition; validation failure rejects the command, records errors, and leaves the request `Draft`. It is not conflated with workflow `Rejected` or deployment `Failed`.

### 4.1 Approval and rejection command contract

`POST /api/v1/change-requests/{id}/approve` and `POST /api/v1/change-requests/{id}/reject` require an idempotency key and authoritative `approvals:approve` permission. The requester-principal separation check remains server-side. Their request body is optional: a client may omit it as zero bytes or send `{}` when it has no note. When a body is present, the only accepted field is the optional string `note`; whitespace-only input, `reason`, unknown fields, malformed JSON, top-level `null`, null/non-string notes and multiple JSON values are rejected without applying a decision or audit event. The encoded body is limited to 32 KiB and a larger body returns `413 REQUEST_BODY_TOO_LARGE`. An accepted approval records one approver decision and may satisfy quorum, while an accepted rejection closes the request. Neither operation executes or publishes DNS state.

Authentication and RBAC run before decision-body decoding. A successful decision atomically reserves `(actor_principal_id, idempotency_key)` with the decision and audit transaction. Reuse by the same principal—including reuse through another API token owned by that user—returns `409 CHANGE_REQUEST_DECISION_CONFLICT` without a second decision or success audit; a different principal may independently use the same opaque key. This is fail-closed duplicate suppression, not retained response replay: the service does not store a canonical request hash or replay the first response after a client loses it, and complete mutation retry semantics remain T0446.

The T0363 implementation matches the body contract in the Manager and all four console call sites. B0023 restored the nested request-detail route. T0367 adds Seed/PostgreSQL terminal-state parity, the durable decision-key ledger, truthful self-rejection, workflow-specific conflicts, redacted store failures, sanitized browser 403/409/500/timeout behavior, hidden controls for a non-approver role, and focused session/API-token principal tests. T0364/T0365 add bounded independent QA and stable regression. B0002/T0375 correct the request-detail approval/rejection labels and outcomes and prove that those controls emit no schedule, execute or run-due call. B0001/T0369 correct the intercepted scheduling and execute client contract. T0373 retains bounded manual-dispatch evidence. B0015 adds atomic durable-job creation, optional automatic Manager dispatch, lease recovery, per-zone order, retry/dead-letter state and upgrade backfill with a 61-case fresh PostgreSQL/mock-provider pass. T0370 QA, T0371 regression and T0372/T0378 real-role UAT are Done at bounded scope. T0378 additionally observes one exact workflow-applied A value directly from disposable PowerDNS over UDP and TCP; this is not the target Agent-only publication path or broader DNS convergence proof. Complete retained idempotency replay remains T0446. Encrypted shared BFF/Keycloak custody is bounded implementation, while live provider lifecycle, database/proxy operations and independent acceptance remain open.

### 4.2 Approval, scheduling, and execution separation

Approval, rejection, scheduling and execution are separate commands with authoritative permissions. UI labels, confirmations, success messages, tests and operator documentation must describe exactly one command; a client must not combine them into an “approve and execute” action.

| Command | Authoritative permission and state effect | DNS/provider side effect |
|---|---|---|
| `POST /api/v1/change-requests/{id}/approve` | `approvals:approve`; records one approval and may satisfy quorum | None; it does not schedule, execute, call a provider or prove publication |
| `POST /api/v1/change-requests/{id}/reject` | `approvals:approve`; records rejection and closes the request | None; it does not schedule, execute, call a provider or prove publication |
| `POST /api/v1/change-requests/{id}/schedule` | `dns:apply`; accepts one bounded object containing exactly one future RFC3339 `scheduledFor`; atomically transitions only Approved to Scheduled, creates/resets the durable job and appends audit/workflow history | No inline provider side effect. A separately gated Manager worker may later claim the job when due |
| `POST /api/v1/change-requests/{id}/unschedule` | `dns:apply`; accepts zero body bytes; atomically transitions only Scheduled to Approved, clears timing and appends audit/workflow history | None |
| `POST /api/v1/change-requests/run-due` | `dns:apply`; accepts zero body bytes and explicitly scans due Scheduled requests when the scheduler flag is enabled; every scanned item is re-read and rechecked before execution starts | Compatibility path that may invoke the separate execution command. Per-item failure keeps the outer response at 200 but makes the completion audit a failure |
| `POST /api/v1/change-requests/{id}/execute` | `dns:apply`; accepts zero body bytes and requires the execution flag, idempotency and Approved or due Scheduled state; execution start atomically rechecks expected status, exact scheduled time and due eligibility, then globally reserves the execution key. A successful terminal manual retry with the same key and request path replays the retained response without another provider call; other reuse conflicts. Current code checks quorum only when a summary exists and stale diff only when its flag is enabled | Current lab/dev code may call the configured provider after the start transaction commits; the target fenced-Agent path remains a later cutover |

The workflow page exposes approval and execution as separate buttons and endpoints. B0002/T0375 brings request detail into the same bounded contract: approval is labelled and reported as approval only, rejection no longer claims requester notification, and the maintained intercepted browser test proves that neither path emits schedule, execute or run-due calls. T0366/T0378 subsequently pass a distinct real-API role journey at bounded UAT scope; T0378's v2 rerun adds a direct PowerDNS UDP/TCP answer after workflow execution without broadening the browser's own success claim.

T0374 records the historical manual-run contract and B0001/T0369 implement its bounded console/API-client parity. B0015 supersedes only the dispatch part: scheduling still has no inline provider effect, but it now atomically persists timing/history plus a durable job. When the scheduler, DNS-execution and worker flags are all enabled, the Manager claims and executes due jobs automatically; otherwise an operator uses the authorized `run-due` compatibility scanner or separate due execute operation. Claims have expiring tokens, a stable execution key, per-zone ordering, bounded retry and dead-letter/reconciliation state. Manual successful terminal execution retries replay the retained response for the same request path; scheduler batch reuse and all other execution-key reuse remain conflict-only.

In API mode the console also treats ordinary 200, status 0, 408, 5xx and contradictory 2xx outcomes as unverified until a GET observes the exact requested state (and the same scheduled instant for schedule). It never retries the mutation during reconciliation. Definitive 4xx errors use sanitized copy. Only the affected request remains locked, but the lock exists only in component memory and is lost on reload/restart. B0015 passed a fresh 23-migration PostgreSQL project with automatic execution, migration backfill, unexpired-claim preservation, expired-claim recovery, audit/log scanning and exact cleanup. T0370 independent acceptance, T0371 stable regression and T0372/T0378 real-role UAT are Done at bounded scope. Approval/rejection response replay, scheduler batch response replay, long-running claim heartbeat, Agent-only writer cutover, dnsdist/Unbound/fleet observation and production writer-path gaps remain open.

## 5. DNS deployment state

| State | Entry evidence | Allowed exits |
|---|---|---|
| Queued | desired generation, workflow/audit transition, deployment ledger and outbox committed atomically | Applying, DeadLetter, Cancelled before claim |
| Applying | valid Agent claim/fence and attempt started | Verifying, Failed |
| Verifying | write result plus primary read-back pending/evaluated | Converging, Active, Drifted, Failed |
| Converging | primary correct; required propagation not complete | Active, Degraded, Failed |
| Active | required evidence agrees with desired state | Drifted, Superseded |
| Degraded | desired state is present but required quorum/path/SLO evidence is incomplete | Active, Drifted, Failed, Superseded |
| Drifted | observed state conflicts with approved desired state | remain observed/alerted; Superseded only when a newer approved repair/recovery generation becomes active |
| Failed | bounded apply/verification attempt failed with immutable reason/evidence | Superseded only when a newer recovery deployment becomes active |
| DeadLetter | delivery attempt budget exhausted or poison task disposition recorded | Superseded only by an explicitly linked replacement task/generation |
| Cancelled | authorized cancellation before an Agent claim | terminal |
| Superseded | a newer deployment is Active for the same zone lineage | terminal |

There is no target `RolledBack` deployment transition. Forward recovery creates a new desired generation and newer effective serial with a valid current or newer fence plus a `recovery_of` link; the original Failed/Drifted/Degraded deployment remains unchanged. Zone epoch advances only on writer ownership reassignment, and recovery epoch advances on restore/recovery-authority invalidation; ordinary content recovery does not increment either unnecessarily, but neither may decrease.

### 5.1 Delivery task and Agent inbox state

Manager outbox tasks move through `Pending -> Claimed -> Delivered`, with `Claimed -> RetryWait -> Claimed` for bounded retry and `Claimed/RetryWait -> DeadLetter` after poison/exhaustion disposition. A replacement marks the old task `Superseded`; it never deletes attempt history.

Agent inbox entries move through `Received -> Applying -> Completed` or `Received/Applying -> Rejected`. Duplicate completed delivery returns the recorded result. When the 1,024-entry capacity is reached, only Manager-acknowledged terminal entries may be compacted toward 768 retained entries; cumulative count, time and a chained SHA-256 diagnostic summary remain. Unresolved, unacknowledged, corrupt or claim-bearing evidence is not pruned. A rejected stale, wrong-scope, expired, downgraded, or invalid-signature envelope is durable evidence and is never silently retried as authorized work.

## 6. Machine-automation lane

ACME DNS-01 uses a distinct principal and policy-preapproved lane limited to `_acme-challenge` TXT values in explicitly scoped zones. Present, check and exact-value cleanup remain independently audited. This lane does not grant general records, zone, workflow, topology or DNSSEC mutation rights.

Machine work still uses complete RRset preservation, idempotency and observed verification. Short challenge TTL and bounded expiry do not bypass writer fencing or audit.

## 7. Deployment evidence

Every attempt must retain at least:

- task, deployment, request and zone identifiers;
- node identity and certificate identity;
- schema/protocol/canonicalizer versions;
- zone epoch, fencing token and generation;
- expected zone generation/hash, resulting desired-zone hash and affected per-RRset before/after hashes;
- timestamps and bounded attempt number;
- primary write and read-back evidence;
- effective/observed serial;
- authoritative and resolver-path probe evidence;
- required-secondary status;
- final classification and sanitized error;
- recovery relationship where applicable.

## 8. Failure semantics

| Failure | Required behavior |
|---|---|
| Manager unavailable before claim | No new mutation; last verified DNS continues |
| Agent unavailable | Task remains durable and visible; no alternate unfenced writer |
| Signature/expiry/node/zone mismatch | Reject without mutation and audit security failure |
| Expected-before mismatch | Do not overwrite; report drift/conflict |
| PowerDNS unavailable before write | Retry according to bounded policy |
| PowerDNS succeeds then Agent crashes | Duplicate task is read back and converged idempotently |
| Multi-RRset call times out | Remain Verifying while bounded read-back determines the effective result; do not blindly repeat or mark Active |
| Multi-RRset partial application | Record contradictory RRsets as Drifted/Failed and issue an explicitly linked newer forward-recovery generation; never inverse-patch |
| Primary correct, secondary stale | Converging/Degraded according to quorum policy, not false Active |
| Health/read-back/query failure | Do not mark Active; issue forward recovery when required |
| Poison task | Stop bounded retries and move to dead-letter evidence |
| Stale writer after lease/epoch change | Local Agent/gateway rejects the durable high-water mark; successor lease is non-overlapping; reassigned secondaries reject the old primary's transfer/NOTIFY identity |

## 9. Drift policy

Drift categories include missing expected RRset, unexpected RRset, value/TTL mismatch, serial/transfer lag, DNSSEC mismatch, ownership/fence violation and resolver-path disagreement. Every classification records desired and observed hashes without exposing secret data.

Automatic repair is denied by default. It may be enabled only for explicitly classified low-risk zones/records with an approved standing policy. High-risk unexpected data, delegations, infrastructure names, DNSSEC state and ownership violations require human approval.

## 10. Current implementation difference

At `dd8d647`, the schema has Manager record sets/values and node desired state but no monotonic DNS generation, expected/desired/observed hashes, zone/recovery epoch, fencing token, complete delivery protocol or drift store. The B0010 candidate adds sibling-preserving compatibility projection. The B0011 candidate adds a workflow-only provider-dispatch outbox that commits the execution ledger, approved provider payload and Manager desired projection before synchronous dispatch. Migration 025 retains the single current provider attempt from `dispatching` to success, known failure, or ambiguous outcome; startup recovery does not invent a pre-dispatch attempt and never replays an in-flight call. Commit `4767cbe` stores synchronous workflow provider read-back evidence inside execution-result JSON; commit `11297e7` uses the same exact RRset verifier for compatibility direct apply and rollback and persists rollback evidence. Migration 033 and commit `bb9a576` add a separate per-zone compatibility-provider reservation shared by direct/workflow/rollback records, compatibility zone paths and ACME present/cleanup. The reservation serializes with first change-set opt-in, requires exact state and Manager zone-metadata hashes, and quarantines uncertain results without retry. Commit `c68820b` plus migrations 034–035 add authorized unresolved inventory, exact same-provider success reconciliation, an append-only actor/reason/idempotency ledger and deterministic historical metadata-hash repair. Commit `7bfe00b` and migration 036 add DNSSEC enable/disable to the same fence, bind canonical DNSSEC and Manager zone-metadata hashes, require exact provider DNSSEC status plus zone read-back, and retain successful API data for exact read-only idempotent replay. Commit `c4c633c` brings governed workflow zone creation into the reservation after `RecordExecutionStart` atomically creates the Manager zone and stores its generated UUID in the resolved outbox; commit `88b413d` preserves the nullable audit-user UUID boundary for system actors. Mismatch, read-back failure and local finalization uncertainty remain quarantined, and no provider mutation is retried. Migration 026 separately adds a narrow terminal-result channel: the Agent persists one outbound result keyed by the verified desired-state nonce, retries it before newer reconciliation, and Manager deduplicates exact per-node replays. Migration 027 retains every newly issued Manager desired-state envelope append-only and binds identified results to the authenticated node plus issued config version; expansion backfills only the one pre-027 latest envelope still provable. Commit `da94092` adds a bounded Agent-local receipt ledger with `received`, `applying`, `completed` and `rejected` states; config/content binding; restart resumption; exact replay; and retained result/acknowledgement evidence before later work. Migration 028 and commit `304b7ec` add a positive monotonic per-node Manager issuance generation, bind it into signed envelopes and append-only history, reject stale latest-projection replacement, and persist the Agent's node-wide high-water with the receipt before mutation. Older, reused, and generation-zero-after-positive deliveries fail closed; exact retained terminal replay is a no-op. Commit `142f0f3` and migration 037 add an opt-in signed per-zone delivery-fence projection for already-managed zones: the Manager binds exact zone generation/hash, initial epochs, a same-node monotonic token and the envelope window, revalidates them at final persistence, and the Agent durably rejects stale/reused/downgraded values before mutation. This remains control-channel anti-replay metadata rather than the target PowerDNS-enforced renewable writer lease or a separate observed-state/drift schema.

Migration 029 and commit `fe8ea40` add the first asynchronous claimed desired-state transport. Issuance transactionally creates a per-node task; the Agent claims the oldest eligible generation, and a fixed five-minute lease plus deterministic retry/backoff prevents newer generations overtaking active older work. Manager retains only the claim-token hash. Re-claim rejects the late token, exact terminal response replay is idempotent, and five lease expirations quarantine poison work in `dead_letter` before releasing the next generation. A reported terminal success or failure is an acknowledged delivery rather than a poison retry. Upgrade backfill deterministically marks a matching historical apply delivered, the latest remaining issuance pending and older unapplied history superseded.

Migration 030 and commit `a1762f7` add a Manager-only operator surface for that quarantine. `nodes:read` can list a bounded sanitized task projection; `nodes:desired_state` plus an idempotency key and retained reason can either reset a current dead letter to pending attempt zero or terminally supersede it. The task transition, append-only disposition row and hash-chained audit append are transactional. Claim tokens/hashes are absent from the API and audit. This is explicit authorization and evidence, not proof that an earlier Agent did or did not activate the generation.

Commit `7a6a469` makes an active claim renewable without changing the schema. A node-authenticated request must present the exact live task and raw token; Manager compares only its retained hash, assigns a new absolute five-minute expiry and appends a redacted old/new-expiry audit in the same transaction. Commit `ff01a66` adds the Manager time used for that lease to claim and renewal responses. The Agent subtracts Manager time from Manager expiry and roots the bounded result at local request start, producing a conservative monotonic deadline without comparing the two hosts' wall clocks. It rejects missing/malformed, non-positive, excessive and transit-expired windows; renewal must advance both Manager expiry and the local deadline. The Agent renews near half the remaining local lifetime, retries transient failures within the current lease, and cancels validation/service/DNS-probe work after actual ownership loss. It stops renewal before terminal acknowledgement. If loss occurs after promotion, the existing health-gate/rollback path runs; disabled or failed rollback can still leave uncertain local state.

Commits `747e3a3` and `00901ab` prevent another local false-success case. Real apply defaults to requiring an enabled health gate. The Manager validates, persists and Ed25519-signs `activationProbes` in each desired-state generation; after staged rendering but before active-file promotion or service action, the Agent requires at least one valid required delivered probe. At least one required result must exist and every required result must succeed after promotion. Last-known-good and terminal success are withheld otherwise. Restart recovery and active-version no-op delivery rerun the signed expectations; safe dry-run remains non-mutating and reports them as skipped. This is still a bounded activation check: the API caller supplies names/answers rather than the Manager deriving a desired RRset/hash/serial, extra answers do not fail subset matching, and the observer is the mutating Agent rather than an independent read-only component.

This task is not the table's target **zone writer lease**. Transport claim allocation and ordering remain node-wide and are not sent to PowerDNS. Migration 037 adds only an opt-in per-zone control-channel generation/hash/epoch/token projection plus Agent-local high-water; PowerDNS does not enforce it, epochs cannot transition, reassignment fails closed without a promotion ceremony, and Agent state is mode-`0600` but not rollback-resistant. The Agent deadline is independent of inter-host wall-clock skew. Commit `42353d0` compares Manager wall movement with process-local monotonic elapsed time at startup and claim/renewal; drift above five seconds latches those operations unsafe before storage mutation, fails readiness and exposes audit/metric/alert evidence. Commit `bf3f717` proves one live claim survives a scoped Manager-process restart against the same healthy PostgreSQL primary: a competing claim remains `204`, the safe task/status/attempt/hash-presence tuple is unchanged, and the original token renews. The clock baseline still resets on restart and sampling is not continuous, so UTC correctness, trusted-source health, multi-Manager consistency and database failover remain unqualified. Commit `0c95da6` permanently retires legacy unleased polling and identity-free/tokenless acknowledgement; the authenticated tombstone and invalid result remain audited no-store `410`/`409`, and no configuration restores them. Manager must be upgraded before Agent because the new Agent rejects a claim response without Manager time. An acknowledged inbox entry has its raw claim token purged, although pending acknowledgement still requires the token in local state for response-loss retry. Commit `0c7a428` automatically compacts only acknowledged terminal history at capacity and retains a same-file count/digest/time summary. It does not repair corrupt state, unresolved or unacknowledged work, ambiguous activation or rollback of that summary. The supported Manager task inventory and retry/supersede action do not implement those repair cases, PowerDNS writer fencing, independent observation, or forward recovery. Direct apply, ACME DNS-01, manual Agent commands and rollback remain outside the governed Agent delivery path. The remaining lifecycle model is target behavior, not implementation.
