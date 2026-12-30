# B0011 Desired-State Dead-Letter Operations Checkpoint

## Scope and disposition

Commit `a1762f7` adds a bounded operator workflow for the per-node desired-state delivery queue. It closes the previously absent Manager inventory and explicit retry/supersede API, but it does not complete `HDNS-B0011`, ADR-0023, the target per-zone writer fence, or independent serving-state observation. `HDNS-B0011` remains **In Progress**. Product, release and production GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked for suitable initially empty ARM64 hardware and externally controlled egress-denial evidence.

## Expected-red evidence

- Store tests first failed to compile because the sanitized task projection, filter, disposition types, list operation and disposition operation did not exist.
- API tests first failed because neither operator route was registered and there was no response type to verify for claim-secret exposure.
- The first positive test helper attempted to reclaim in the same call that moved an expired claim into retry backoff. It was corrected to expire first and reclaim only after the bounded delay; production backoff was not weakened.
- Supersede setup initially allowed the final poison-expiry call to claim the already-existing newer task. The test now creates the replacement generation after quarantine so it tests supersede release without hiding an active lease.

## Implemented contract

- `GET /api/v1/nodes/{id}/desired-state-deliveries` requires `nodes:read`, accepts at most one exact `status` query, and returns at most 100 ordered sanitized task projections. Claim tokens and their hashes are not part of the type or response.
- `POST /api/v1/nodes/{id}/desired-state-deliveries/{taskId}/disposition` requires `nodes:desired_state`, an `Idempotency-Key`, exact JSON, one of `retry` or `supersede`, and a trimmed 10..512-character control-free reason.
- Only a task currently in `dead_letter` can be dispositioned. A concurrent or repeated operation fails with `409`; unknown node/task identity fails without mutation.
- `retry` returns the task to `pending`, makes it immediately eligible, resets the attempt counter to zero, and clears claim, error and terminal timestamps. The next Agent claim begins at attempt one under the normal bounded policy.
- `supersede` terminally marks the quarantined task `superseded` without replaying it. This releases a newer generation without deleting history.
- Neither action proves whether a prior Agent activated the configuration. The reason is evidence of an operator decision, not independent DNS observation. Safe retry still requires external diagnosis.

## Database and audit behavior

- Migration 030 creates append-only `node_desired_state_delivery_dispositions` history with exact action/status constraints, bounded reason, actor identity, idempotency key and timestamp.
- A composite foreign key binds every disposition to the exact `(task_id, node_id)` pair. Update and delete triggers reject mutation of disposition evidence.
- Task transition, disposition insert and hash-chained audit append share one PostgreSQL transaction.
- Audit before/after values include task, node, delivery, generation, status, action and reason only. Raw claim tokens and claim-token hashes are excluded.

## Verification performed

- Focused expected-red coverage and the complete Manager test suite passed, including authorization, exact-query/body rejection, missing idempotency, sanitized inventory, retry reset, repeated-operation conflict, supersede release, validation bounds and audit redaction.
- The complete Manager and Agent suites, Manager/Agent vet, pinned formatting, strict 185/185 OpenAPI route parity, 13/13 version parity, 11/11 Compose render, log-redaction, security-hardening, audit-integrity, compliance, identity and repository secret checks passed.
- The final isolated project `hexdns_deadletter_715b` applied all 30 migrations to fresh PostgreSQL. A signed Agent enrolled and completed one leased delivery; a second disposable task was advanced to the same constrained quarantine state covered by the five-expiration unit tests. Public Manager APIs returned one secret-free dead letter and reset it to pending attempt zero. PostgreSQL retained exactly one matching immutable disposition row and one sanitized audit event.
- Project cleanup removed every `hexdns_deadletter_715b` container, volume and network. The separate security-smoke `lab` project was also removed after its passing run.
- Exact committed source `2b6df7c6377bb427827a8ad86db25d586b5f3e02` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-2b6df7c6-16522`. The aggregate applied all 30 migrations, built client and SSR artifacts, linted 181 files with zero errors and 16 warnings, passed artifact/browser-secret scans, and passed 142/142 API/mock browser contracts with zero skipped, flaky or unexpected results. The opaque BFF-session and Keycloak browser-bearer-free cases remained green.
- The run retained mode-`0600` JSON SHA-256 `9dd7cd7bf3b42e6123288cfec2af9fc50ae71f306a3a7c0b12312b8d49914e7c` with source fingerprint `28aff31a702e9d4951e23eb70286547e1755a17f7916e623ac6d3b0b9a4fbbba`, Manager image `sha256:252ec5a41591e3bcefe52e4bafdd8f16ebc3e076d5e5b58db93afd31fe9f1fa7`, quality image `sha256:ef43c1872f503c1736fc05a7c55df292b2dfff6e350202df1dc70b69e3599f3f`, and PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` on `linux/arm64`. Source remained unchanged, built-in cleanup reported zero resources, and the independent cleanup verifier found zero labeled containers, volumes or networks.
- The first image attempt stopped before product execution when the local PostgreSQL tag was temporarily absent. The repository gate subsequently approved the same already-recorded immutable ARM64 image ID; no alternate or floating substitute was accepted. This same-daemon aggregate is regression evidence, not the deferred T0398 clean-target qualification.

## Security and recovery boundary

- This endpoint does not expose, accept or reconstruct a claim token. It cannot revive an active/claimed task and cannot override a current lease.
- Authorization is Manager-side. Browser visibility, if later added, cannot replace `nodes:read`/`nodes:desired_state` enforcement.
- There is no automatic replay, bulk retry, delete, task-body editing, Agent inbox repair, approval quorum, step-up authentication or serving-state proof.
- The fixed five-minute lease still has no renewal. Legacy unleased GET/tokenless acknowledgement can still race the leased path.
- Ordering and recovery remain per node rather than per zone. PowerDNS does not validate this transport lease, Agent state remains rollback-vulnerable, and direct apply/workflow/ACME/rollback do not share an Agent-only fenced writer path.
- Independent primary/secondary/resolver/client observation and newer-generation forward recovery remain absent.

## Repository evidence

- `services/manager-api/migrations/030_node_desired_state_delivery_dispositions.sql`
- `services/manager-api/internal/store/node_delivery.go`
- `services/manager-api/internal/store/node_delivery_postgres.go`
- `services/manager-api/internal/store/node_seed.go`
- `services/manager-api/internal/store/node_delivery_test.go`
- `services/manager-api/internal/api/node.go`
- `services/manager-api/internal/api/node_delivery_operations_test.go`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/openapi/openapi.yaml`
- `scripts/dev/lab-agent-secure-smoke.sh`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_AUTHORIZATION`, `VERIFIED_AUDIT_REDACTION`, `UNVERIFIED_BROWSER_UI`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
