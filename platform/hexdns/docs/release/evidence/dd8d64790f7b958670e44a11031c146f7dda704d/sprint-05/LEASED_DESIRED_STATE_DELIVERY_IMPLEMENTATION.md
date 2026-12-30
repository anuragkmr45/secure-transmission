# B0011 Leased Desired-State Delivery Checkpoint

## Scope and disposition

This record accepts a bounded implementation checkpoint for `HDNS-B0011`, not the complete ADR-0023/ADR-0024 delivery, writer-fencing or observation design. Implementation commit `fe8ea40` and route-baseline commit `e762062` add a per-node leased desired-state task and exact 183-route contract. Review-manifest commit `2324ad3` binds the initially reviewed implementation files. `HDNS-B0011` remains **In Progress**. Product, internal RC and production GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked pending a suitable initially empty ARM64 target and externally issued egress-denial evidence.

## Expected-red and review evidence

- The first Manager contract test failed because `POST /api/v1/agent/desired-state/claim` was absent; the migration test reported migration 029 absent; the Agent still called the compatibility GET endpoint and had no claim metadata.
- Review added fail-closed Agent validation for missing task ID/token/expiry/attempt/generation/nonce/config version. Existing fixtures with generation zero then failed, exposing that tests did not match the already-required positive production envelope; the fixtures were corrected rather than weakening validation.
- The route validator correctly rejected 182 after the new endpoint was added. Commit `e762062` advances the exact baseline to 183.

## Implemented Manager behavior

- Migration 029 creates `node_desired_state_delivery_tasks` over the immutable issuance ledger. Status is constrained to `pending`, `claimed`, `retry_wait`, `delivered`, `dead_letter` or `superseded`.
- New desired state, immutable issuance, latest projection, queue task and audit commit in the existing issuance transaction.
- `POST /api/v1/agent/desired-state/claim` authenticates only the node credential, returns the oldest eligible per-node generation, and returns HTTP `204` when no work is due.
- An active, pending or retrying older generation blocks newer work. The lease is fixed at five minutes; expiry uses deterministic exponential backoff/jitter and the fifth expired attempt becomes `dead_letter` before the next generation is released.
- The opaque raw claim token is returned once. Manager stores only its SHA-256 hash, compares it in constant time, and does not place the raw token in audit details.
- A new claim invalidates a late worker's prior token. A valid terminal result atomically marks the task `delivered` with config-apply, node-state and audit changes. Exact response-loss replay returns the retained result without another effective apply.
- A reported terminal failure is acknowledged as delivered. Poison retry/dead-letter therefore represents a worker that disappears without a terminal report, not repeated execution after an explicit failure.
- Upgrade backfill marks issuance with a matching historical apply delivered, the latest remaining unapplied issuance pending and older unapplied history superseded.

## Implemented Agent behavior

- Continuous reconciliation now claims with POST. HTTP `204` is successful idle state `no_desired_state`, not a Manager outage.
- Task ID, raw token, expiry and attempt are transport metadata tagged `json:"-"`; they are excluded from canonical desired-state JSON and its optional signature.
- Incomplete or malformed claim metadata fails before receipt, render, validation or mutation.
- The claim token is included in every terminal result path and is retained in the existing mode-`0600` pending-result state until Manager acknowledgement, so Agent restart or response loss retries the same terminal acknowledgement.

## Verification performed

- Focused and complete Manager tests passed, including active-lease exclusion, ordered retry, expiry/reclaim, invalid/tampered claim denial, late-worker rejection, exact terminal replay, poison dead letter and release of the next generation.
- Complete Agent tests passed after fail-closed claim-envelope validation, including POST/204 behavior, transport-metadata signature exclusion, response-loss retention and malformed-claim denial.
- Manager and Agent lint/vet passed. Migration-schema guards and the 183-route OpenAPI validator passed.
- `make lab-agent-secure-smoke` passed against fresh PostgreSQL with migration 029 and signed desired state. The persisted task was observed as delivered on attempt 1 with a retained token hash and delivery timestamp. The lab uses HTTP bearer node authentication and does not prove production mTLS.
- Final synchronization passed 38 canonical documents and 12 ADRs with zero warnings/errors, 526 tracker rows with 88 Done and zero Ready, 386/386 traceability, 121/121 validators, 183/183 OpenAPI routes, 13/13 version projections, 11/11 Compose renders, secret scan and diff hygiene.

## Exact committed-source frontend aggregate

The first in-sandbox preflight could not access the Docker socket and reported the PostgreSQL fixture absent. Outside the sandbox, Docker's tag index was inconsistent: inventory showed the exact approved image while direct inspection did not. Reasserting `postgres:16-alpine` to the already-local immutable ID `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` restored the tag; ID and `linux/arm64` platform were verified before execution. No substitute image was accepted.

Exact source `c3cdc0c0e600b801e83a1fd5315557e1676fe554`, containing implementation `fe8ea40`, route baseline `e762062` and synchronized evidence, passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-c3cdc0c0-98068`:

- all 29 Manager migrations on a fresh PostgreSQL volume;
- client and SSR production builds;
- lint with zero errors;
- 142/142 API/mock browser contracts with zero skipped, flaky or unexpected results;
- explicit opaque BFF session and Keycloak browser-bearer-free secure-cookie contracts;
- artifact, copied-output and browser-secret scans;
- Manager image `sha256:c64933bb5950152e14b6bc6d46336b2d0b3b9583a4539711022617ef707c909a`;
- frontend-quality image `sha256:42ea984c0876c4a5a995dac212739a67f4ca8ac7a9f55e66fd5c234028563783`;
- unchanged source fingerprint `d90b10a7fc306f71375f8fc46db8d90e83f747c23c96d62a5c618f0f46f37fe0`; and
- independent zero-container, zero-volume and zero-network project cleanup.

The retained mode-`0600` record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-c3cdc0c0-98068.json`, SHA-256 `75c79294ba9caaf4c8230239fe86ae90104bd8b5e742ddf3024a46918c689055`. This is same-daemon regression evidence, not T0398 clean-target import/offline qualification, live Keycloak, DNS publication, release or production evidence.

## Security, consistency and recovery boundary

- This is a **delivery lease**, not the ADR-0024 **zone writer lease**. PowerDNS never sees the token; a partitioned old writer is not fenced by it.
- Scope and ordering are per node, not per zone. One poison task can block all later work for that node until bounded dead-letter quarantine.
- The five-minute lease has no heartbeat or renewal. Expired work can be recovered only when a later claim request performs recovery.
- Until recovery/re-claim occurs, the original unexpired identity is still the database claim; after re-claim, the old token fails closed.
- There is no supported operator API/CLI to list, replay, discard or otherwise disposition dead letters.
- The compatibility GET and tokenless terminal-result path remain accepted. They can race a leased Agent and are not the production target.
- A pending raw token may exist in the Agent's permission-restricted state file. That file is not encrypted, hardware-backed or rollback-resistant.
- Direct apply, workflow PowerDNS dispatch, ACME DNS-01, manual Agent commands and rollback do not yet share this queue.
- No independent primary/secondary/resolver/client read-back proves serving convergence, and no newer-generation forward-recovery workflow is implemented.

## Remaining work

- supported dead-letter inventory, sanitized diagnosis and controlled replay/disposition;
- explicit Manager process-restart and longer failure-injection acceptance for the queue;
- per-zone sequence, zone/recovery epoch, non-overlapping writer lease and fencing enforced by the sole PowerDNS writer;
- rollback-resistant Agent anti-replay state and mandatory production mTLS/signature/expiry;
- common governed delivery across every mutation path;
- independent serving-state observation, drift reconciliation and newer-generation recovery; and
- production Agent container, activation broker, effective daemon read-back and serving-continuity evidence.

## Repository evidence

- `services/manager-api/migrations/029_node_desired_state_delivery_tasks.sql:1-94`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/internal/api/node.go:466-606`
- `services/manager-api/internal/store/store.go:654-668`
- `services/manager-api/internal/store/node_delivery_postgres.go:1-137`
- `services/manager-api/internal/store/node_postgres.go`
- `services/manager-api/internal/store/node_delivery_test.go:1-124`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go:75-166`
- `services/manager-api/internal/migrate/migrations_test.go`
- `services/manager-api/openapi/openapi.yaml:734-768`
- `services/agent/internal/enrollment/enrollment.go:70-72,210-252`
- `services/agent/internal/enrollment/enrollment_test.go:1-70`
- `services/agent/cmd/hexdns-agent/main.go`
- `services/agent/cmd/hexdns-agent/main_test.go`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_SAME_DAEMON_AGGREGATE`, `UNVERIFIED_OPERATOR_REPAIR`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.

Later current-state note: commit `a1762f7` and migration 030 supersede this checkpoint's statement that no Manager dead-letter inventory/disposition API exists. See `DESIRED_STATE_DEAD_LETTER_OPERATIONS_IMPLEMENTATION.md`. Claim renewal, Agent-inbox repair, proof of non-activation, per-zone fencing, independent observation and forward recovery remain open.
