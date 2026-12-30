# B0011 Desired-State Generation High-Water Checkpoint

## Scope and disposition

This record accepts a bounded implementation checkpoint for `HDNS-B0011`, not the complete ADR-0023/ADR-0024 delivery and fencing design. Implementation commit `304b7ec` adds a monotonic per-node Manager generation and Agent-local highest-seen generation. Review-manifest commit `766a39b20b1d9ab3167526fa7e11b43f2c287dc0` binds the exact source used by the Docker aggregate. `HDNS-B0011` remains **In Progress**. Product, release, RC and GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked pending a suitable initially empty ARM64 target and external egress-denial evidence.

## Expected-red and review evidence

- Manager tests first failed because the desired-state API/model had no generation and migration 028 did not exist.
- Agent tests first failed because desired state, inbox entries and durable state had no generation/high-water fields or stale-generation error.
- Senior review found a second failure mode after the first implementation: replay of an exact older terminal delivery was identified as a duplicate but still entered the apply path and failed its terminal-state transition. The regression applied generations 2 and 3, replayed generation 2, and failed before the correction.
- The correction makes an exact retained terminal replay a persisted `delivery_already_terminal` no-op. It performs no render, activation, new terminal report or high-water rollback; retry requires a newly issued generation.

## Implemented Manager behavior

- Migration 028 adds `generation` to the latest node desired-state projection and append-only issuance ledger, a unique `(node_id, generation)` constraint, and `node_desired_state_generations` as the durable per-node allocator state.
- Existing retained deliveries receive deterministic positive generations ordered by `created_at, id`; their retained JSON and the corresponding latest projection are updated before the append-only triggers are restored.
- The PostgreSQL allocator atomically creates generation 1 or increments the node counter. Allocation happens before signing, so allocation gaps are allowed when later preparation or persistence fails.
- The generated nonce and positive generation are included in the canonical envelope before signing. Nonce generation, allocation or signing failure now fails preparation instead of silently storing a weaker envelope.
- The latest projection accepts only a strictly higher generation. A stale concurrent upsert returns conflict while the already-retained newer projection remains unchanged.
- Every successfully stored issuance retains its generation with the immutable delivery envelope and audit event in the existing PostgreSQL transaction.

## Implemented Agent behavior

- The Agent binds each receipt identity to generation, config version and canonical content hash.
- A positive generation below the durable high-water is rejected before disk inspection, rendering, staging, service action or DNS probe. A different identity at the same generation also fails closed.
- A legacy generation-zero envelope is accepted only while the high-water is zero. Once any positive generation is accepted, later generation-zero input is stale.
- The new generation and inbox receipt are saved together through the existing mode-`0600`, file-sync, atomic-rename and directory-sync state path before local mutation. A failed accepted generation remains the high-water; retry must use a newer Manager issuance.
- Signed or expiry-enforced operation requires a positive generation. Signature verification therefore binds the generation when the secure desired-state profile is enabled.
- State validation rejects negative high-water values, duplicate positive generations and retained generations above the high-water. Diagnostics expose the high-water number but not delivery IDs, content hashes or retained results.

## PostgreSQL and full verification

- Migration 028 applied after all earlier migrations in an isolated Manager PostgreSQL environment. The resulting schema had non-null generation columns, unique per-node generation history and restored update/delete denial triggers.
- A rollback-only PostgreSQL transaction exercised the exact allocator/projection SQL: allocations returned 1 then 2; a stale generation-1 projection upsert returned zero rows; generation 2 and config `generation-v2` remained current; the transaction was rolled back.
- Complete Manager and Agent suites, formatting/format-check, lint/vet, Manager and Agent builds, focused signature/generation and historical-terminal-replay regressions, security hardening, audit integrity, compliance, identity, log-redaction and secret scanning passed.
- Repository contract, documentation and tracker gates passed before the final documentation synchronization: OpenAPI routes 182/182, versions 13/13, Compose renders 11/11, 38 canonical documents, 12 ADRs, tracker traceability 386/386 and validator suite 121/121. The 362 known runtime-hardening warnings remain open rather than suppressed.

## Exact committed-source frontend aggregate

Exact source `766a39b20b1d9ab3167526fa7e11b43f2c287dc0`, containing implementation commit `304b7ec`, passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-766a39b2-73883`:

- all 28 Manager migrations on a fresh PostgreSQL volume;
- client and SSR production builds;
- lint across 181 files with zero errors and 16 warnings;
- 142/142 browser contracts with zero skipped, flaky or unexpected results;
- explicit opaque BFF-session and Keycloak browser-bearer-free tests;
- artifact, copied-output and browser-secret scans;
- Manager image `sha256:44413a796cdc3f217d99530337b0f0463849bd8fe8f7817447248942e23b6e02`;
- frontend-quality image `sha256:db7f571f4d810fbc49cad82c893c131adf4481fc19c3d1f227d46e905e70d5f1`;
- PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` on `linux/arm64`;
- unchanged source fingerprint `b020bc6a63970ccee0c6a2d082a53f497adcfc3603235eeeef871d4ac1e1248b`; and
- zero labeled project containers, volumes or networks under independent cleanup verification.

The retained mode-`0600` record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-766a39b2-73883.json`, SHA-256 `f7b55c315a9f09ab68f98cad215b4d552297dc680f1ac14f316d2fd8d8d674d2`. This is same-daemon regression evidence, not T0398 clean-target artifact-import, cold-cache rebuild, release or production evidence.

## Security, consistency and recovery boundary

- The implemented counter and high-water are per node, not per zone. They do not implement the planned zone generation, zone/recovery epoch, writer lease or fencing token.
- The Manager allocator transaction is separate from desired-state projection/ledger storage. Gaps are safe and expected, but there is no single transaction spanning allocation through Agent delivery.
- The local high-water is durable against ordinary process restart but is not encrypted, hardware-protected or rollback-resistant. A privileged administrator, state-file restore or host rollback can lower it.
- The current signature/expiry/mTLS controls remain optional in the default profile. Legacy generation zero remains a compatibility path only before the first positive high-water.
- The latest Manager projection rejects a stale concurrent replacement, but direct apply, workflow PowerDNS mutation, ACME DNS-01, manual Agent commands and rollback do not yet share one fenced per-zone delivery protocol.
- No leased Manager-to-Agent task, inbox prune/repair/dead-letter operation, independent PowerDNS/DNS-client observer, drift reconciliation or newer verified generation forward-recovery workflow is implemented.

## Remaining work

- per-zone generation and expected-before hash concurrency across complete zone change sets;
- signed zone/recovery epochs, writer lease and fencing token enforced by the only PowerDNS writer;
- rollback-resistant high-water or an accepted recovery-authority ceremony after host/state restore;
- leased asynchronous Manager delivery with bounded retry, poison/dead-letter disposition and operator repair;
- mandatory production mTLS/signature/expiry and removal of legacy identity/generation compatibility;
- independent provider, authoritative-secondary, resolver and client observation; and
- common governed delivery plus newer-generation forward recovery across every mutation path.

## Repository evidence

- `services/manager-api/migrations/028_node_desired_state_generations.sql:1-88`
- `services/manager-api/internal/api/node.go:366-422`
- `services/manager-api/internal/store/node_postgres.go:369-411`
- `services/manager-api/internal/store/node_postgres.go:890-1003`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go:174-229`
- `services/manager-api/internal/migrate/migrations_test.go:13-176`
- `services/agent/internal/state/inbox.go:19-148`
- `services/agent/internal/state/state.go:19-39`
- `services/agent/cmd/hexdns-agent/main.go:402-428`
- `services/agent/cmd/hexdns-agent/main.go:787-815`
- `services/agent/cmd/hexdns-agent/main.go:1209-1214`
- `services/agent/cmd/hexdns-agent/main_test.go:471-563`
- `services/agent/internal/state/state_test.go:174-218`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_SAME_DAEMON_AGGREGATE`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_ROLLBACK_RESISTANCE`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
