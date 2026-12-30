# Agent Per-Zone Delivery-Fence Implementation

## Scope and disposition

Commit `142f0f39a302b972084d08390a9567af6f38b607` adds an opt-in, signed per-zone anti-replay fence to Manager-issued Agent desired state. A fence binds one already-managed zone identity, canonical name, desired generation/hash, fixed initial zone/recovery epochs, monotonically increasing token, assigned node, and the desired-state validity window. The Agent persists a per-zone high-water before local mutation and rejects a stale generation, epoch, recovery epoch, token, or changed hash at the same generation.

Classification: `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_RUNTIME`, `PARTIAL`.

`HDNS-B0011` and `HDNS-B0013` remain **In Progress**. This checkpoint is a Manager-to-Agent control-channel anti-replay fence. It is not a renewable PowerDNS writer lease, a node-local writer-gateway fence, cross-node promotion, stale-primary exclusion, independent serving observation, rollback-resistant Agent state, or newer-generation forward recovery. Product, release, RC and GA remain **NO-GO / UNVERIFIED**.

## Expected-red and senior-review evidence

The slice began with failing API, store, Agent-state and migration tests for the absent contract. The first green implementation was then reviewed separately for concurrency, transaction boundaries, error semantics and rollback behavior.

Senior review found two defects and added expected-red regressions before correction:

1. A zone projection could advance after token allocation but before the desired-state projection and issuance/task transaction committed. The Seed and PostgreSQL stores now revalidate the actual node role, assigned node, zone generation/hash and sequence under the final persistence transaction. A stale projection returns no desired-state or delivery side effect; safe allocation/generation gaps may remain.
2. A final-persistence stale fence was mapped to the generic record-conflict response. The API now retains the specific `409 NODE_ZONE_DELIVERY_FENCE_STALE` boundary without exposing zone content or internal database detail.

Evidence:

- `services/manager-api/internal/api/node_zone_delivery_fence_test.go:25-183`
- `services/manager-api/internal/store/node_delivery_test.go`
- `services/manager-api/internal/store/zone_change_set_postgres_integration_test.go`

## Manager and database behavior

- `zoneIds` is an explicit opt-in field on the existing desired-state request. Empty input preserves config-only delivery behavior.
- The Manager accepts at most 64 unique zone identities, resolves each to an already-managed positive zone generation/hash, requires its canonical name in `internalZones`, and requires `auth-primary` in both the enrolled node and requested desired roles.
- Fence issuance is denied unless desired-state signing and expiry enforcement are both enabled. The Manager supplies all fence fields; callers cannot choose an epoch or token.
- Migration 037 creates `zone_desired_state_delivery_fence_sequences`, with one permanently assigned node and positive epoch/recovery/token values per zone, plus an assigned-node index. It adds a non-null JSON-array projection to `node_desired_states`.
- PostgreSQL locks the node and each sorted zone, revalidates the exact desired generation/hash, creates token 1 or advances the existing same-node token, and rejects a different assigned node with an explicit promotion-required conflict.
- The fence validity window exactly equals the signed desired-state issue/expiry window. The fence is included in the canonical payload hash and Ed25519 signature and is retained in the latest desired-state projection, immutable issuance JSON and leased task delivery.
- The final desired-state persistence transaction repeats node/zone/sequence validation. This closes the allocation-to-persistence time-of-check/time-of-use window without pretending token allocation, signing and persistence are one transaction.

Evidence:

- `services/manager-api/migrations/037_node_zone_delivery_fences.sql:1-29`
- `services/manager-api/internal/api/node.go:333-543`
- `services/manager-api/internal/store/node_zone_delivery_fence.go:14-110`
- `services/manager-api/internal/store/node_zone_delivery_fence_postgres.go:13-144`
- `services/manager-api/internal/store/node_postgres.go`
- `services/manager-api/openapi/openapi.yaml`

## Agent behavior

- A delivered fence requires Agent signature verification, desired-state expiry enforcement, and `auth-primary` in both local and delivered roles.
- The Agent rejects malformed, duplicate/unsorted, out-of-scope or envelope-window-mismatched fences before retaining or applying the delivery.
- `ReceiveDeliveryWithZoneFences` clones current state, validates the normal per-node delivery identity/high-water, then atomically advances every supplied per-zone high-water only when each fence is monotonic.
- Reuse of the same or lower token, lower zone/recovery epoch, lower zone generation, a changed hash at the same generation, malformed retained state, or wrong scope fails before render, staging, activation, service action or DNS probes.
- The accepted per-node receipt and per-zone high-water are saved together through the existing mode-`0600`, file-sync, atomic-rename and directory-sync state path before local mutation.
- A config-only delivery does not erase existing per-zone high-water state.

Evidence:

- `services/agent/internal/enrollment/enrollment.go:50-96`
- `services/agent/cmd/hexdns-agent/main.go:919-952`
- `services/agent/cmd/hexdns-agent/main.go:1367-1391`
- `services/agent/internal/state/inbox.go:26-198`
- `services/agent/internal/state/state.go:19-39`
- `services/agent/internal/state/state_test.go:346-461`
- `services/agent/cmd/hexdns-agent/main_test.go:158-220`

## Verification

The following passed against exact implementation source `142f0f39a302b972084d08390a9567af6f38b607`:

- focused expected-red/green Manager API, Seed store, Agent state and PostgreSQL race tests;
- `make test-manager`, `make test-agent`, `make fmt`, `make fmt-check`, `make lint`, `make build-manager`, and `make build-agent`;
- `make lab-zone-change-set-qa`, including populated migration 031 through 037, stale fence between allocation and commit, exact no-delivery-side-effect rejection and zero run-owned resources;
- strict OpenAPI route parity `190/190`, version projections `13/13`, maintained Compose renders `11/11`, API fixtures `18/18`, validator self-tests `122/122`, security, audit, identity, redaction and secret gates;
- `make frontend-quality-all` as run `t0395-142f0f39-71653`: all 37 migrations, client/SSR builds, lint across 181 files with zero errors and 16 warnings, scans, and `142/142` browser/API/mock contracts with zero skipped, flaky or unexpected results. The opaque BFF-cookie and Keycloak browser-bearer/localStorage-free contracts remained green; and
- `make test-regression`: complete Manager/Agent suites, 18 API fixtures, live PowerDNS/Unbound/dnsdist UDP/TCP/refusal paths, Manager provider apply/delete, governed workflow publication, signed leased Agent apply, service-health/Manager restart, two-site HA and a fresh 61-scenario scheduler run across all 37 migrations.

Retained evidence identities:

- frontend aggregate: `.hexdns-airgap-work/frontend-quality-evidence/t0395-142f0f39-71653.json`
- frontend aggregate SHA-256: `6d3575b97810f764aa33c5f5585fb0fa21dcaa5153f581d66bb7f4d0c5cfea0c`
- scheduler regression: `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-142f0f39-1784232350-82150.json`
- scheduler regression SHA-256: `2f2833551b84707950cb1ee0d1336136bd36ce01c827c0104c8ddfe1a86d6ca0`
- source fingerprint: `4362762545029e0618197eda314c400d79622b081cd0e3d5dae6f19e17c069f3`
- Manager image: `sha256:816a56246491d25df3a985509d76e015d87c6bf14bc1a9afbae838fadf2f29fa`
- quality image: `sha256:735d434a14706717fb7ce3af1884aef1e3f1ceee0869f72602055b39b819eaa6`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

Docker Desktop removed the approved current fixtures and pinned Bun/Playwright bases between earlier aggregate phases. The approval guard failed closed. The two exact base digests were restored, current-source fixtures rebuilt to the same immutable IDs, and two stopped labeled containers temporarily prevented external image GC during the final aggregate. Those pins and all base-lab containers, networks and volumes were removed; `verify-project-cleanup.sh lab` passed. No repository test or approval guard was weakened.

## Explicit limitations and recovery boundary

- `zoneIds` is opt-in, so unfenced config-only desired states still exist.
- Epoch and recovery epoch start at 1 but there is no authorized transition or cross-node promotion protocol. Permanent node assignment intentionally fails closed.
- PowerDNS and the current Manager-direct compatibility writer do not receive or enforce this token. A partitioned prior node is not stopped by this control alone.
- The Agent high-water is durable across ordinary process restart but remains in the same plaintext mode-`0600` state file and is vulnerable to privileged rollback/restore.
- There is no renewable zone writer lease, non-overlap/hard-fence proof, node-local PowerDNS gateway, independent observer/quorum, fleet convergence, multi-Manager/database-failover agreement, or restart-persistent trusted time.
- Token/generation gaps are safe and expected after allocation followed by signing or persistence failure.
- There is no accepted newer-generation forward-recovery journey based on independently verified last-known-good DNS content.
- Mandatory production mTLS, signature/expiry defaults, supervised certificate renewal/reconnect/revocation and key custody remain separate B0013 work.

This checkpoint narrows replay and stale-delivery risk without satisfying the production one-writer-per-zone invariant.
