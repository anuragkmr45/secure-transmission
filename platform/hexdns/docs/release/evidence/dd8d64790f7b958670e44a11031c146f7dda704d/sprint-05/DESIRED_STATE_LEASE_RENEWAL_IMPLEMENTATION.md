# B0011 Desired-State Lease-Renewal Checkpoint

## Scope and disposition

Commit `7a6a469` adds renewable ownership to the existing per-node desired-state delivery claim. It closes the specific fixed-lease gap recorded after migrations 029 and 030, but it does not complete `HDNS-B0011`, ADR-0023, per-zone writer fencing, or independent serving-state observation. `HDNS-B0011` remains **In Progress**. Product, release, RC and production GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked pending a suitable initially empty ARM64 target and externally controlled egress-denial evidence.

## Expected-red and review evidence

- Manager tests first failed to compile because no renewal response, Store method or route existed.
- Agent tests first failed to compile because the enrollment client and renewal coordinator did not exist.
- Exact route validation intentionally failed at 186 code routes versus the prior 185-route baseline, then passed after OpenAPI and the exact baseline advanced together.
- The first real PostgreSQL lab reached the new route but failed with SQLSTATE `42804`: PostgreSQL inferred the timestamp-plus-interval parameter as an interval. The Store now computes the absolute UTC expiry in Go and assigns it as `timestamptz`; the second clean lab passed.
- Final review found that stopping during an in-flight renewal could wait for the old lease deadline. `Stop` now cancels that request immediately, and a regression test proves prompt return.

## Implemented Manager contract

- `POST /api/v1/agent/desired-state/claim/renew` uses the existing node credential plus exact JSON containing only `taskId` and the opaque `claimToken`.
- The request is capped at 512 bytes. Both identities must be trimmed, non-empty and at most 128 characters. Unknown fields fail closed.
- Renewal succeeds only for the authenticated node's exact task while it is `claimed`, unexpired and bound to the SHA-256 hash of the supplied token. Wrong-token, cross-node and expired attempts return the same conflict class and cannot resurrect a lease.
- Manager extends ownership to an absolute time five minutes from its current UTC clock. The response contains only task ID and expiry; it never returns or rotates the claim token.
- The row lock, expiry update and redacted hash-chained audit append share one PostgreSQL transaction. Audit records task, delivery, generation, attempt and old/new expiry, but no raw token or token hash.
- No migration 031 is required. Migration 029 already defines the claim-token hash and expiry columns used by renewal.

## Implemented Agent behavior

- A leased delivery starts a renewal coordinator before signature/scope verification. Incomplete or already elapsed claim metadata fails before receipt or mutation.
- The first renewal is scheduled at roughly half the remaining lease. Transient failures retry within the still-current lease, with every request bounded by that expiry.
- A successful response must identify the same task and strictly advance the expiry. Invalid or non-advancing responses fail closed.
- Validation commands, service actions and configured DNS probes use the lease-aware context. Work is canceled only after the lease actually expires or Manager returns an invalid renewal, not after a single transient failure.
- Stopping reconciliation cancels an in-flight renewal promptly. The Agent stops renewal before sending the terminal apply result, avoiding renewal/result races.
- If ownership is lost after local promotion, the health gate is forced to failed and the existing configured rollback path runs. With automatic rollback disabled or rollback failure, local serving state can still be uncertain; the Agent does not claim a successful terminal acknowledgement.

## Verification performed

- Complete Manager and Agent suites passed, including exact API authorization/input/redaction cases, live/wrong/expired claim Store cases, enrollment-client contract, repeated renewal, transient-failure-to-expiry cancellation, prompt in-flight cancellation and a one-second validation that renews a 250-millisecond lease multiple times before one terminal result.
- Go formatting and vet passed for Manager and Agent.
- Strict OpenAPI parity passed 186/186; version parity passed 13/13; all 11 Compose profiles rendered with the existing 362 hardening findings still reported; API fixtures passed 18/18; all 121 validator self-tests passed.
- Log-redaction, security-hardening, audit-integrity, compliance, identity and repository secret smokes passed. These smokes repeatedly applied all 30 migrations to fresh PostgreSQL.
- Isolated project `hexdns_renewal_715b` applied all 30 migrations, enrolled a signed Agent, claimed and renewed a real task, proved the new expiry exceeded the old expiry, proved the database retained only a 64-character token hash, and proved exactly one renewal audit contained no token/hash fields. Signed desired-state verification, health gating and result reporting then passed.
- Both the initial diagnostic project `hexdns_renewal_715` and passing project `hexdns_renewal_715b` were removed with their volumes. Independent cleanup verification found zero labeled containers, volumes or networks. The security-smoke `lab` project also cleaned to zero resources.
- Exact committed source `eedefaca3ee1868acfc50e385832009d40c2b914` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-eedefaca-31764`. Fresh PostgreSQL applied all 30 migrations; client and SSR builds passed; lint covered 181 files with zero errors and 16 warnings; artifact and browser-secret scans passed; and 142/142 API/mock browser contracts passed with zero skipped, flaky or unexpected results. The opaque BFF-session and Keycloak browser-bearer-free cases remained green.
- Source fingerprint `266b5cae9a8b888f4a23d814363e5dc41478ebe3072553ec90ffd87f91f0927e` remained unchanged. The Manager image was `sha256:2e2184988960eb560cf75caf57f1d88a43d9ded435cb28a37c00002e3fe7a961`; the quality image was `sha256:8d3648c970dd185fb882d2963e6cf151b333e41f7b8d2e1e8e5fda5e6d078683`; PostgreSQL remained the approved `linux/arm64` image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`. The mode-`0600` retained JSON SHA-256 is `7c20b8942a2a3b6b1806d7452a131e197c81a19c65e526173c2e38dcd7d566f4`, and independent cleanup found zero project containers, volumes or networks. Duration was 354 seconds.
- The first image preflight stopped before product execution because Docker's local PostgreSQL tag was absent. The successful rerun restored that tag only after verifying the previously approved immutable ARM64 image ID and repository digest; no pull, floating tag or substitute image was accepted. This is same-daemon cross-cutting regression evidence, not T0398 clean-target qualification.

## Security and recovery boundary

- Renewal proves node-scoped transport ownership only. PowerDNS, Unbound and dnsdist do not receive or validate this lease, so it is not a per-zone epoch or writer-fencing token.
- Manager and Agent compare absolute times; production clock skew bounds and time-source failure behavior are not yet qualified.
- Legacy unleased GET and tokenless terminal-result compatibility remain accepted and can race the leased path.
- Agent state remains mode-`0600` but unencrypted and rollback-vulnerable. There is no supported Agent-inbox repair, proof that a prior worker did not activate, or independent provider/DNS read-back.
- Direct apply, workflow provider mutation, ACME DNS-01, manual Agent commands and rollback still do not share one Agent-only fenced writer path.
- A renewable node lease reduces long-running apply expiry but does not provide forward recovery, high availability, production scheduler proof or GA evidence.

## Repository evidence

- `services/manager-api/internal/api/node.go`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`
- `services/manager-api/internal/store/node_delivery_postgres.go`
- `services/manager-api/internal/store/node_delivery_test.go`
- `services/manager-api/internal/store/node_seed.go`
- `services/manager-api/internal/store/store.go`
- `services/manager-api/openapi/openapi.yaml`
- `services/agent/internal/enrollment/enrollment.go`
- `services/agent/internal/enrollment/enrollment_test.go`
- `services/agent/cmd/hexdns-agent/desired_state_lease.go`
- `services/agent/cmd/hexdns-agent/desired_state_lease_test.go`
- `services/agent/cmd/hexdns-agent/main.go`
- `services/agent/cmd/hexdns-agent/main_test.go`
- `scripts/dev/lab-agent-secure-smoke.sh`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_AUTHORIZATION`, `VERIFIED_AUDIT_REDACTION`, `VERIFIED_BROWSER_REGRESSION`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
