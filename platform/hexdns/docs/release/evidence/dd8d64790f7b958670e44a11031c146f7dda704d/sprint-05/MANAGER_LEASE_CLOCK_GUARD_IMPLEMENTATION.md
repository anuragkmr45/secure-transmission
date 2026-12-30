# B0011 Manager Lease Clock-Guard Checkpoint

## Scope and disposition

Implementation commit `42353d0` adds a bounded process-local time guard to Manager's Agent desired-state claim and renewal paths. Manager takes one combined wall/monotonic sample at startup and each lease operation. If wall movement differs from monotonic elapsed time by more than five seconds, the monotonic source regresses, or a source is invalid, Manager latches the guard unsafe for the remaining process lifetime. Claim and renewal then return audited no-store `503 AGENT_LEASE_TIME_UNSAFE` before delivery-state mutation; readiness fails, `hexdns_agent_lease_clock_safe` becomes `0`, and operations expose a critical alert. `HDNS-B0011` remains **In Progress**. Product, release, RC and GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked.

## Expected-red evidence

- Tests were added first for bounded normal progress, forward and backward jumps, monotonic regression, invalid sources, latch behavior, unchanged delivery state, redacted audit, no-store `503`, readiness, metric and critical alert behavior.
- The first authorized `make test-manager` run failed to compile only because `agentLeaseClock`, its constructor/status/error contract and the `Server.agentLeaseClock` field did not yet exist.
- After implementation, the full Manager suite and the complete cross-cutting source, contract, security and runtime gates passed.

## Implemented contract

- `systemAgentLeaseClockSample` calls `time.Now()` once and derives both the wall value and Go monotonic reference from that same sample; scheduler delay between separate reads cannot create a false jump.
- The first startup sample establishes a process-local baseline. Later calls compare wall elapsed time with monotonic elapsed time under a mutex. Drift above the fixed five-second tolerance, monotonic regression, zero values, nil source or invalid tolerance sets a latched unsafe state.
- Both Agent claim and renewal obtain guarded time before calling the store. Unsafe time therefore cannot expire/reclaim a task, increment an attempt, rotate a claim token or extend a lease.
- Unsafe requests append redacted `node.desired_state.lease_time_denied` audit evidence and return no-store `503 AGENT_LEASE_TIME_UNSAFE`; raw claim material is not logged or returned.
- Unsafe status makes `/readyz` return no-store `503`, emits `hexdns_agent_lease_clock_safe 0`, and creates the critical `AgentLeaseClockUnsafe` operations alert. A normal fresh lab asserts the gauge is `1`.
- OpenAPI documents the additional `503` for claim and renewal.

## Verification performed

- Expected-red Manager compile failure was followed by a complete green Manager suite. The Agent suite, Manager/Agent `go vet`, formatting, strict 186/186 OpenAPI parity, 13/13 version checks, 11/11 Compose renders, 18/18 API fixtures, log redaction, security hardening, audit integrity, compliance, identity and secret gates passed.
- A fresh scoped service-health lab applied all 30 migrations, verified migration-027 upgrade/backfill and append-only guards, observed `hexdns_agent_lease_clock_safe 1`, enrolled an Agent, pinned desired-state signing trust, applied a signed leased delivery, retained exact replay, and rejected unissued and mismatched reports. Scoped teardown plus independent cleanup found zero project containers, volumes or networks.
- Exact reviewed source `3211c0e84f61fec1bc7bd6b060dae87738f4e858` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-3211c0e8-13629`. Fresh PostgreSQL applied all 30 migrations; client and SSR builds passed; lint covered 181 files with zero errors and 16 warnings; artifact/browser-secret scans passed; and 142/142 API/mock browser contracts passed with zero skipped, flaky or unexpected results.
- The exact browser aggregate retained the requested BFF boundary: the browser held only the opaque session cookie, OIDC presented Keycloak, and browser requests/storage remained bearer-free. Keycloak access and refresh token custody stayed server-side in the BFF candidate.
- Source fingerprint was `fb9bb983c7b798b5e6f8446b7fe3576f56d0d4004efa30fdb859041835f4e065`. Manager image was `sha256:33c2832931d48defe55ed70bd91e8b778d479df6959183276edd8aa4b2f2d975`; quality image was `sha256:31f36646599ec5f558b9f9d1b8cb2ae657ada123ee34d103e7304967425462e2`; PostgreSQL was approved `linux/arm64` image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Retained mode-`0600` JSON `.hexdns-airgap-work/frontend-quality-evidence/t0395-3211c0e8-13629.json` has SHA-256 `2d0066492ffc1844334f787d7417a9e116a21dd21464ac7e6a3073f5f44034ec`; duration was 366 seconds. Built-in and independent cleanup found zero project and runner resources.

## Security and recovery boundary

- This detects abrupt change relative to one Manager process; it does not prove UTC correctness, NTP/PTP source identity, uncertainty, leap handling, boot-time accuracy or external trusted-time health.
- The baseline and latch are memory-only. A restart establishes a new baseline and therefore is not an accepted recovery ceremony or rollback-resistant time proof.
- Each Manager instance has an independent baseline. This does not establish multi-Manager time consensus, database-primary time authority or failover fencing.
- Clock movement is sampled on Agent claim/renewal, not continuously. TLS, OIDC, sessions, desired-state signature expiry, workflow scheduling, DNSSEC signing and other time-sensitive paths do not use this guard.
- The fixed five-second tolerance is not yet a signed production policy or independently qualified against the target operating system, hypervisor and time service.
- This protects node-scoped transport lease timestamps. It is not a per-zone writer fence, PowerDNS enforcement, quiescence proof, prior non-activation proof or independent DNS observation.

## Repository evidence

- `services/manager-api/internal/api/agent_lease_clock.go:9-115`
- `services/manager-api/internal/api/agent_lease_clock_test.go`
- `services/manager-api/internal/api/node.go:556-630`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go:320-402`
- `services/manager-api/internal/api/server.go:698-715`
- `services/manager-api/internal/api/ops.go:263-267`
- `services/manager-api/internal/api/ops.go:543-548`
- `services/manager-api/internal/observability/observability.go:120-132`
- `services/manager-api/internal/observability/observability.go:204-215`
- `services/manager-api/openapi/openapi.yaml:780-813`
- `scripts/dev/lab-service-health-smoke.sh:183-189`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_LAB`, `VERIFIED_PROCESS_LOCAL_CLOCK_JUMP_GUARD`, `VERIFIED_BROWSER_REGRESSION`, `UNVERIFIED_TRUSTED_TIME`, `UNVERIFIED_RESTART_RECOVERY`, `UNVERIFIED_MULTI_MANAGER_TIME`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
