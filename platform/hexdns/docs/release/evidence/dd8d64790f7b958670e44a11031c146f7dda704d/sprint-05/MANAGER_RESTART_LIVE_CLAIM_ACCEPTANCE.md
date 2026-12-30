# B0011 Manager-Restart Live-Claim Acceptance

## Scope and disposition

Commit `bf3f717` adds a bounded laboratory regression for Manager-process restart while an Agent desired-state delivery has a live PostgreSQL claim. The test proves that restart does not increment the attempt, rotate or remove the retained claim hash, or make the task available to a second claimant. The original node credential and opaque claim token can renew the same task after restart, then complete the existing exact-result replay checks. `HDNS-B0011` remains **In Progress**. Product, release, RC and GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked.

## Expected-red evidence

- A validator contract was added first for the claim/restart/second-claim/renew order and exact pre/post PostgreSQL comparison.
- The focused validator failed because `lab-service-health-smoke.sh` did not restart Manager with a live claim or verify the retained task.
- After the lab implementation, the focused contract and the complete 122-test validator matrix passed.

## Implemented acceptance journey

- The existing service-health lab issues and claims a second signed desired-state generation, then verifies a five-minute Manager-authored lease.
- Immediately before restart it reads only a non-secret tuple: task ID, `claimed` status, attempt count and whether a claim-token hash is present. It never reads or prints the hash value.
- Only the scoped Compose `manager-api` container is restarted. PostgreSQL and DNS services continue running.
- The harness waits for Manager readiness and obtains a new administrative session; the Agent's existing node credential remains accepted.
- A second claim attempt returns empty HTTP `204`, proving the live task was not made stealable during restart.
- The non-secret PostgreSQL tuple must remain byte-for-byte identical after restart: same task, `claimed`, attempt `1`, hash present.
- The original opaque claim token renews the same task and advances its Manager-authored expiry. The existing result path then retains one durable apply result, returns the same result on exact replay, and rejects changed replay.

## Verification performed

- Expected-red focused validator: failed only because the restart acceptance journey was absent.
- Focused validator after implementation, `bash -n`, `git diff --check`, strict 186/186 OpenAPI parity, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, all 122 validator tests and secret scan passed. The existing 362 Compose runtime-hardening findings remain open.
- A fresh lab applied all 30 migrations, verified migration-027 upgrade/backfill and append-only guards, observed the safe Manager lease-clock metric, enrolled the Agent, completed one signed leased delivery, created a second live claim, restarted Manager, received `204` from the competing claim, matched the exact pre/post PostgreSQL tuple, renewed with the original token, and retained exact terminal replay plus rejection audits. Scoped teardown and independent cleanup found zero containers, volumes or networks.
- Exact committed source `bf3f71731c875f91a1c7222dbf1b191b3d9b3f1c` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-bf3f7173-27498`. Fresh PostgreSQL applied all 30 migrations; client and SSR builds passed; lint covered 181 files with zero errors and 16 warnings; artifact/browser-secret scans passed; and 142/142 API/mock browser contracts passed with zero skipped, flaky or unexpected results.
- The browser aggregate retained the BFF boundary: the browser used an opaque session cookie, OIDC presented Keycloak, and browser requests/storage remained bearer-free.
- Source fingerprint was `fb9bb983c7b798b5e6f8446b7fe3576f56d0d4004efa30fdb859041835f4e065`. Manager image was `sha256:33c2832931d48defe55ed70bd91e8b778d479df6959183276edd8aa4b2f2d975`; quality image was `sha256:31f36646599ec5f558b9f9d1b8cb2ae657ada123ee34d103e7304967425462e2`; PostgreSQL was approved `linux/arm64` image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Retained mode-`0600` JSON `.hexdns-airgap-work/frontend-quality-evidence/t0395-bf3f7173-27498.json` has SHA-256 `ec867cccd779a4ad67f2acd5e9b7ddd54e4b3c5f709c9479d1da8b5d5872868b`; duration was 357 seconds. Built-in and independent cleanup found zero project and runner resources.

## Boundary and remaining gaps

- This is one Manager process restarting against the same healthy PostgreSQL primary. It is not multi-Manager failover, database failover, stale-primary fencing or network-partition proof.
- `compose restart` restarts the existing container. It is not image upgrade, host reboot, process crash at every instruction, or interrupted migration evidence.
- The in-memory lease-clock baseline resets on restart; this journey does not make it restart-persistent trusted time.
- The task is node-scoped transport ownership. PowerDNS does not enforce it, and this does not prove per-zone fencing, prior non-activation, quiescence or serving convergence.
- The test renews before the five-minute expiry. Expired-claim recovery/backoff/dead-letter behavior remains separately unit- and lab-bounded, not a complete failover matrix.
- Direct apply, ACME DNS-01 and rollback remain outside the common governed delivery protocol. Independent DNS observation and newer-generation forward recovery remain absent.

## Repository evidence

- `scripts/dev/lab-service-health-smoke.sh:364-440`
- `scripts/quality/tests/test_validators.py:4129-4148`
- `services/manager-api/internal/store/node_delivery_postgres.go:158-284`
- `services/manager-api/internal/store/node_delivery_postgres.go:286-344`
- `services/manager-api/internal/api/node.go:556-630`
- `services/manager-api/migrations/029_node_desired_state_delivery_tasks.sql`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_MANAGER_PROCESS_RESTART`, `VERIFIED_BROWSER_REGRESSION`, `UNVERIFIED_MULTI_MANAGER_FAILOVER`, `UNVERIFIED_DATABASE_FAILOVER`, `UNVERIFIED_TRUSTED_TIME_RESTART`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
