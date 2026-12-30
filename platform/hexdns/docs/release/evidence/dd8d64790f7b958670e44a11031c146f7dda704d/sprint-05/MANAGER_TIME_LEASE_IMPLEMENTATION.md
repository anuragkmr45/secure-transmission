# B0011 Manager-Time Lease Checkpoint

## Scope and disposition

Commit `ff01a66` removes the Agent's dependency on synchronized Manager/Agent wall clocks for desired-state claim and renewal deadlines. Manager now returns its own `serverTime` with the absolute expiry, and the Agent converts that Manager-authored window into a conservative local monotonic deadline. This closes the bounded inter-host clock-skew defect; it does not complete `HDNS-B0011`, ADR-0023, per-zone writer fencing, trusted Manager time, or independent serving-state observation. `HDNS-B0011` remains **In Progress**. Product, release, RC and production GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked.

## Expected-red and review evidence

- Manager tests first failed to compile because claim and renewal results had no `ServerTime`.
- Agent tests first failed to compile because desired-state claims had no local lease deadline and renewals had no Manager time/deadline contract.
- The first complete Manager run caught an unintended SeedStore timestamp-precision regression. The normalization was removed so existing nanosecond behavior remains unchanged.
- Review bounded the accepted Manager window to five minutes plus one second and made missing, malformed, non-positive, excessive, or response-transit-expired windows fail closed.

## Implemented contract

- Claim and renewal responses contain RFC3339Nano `serverTime` and `claimExpiresAt` values produced from the same Manager `now` used to establish the lease.
- The Agent calculates `claimExpiresAt - serverTime`, rejects a non-positive or excessive result, and adds that duration to the local request start. This local `time.Time` carries Go's monotonic reading and is used for scheduling, request deadlines, retries and loss detection.
- Response transit is charged against the lease because the deadline is rooted at request start. A response that consumes the whole window is rejected.
- Renewal must advance both the Manager absolute expiry and the Agent local monotonic deadline for the same task.
- Deliberately far-skewed Manager timestamps, including year 2000, are accepted when the Manager-authored window is valid; no Manager absolute timestamp is compared to the Agent wall clock.
- Manager still uses its own clock to expire, reclaim and renew database tasks. Backward/forward jumps, time-source loss and multi-Manager time consistency are not independently qualified.

## Rolling upgrade and recovery

- Upgrade Manager before Agent. A new Agent intentionally rejects an older Manager that omits `serverTime`; this is fail-closed behavior, not a compatibility fallback.
- Keep `HEXDNS_ALLOW_LEGACY_AGENT_DELIVERY=false`. Enabling it bypasses the leased protocol and can restore the old race.
- This change required no schema migration. Migration 029 remains the owner of task claim expiry and token-hash storage.

## Verification performed

- Complete Manager and Agent suites passed, including missing/malformed time, non-positive/excessive window, consumed-in-transit response, far-skewed Manager clock, advancing renewal and long-running apply cases.
- Manager/Agent vet, formatting, strict 186/186 OpenAPI parity, 13/13 version projections, 11/11 Compose rendering, 18/18 API fixtures, log-redaction, security-hardening, audit-integrity, compliance, identity and secret gates passed.
- A fresh scoped lab applied all 30 migrations. Its signed service-health journey proved real Manager-authored five-minute claim and renewal windows, a strictly advancing renewal, signed apply, exact replay, acknowledged-token purge and audited legacy denials. Scoped and independent cleanup found zero containers, networks or volumes.
- Exact reviewed source `8995b52818d7a898fcab83570ece593b81fbf1c7` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-8995b528-62366`. Fresh PostgreSQL applied all 30 migrations; client and SSR builds passed; lint covered 181 files with zero errors and 16 warnings; artifact/browser-secret scans passed; and 142/142 API/mock browser contracts passed with zero skipped, flaky or unexpected results. The opaque BFF-session and Keycloak browser-bearer-free cases remained green.
- Source fingerprint `0124036d115e4d1ccd025cba4c2bb1360ea1136fb3339d066ec677f8b6f1c5db` remained unchanged. Manager image was `sha256:103a78d65bd893cded4237eb4431fd9313d93f6af553ba812a589ded26e67010`; quality image was `sha256:1ff79b66240cb1f03f521bd90b63b7323eca087ed1a8366a65890c264183ab6e`; PostgreSQL was the approved `linux/arm64` image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`. Retained mode-`0600` JSON `.hexdns-airgap-work/frontend-quality-evidence/t0395-8995b528-62366.json` has SHA-256 `0818140f48fcd737b37d38dbec6522b17f604402f1405db122e7e54ccb6bcf0b`; duration was 354 seconds. Built-in and independent cleanup found zero project resources.

## Security and recovery boundary

- The derived deadline removes inter-host wall-clock skew from Agent lease enforcement; it does not establish a trusted Manager time source or protect against Manager clock jumps.
- The claim remains node-scoped transport ownership. PowerDNS does not receive or enforce it, so it is not a per-zone epoch/fencing token.
- Agent state remains mode-`0600` but unencrypted and rollback-vulnerable. No supported Agent-inbox repair or proof of prior non-activation exists.
- Direct apply, workflow provider mutation, ACME DNS-01, manual Agent commands and rollback do not share one Agent-only fenced writer path.
- Independent provider/DNS-client observation and newer-generation forward recovery remain absent. Post-promotion state can remain uncertain when rollback is disabled or fails.

## Repository evidence

- `services/manager-api/internal/store/store.go`
- `services/manager-api/internal/store/node_seed.go`
- `services/manager-api/internal/store/node_delivery_postgres.go`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`
- `services/manager-api/openapi/openapi.yaml`
- `services/agent/internal/enrollment/enrollment.go`
- `services/agent/internal/enrollment/enrollment_test.go`
- `services/agent/cmd/hexdns-agent/desired_state_lease.go`
- `services/agent/cmd/hexdns-agent/desired_state_lease_test.go`
- `services/agent/cmd/hexdns-agent/main_test.go`
- `scripts/dev/lab-service-health-smoke.sh`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_CLOCK_SKEW_INDEPENDENCE`, `VERIFIED_BROWSER_REGRESSION`, `UNVERIFIED_MANAGER_TIME_STABILITY`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
