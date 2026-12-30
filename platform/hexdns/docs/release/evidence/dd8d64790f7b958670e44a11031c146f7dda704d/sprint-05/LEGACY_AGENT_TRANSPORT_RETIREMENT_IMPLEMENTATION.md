# B0011 Legacy Agent Transport Retirement Checkpoint

## Scope and disposition

Commit `0c95da6` permanently removes the configuration that could restore the unleased Agent desired-state transport. The authenticated legacy GET remains only as an audited, no-store `410 Gone` tombstone, and every terminal apply result now requires an issued delivery identity and the active claim token. This closes the bounded legacy-transport downgrade; it does not complete `HDNS-B0011`, ADR-0023, per-zone writer fencing, Agent-inbox repair, independent serving-state observation, or forward recovery. `HDNS-B0011` remains **In Progress**. Product, release, RC and production GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked.

## Expected-red and review evidence

- Tests were changed first to require that the legacy compatibility fields no longer exist. The Manager suite failed exactly because `config.Config.AllowLegacyAgentDelivery` and `api.ServerConfig.AllowLegacyAgentDelivery` were still configurable.
- The former positive opt-in test was removed. No test or shipped profile can enable unleased fetch or tokenless acknowledgement.
- Repository search after implementation finds `HEXDNS_ALLOW_LEGACY_AGENT_DELIVERY` only in negative regression sentinels and historical evidence; production configuration and shipped Compose files no longer contain it.

## Implemented contract

- `GET /api/v1/agent/desired-state` authenticates the node, appends `node.desired_state.legacy_denied`, sets `Cache-Control: no-store`, and always returns `410 AGENT_LEGACY_DESIRED_STATE_DISABLED`.
- `POST /api/v1/agent/config-apply-result` always requires both `deliveryId` and `deliveryClaimToken`. Missing identity or token returns audited no-store `409 AGENT_CONFIG_APPLY_CLAIM_REQUIRED` before apply-result, task or node mutation.
- `Config`, `ServerConfig`, Manager startup wiring, lab/private-lab/frontend-quality/on-prem Compose profiles, and OpenAPI no longer expose a compatibility switch.
- Agents must use the oldest-generation claim endpoint and its renewable lease. Manager-first rolling upgrade remains required because current Agents reject old claim/renew responses without `serverTime`.

## Verification performed

- Expected-red, focused and complete Manager tests passed after implementation. Complete Agent tests, lint, formatting, strict 186/186 OpenAPI parity, 13/13 version projections, 11/11 Compose renders, 18/18 API fixtures, log-redaction, security-hardening, audit-integrity, compliance, identity and secret gates passed.
- A fresh scoped service-health lab applied all 30 migrations, enrolled an Agent, pinned desired-state verification trust, applied signed leased state, retained exact replay, and rejected unissued and mismatched reports. Scoped and independent cleanup found zero containers, networks or volumes.
- Exact reviewed source `4578263fd28bf93a4ce6c04714e8e0fb431eaf94` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-4578263f-77277`. Fresh PostgreSQL applied all 30 migrations; client and SSR builds passed; lint covered 181 files with zero errors and 16 warnings; artifact/browser-secret scans passed; and 142/142 API/mock browser contracts passed with zero skipped, flaky or unexpected results. The opaque BFF-session and Keycloak browser-bearer-free cases remained green.
- Source fingerprint `b361a964b3221a36490ea2de28bfd4a1beba07dade72de9ba68b47ab4cea0ba2` remained unchanged. Manager image was `sha256:87367f0d4832ccfbccce36164bd15d1e61be1bab4c2d48f7ad9cf1ae1a2cb38b`; quality image was `sha256:f2cc143a496c73491d834875654d63a383c14b6a32089a39a48861471280891b`; PostgreSQL was the approved `linux/arm64` image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Retained mode-`0600` JSON `.hexdns-airgap-work/frontend-quality-evidence/t0395-4578263f-77277.json` has SHA-256 `010d890b12826ffb4e37bf5ac0a3a09b4f21399bda4ce8c3e77e6dba35b6d99a`; duration was 359 seconds. Built-in and independent cleanup found zero project resources.

## Security and recovery boundary

- Removing the downgrade prevents accidental coexistence of leased and unleased Agent workers. It does not turn the node transport lease into a PowerDNS-enforced per-zone epoch or fencing token.
- Manager time-source stability, jump behavior and multi-Manager consistency remain unqualified.
- Agent state remains mode-`0600` but unencrypted and rollback-vulnerable. Pending acknowledgement still requires local raw-token custody; no supported inbox repair or proof of prior non-activation exists.
- Direct apply, workflow provider mutation, ACME DNS-01, manual Agent commands and rollback do not share one Agent-only fenced writer path.
- Independent provider/DNS-client observation and newer-generation forward recovery remain absent. Post-promotion state can remain uncertain when rollback is disabled or fails.

## Repository evidence

- `services/manager-api/internal/config/config.go`
- `services/manager-api/internal/config/agent_delivery_test.go`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/internal/api/node.go`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`
- `services/manager-api/cmd/hexdns-manager/main.go`
- `services/manager-api/openapi/openapi.yaml`
- `deploy/lab/docker-compose.yml`
- `deploy/lab/docker-compose.private.yml`
- `deploy/lab/docker-compose.frontend-quality.yml`
- `deploy/onprem/docker-compose.vm1-management.yml`
- `scripts/dev/lab-service-health-smoke.sh`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_LEGACY_TRANSPORT_RETIREMENT`, `VERIFIED_BROWSER_REGRESSION`, `UNVERIFIED_MANAGER_TIME_STABILITY`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
