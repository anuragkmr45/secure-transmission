# B0011 Leased Agent Protocol-Enforcement Checkpoint

## Scope and disposition

Commits `9fc3efd` and `6b47480` remove two compatibility/security defects from the per-node desired-state queue. The Agent now purges an acknowledged raw claim token from durable inbox evidence, and Manager requires the leased claim/result protocol by default. This closes the default race between the leased queue and the older unleased transport; it does not complete `HDNS-B0011`, ADR-0023, per-zone writer fencing, or independent serving-state observation. `HDNS-B0011` remains **In Progress**. Product, release, RC and production GA remain **NO-GO / UNVERIFIED**. `HDNS-T0398` remains separately deferred/Blocked pending an initially empty ARM64 target and externally controlled egress-denial evidence.

## Expected-red and review evidence

- The Agent expected-red test proved that a successfully acknowledged inbox entry still retained `deliveryClaimToken` in its terminal result JSON.
- The Manager expected-red test proved that the default legacy `GET /api/v1/agent/desired-state` still returned a desired-state projection with HTTP `200`.
- Review extended the boundary beyond the fetch path: an identity-free or tokenless terminal result also had to fail before apply-result, task, node or audit-success mutation.
- The exact replay lab was changed to claim a real live delivery and reuse its opaque token; it no longer obtains replay success through the compatibility path.

## Implemented Agent token lifecycle

- The raw claim token is persisted only while terminal-result delivery can still be retried after response loss.
- After Manager acknowledgement, `AcknowledgeDelivery` removes only the top-level `deliveryClaimToken`, preserves non-secret terminal evidence, records acknowledgement, and then permits pending-result cleanup.
- Malformed terminal JSON is rejected rather than being marked acknowledged, so corrupt state cannot silently cross the purge boundary.
- State and reconciliation tests cover both sides of the lifecycle: the token remains available while an acknowledgement is uncertain and is absent after an accepted acknowledgement.

## Implemented Manager compatibility boundary

- `HEXDNS_ALLOW_LEGACY_AGENT_DELIVERY` defaults to false. Lab, private-lab, frontend-quality and on-prem management Compose profiles set it explicitly to false.
- With the default, legacy `GET /api/v1/agent/desired-state` returns no-store HTTP `410` with `AGENT_LEGACY_DESIRED_STATE_DISABLED`, appends a redacted denial audit, and never exposes the latest projection.
- With the default, an identity-free or tokenless `POST /api/v1/agent/config-apply-result` returns no-store HTTP `409` with `AGENT_CONFIG_APPLY_CLAIM_REQUIRED`, appends a redacted denial audit, and does not mutate apply-result, delivery-task or node state.
- `HEXDNS_ALLOW_LEGACY_AGENT_DELIVERY=true` is an explicit migration-only opt-in covered by source tests. Enabling it reintroduces the old unleased race and is not a production-safe profile.
- Claimed results still require exact authenticated node, task and token identity. Manager stores only the SHA-256 token hash and uses the existing constant-time comparison.

## Verification performed

- Complete Manager and Agent suites passed, including expected-red-derived token-purge, default-denial, migration-opt-in, exact replay, unknown delivery, cross-node, mismatch, malformed input and no-mutation cases.
- Manager and Agent formatting, vet and builds passed. Strict OpenAPI parity passed 186/186; version parity passed 13/13; all 11 Compose profiles rendered; API fixtures passed 18/18; all 121 validator self-tests passed.
- Log-redaction, security-hardening, audit-integrity, compliance, identity and repository secret checks passed. The security smokes repeatedly applied all 30 migrations to fresh PostgreSQL.
- The signed Agent service-health smoke applied all 30 migrations, completed a leased apply, proved the acknowledged Agent state contained no `deliveryClaimToken`, proved exact replay with a real live claim token, and proved the default legacy denials plus their audit events. Scoped teardown and independent cleanup found zero project containers, networks or volumes.
- Exact reviewed source `a71b762b6134b36b14e470fe16e0f4bf78212747` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-a71b762b-48951`. Fresh PostgreSQL applied all 30 migrations; client and SSR builds passed; lint covered 181 files with zero errors and 16 warnings; artifact and browser-secret scans passed; and 142/142 API/mock browser contracts passed with zero skipped, flaky or unexpected results. The opaque BFF-session and Keycloak browser-bearer-free cases remained green.
- Source fingerprint `2ca03f1fea34dedec1f141232d27092306846ab50695b10961c6a2fbc10e3995` remained unchanged. Manager image was `sha256:d0df175ea5fee0c21b2923f55e9be24276d2ca93b6b8dacf6c531691f6427c10`; quality image was `sha256:83fa15d2acef421a3da13c9904d81e5a3f324160642b5bcafcef1a71acc49ca1`; PostgreSQL was the approved `linux/arm64` image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`. Retained mode-`0600` JSON `.hexdns-airgap-work/frontend-quality-evidence/t0395-a71b762b-48951.json` has SHA-256 `a1b78027496e0fa7e28866404e2e652bf52c49d6aa3e8a60d704714b676e5a65`; duration was 352 seconds. Built-in and independent cleanup both found zero project resources.

## Security and recovery boundary

- Default-denying legacy transport removes one competing delivery path; the opt-in remains only for controlled migration and must not be enabled in a production profile.
- The raw claim token is still recoverable from the Agent's mode-`0600` state while result acknowledgement is pending. The state is unencrypted and rollback-vulnerable.
- The renewable claim proves node-scoped transport ownership only. PowerDNS does not enforce it, and Manager/Agent absolute expiry depends on unqualified clock-skew bounds.
- There is no supported Agent-inbox repair, proof of prior non-activation, per-zone generation/epoch/fence, independent provider/DNS-client observation, or newer-generation forward recovery.
- Direct apply, workflow provider mutation, ACME DNS-01, manual Agent commands and rollback still do not share one Agent-only fenced writer path.

## Repository evidence

- `services/agent/internal/state/inbox.go`
- `services/agent/internal/state/state_test.go`
- `services/agent/cmd/hexdns-agent/main_test.go`
- `services/manager-api/internal/config/config.go`
- `services/manager-api/internal/config/agent_delivery_test.go`
- `services/manager-api/internal/api/node.go`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/internal/api/server_test.go`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`
- `services/manager-api/openapi/openapi.yaml`
- `scripts/dev/lab-service-health-smoke.sh`
- `deploy/lab/docker-compose.yml`
- `deploy/lab/docker-compose.private.yml`
- `deploy/lab/docker-compose.frontend-quality.yml`
- `deploy/onprem/docker-compose.vm1-management.yml`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_AUTHORIZATION`, `VERIFIED_AUDIT_REDACTION`, `VERIFIED_BROWSER_REGRESSION`, `DEFAULT_DENY`, `MIGRATION_OPT_IN`, `UNVERIFIED_PER_ZONE_FENCING`, `UNVERIFIED_DNS_OBSERVATION`, `PRODUCTION_GAP`.
