# HexShield Application-Record Contract Current Evidence

Date: 2026-07-25

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED`

## Scope

This evidence covers the bounded HexShield application-record Manager API contract added to the existing HexDNS repository. It now includes bounded local lab Agent/PowerDNS/two-secondary/authoritative-VIP RRset publication, authoritative-verification evidence, and a stable HexDNS-owned integration-candidate package. It does not claim production readiness, production VIP proof, production Postgres/PowerDNS proof, or broader Docker/UAT evidence.

## Implemented Paths

- `GET /api/v1/integrations/hexshield/capabilities`
- `POST /api/v1/integrations/hexshield/application-records`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/observed-state`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification`
- HexShield DNS-01 logical operations are advertised through capabilities with concrete ACME DNS-01 route mapping for present, status, cleanup, cleanup-stale, and propagation check.

## Code Paths

- `services/manager-api/internal/api/hexshield.go`
- `services/manager-api/internal/api/hexshield_test.go`
- `deploy/lab/docker-compose.yml`
- `deploy/lab/ha/auth-dnsdist-site-a.conf`
- `deploy/lab/ha/auth-dnsdist-site-b.conf`
- `scripts/dev/lab-acme-dns01-agent-writer-smoke.sh`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/internal/rbac/rbac.go`
- `services/manager-api/internal/store/store.go`
- `services/manager-api/internal/store/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set_postgres.go`
- `services/manager-api/openapi/openapi.yaml`
- `hexdns-console/src/lib/api/queries.ts`
- `hexdns-console/src/lib/role.tsx`
- `hexdns-console/src/routes/_app.integrations.tsx`
- `hexdns-console/e2e/specs/integrations-token-api-truth.spec.ts`

## Behavior Verified

- Requests require the HexShield-specific application-record endpoint, not generic record CRUD.
- Requests bind service identity, application metadata, environment, site, namespace, exact FQDN, record type, complete RRset, gateway cluster, approved gateway/VIP, TTL, idempotency key, correlation ID, expiry, and approval context.
- `A`, `AAAA`, and explicitly approved `CNAME` are the only application record types.
- Forbidden record types such as `NS` are rejected before mutation.
- Requested RRset values must exactly match approved gateway/VIP values after canonicalization.
- API-token requests require exact ABAC scopes for zone, environment, site, application, FQDN, record type, gateway cluster, gateway/VIP values, and maximum TTL.
- Gateway/VIP value scopes are type-aware and canonicalized as `hexshield:gateway-value:<A|AAAA|CNAME>:<canonical-value>`, including canonical IPv6 and CNAME targets.
- Accepted requests create complete RRset desired-state changes through the existing zone change-set path.
- Accepted application-record requests advance the zone SOA serial internally as part of the same desired-state change set so the signed Agent desired state can be published through the existing complete-zone writer path.
- Replaying the same idempotency key and same application-record body returns the existing request without advancing the SOA serial again.
- A HexShield application-record RRset compiles into signed auth-primary Agent desired state when zone record-set delivery is enabled and is claimable through the Agent desired-state claim endpoint.
- The signed Agent desired-state payload binds the HexShield-requested zone generation, advanced SOA serial, and desired digest to a matching zone delivery fence.
- Desired-state readback remains Manager control-plane truth.
- Observed-state and authoritative-verification readback use persisted independent observed-state artifacts when present and do not copy desired state into observed truth.
- HexDNS now persists the HexShield application-record request binding with the governed zone change set. `GetApplicationRecordChange`, desired-state, observed-state, and authoritative-verification reads can omit filters and still recover the retained FQDN, record type, request metadata, gateway cluster, values, and desired RRset; mismatched filters fail closed with `HEXSHIELD_APP_RECORD_FILTER_MISMATCH`.
- `make lab-hexshield-agent-ha-smoke` now proves this retained binding through the live lab Manager/Postgres path by reading the HexShield change without filters and later running authoritative verification without filters after posting independent observed-state evidence.
- `make lab-hexshield-agent-ha-smoke` records a HexShield application-record request, creates a scoped HexShield API token, compiles signed Agent desired state, runs a real Agent `poll-once`, applies through the Unix-socket zone writer to lab PowerDNS, transfers to two secondaries, verifies the complete A RRset on hidden primary, both secondaries, and both site authoritative VIP paths, posts independent observed-state evidence, and records the HexShield authoritative-verification response.
- The lab topology now separates the authoritative dnsdist VIP path from the recursive dnsdist/Unbound path for HexShield verification, so the authoritative VIP SOA serials are checked against the transferred secondary serving state instead of resolver cache state.
- The observed-state artifact uses the same canonical complete-RRset digest as Manager desired state, while per-source observations still retain source/serial evidence.
- HexShield authoritative verification now reports `mismatch` when independent observed-state evidence carries drift or non-convergence, even if the RRset digest matches.
- The latest live smoke returned `authoritativeVerification=observed`, `convergenceState=CONVERGED`, `driftResult=NONE`, and `retryable=false` for the bounded local lab authoritative path.
- Commit `1e438f37` makes HexShield capabilities return the DNS-01 delegation route map, required `dns01:*` scopes, bounded polling semantics, exact TXT cleanup and sibling TXT preservation truth model; `intent_recorded` remains Agent-publication-pending, not DNS live.
- Current worktree after `382752d0` makes the advertised DNS-01 cleanup-stale operation record durable Agent cleanup intents when fenced Agent publication prerequisites are configured. `202 providerStatus=cleanup_intent_recorded` remains Manager durable intent truth only, not provider cleanup or DNS absence proof.
- The console integrations page now reads `GET /api/v1/integrations/hexshield/capabilities` when the actor has `hexshield:read`.
- The console shows the HexShield lifecycle states: request received, waiting for approval, waiting for Agent, applied to primary, waiting for secondaries, authoritative verification passed, drift detected, cleanup completed, and failed with safe reason.
- The console route gate allows `hexshield:read` as an `/integrations` authority without requiring unrelated `security:read`.
- The console panel explicitly separates accepted desired-state recording from Agent application, authoritative DNS liveness, and convergence.
- The stable contract package is published at `contracts/hexdns-hexshield/v1` with `openapi.yaml`, schemas, fixtures, error codes, and README.
- The machine-readable candidate manifest is published at `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` with `integration_candidate=true` and `release_eligibility=not_production_ready_bounded_integration_candidate`.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` verifies the package hashes, fixture bundle hash, required route/capability set, candidate gate flags, retained-binding runtime evidence, and non-production release eligibility.

## Commands Run

```bash
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
```

Result: pass after adding filterless HexShield readback assertions to the lab smoke.

```bash
make lab-hexshield-agent-ha-smoke
```

Result: pass on 2026-07-25 at current source after adding retained-binding smoke assertions.

Retained runtime evidence:

- Observation artifact: `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- Observation artifact SHA-256: `00fdf2e7ff8d09a8788c5af5c8bf4c65af6e01462ab2c62d6638a5d097c66d53`
- Zone: `acme-agent-1784933509.corp.internal.`
- HexShield FQDN: `hexshield-app.acme-agent-1784933509.corp.internal.`
- HexShield change ID: `c78b6873-fecc-4f11-8e94-dcefbdd887c2`
- HexShield retained binding readback: `true`
- HexShield authoritative verification filter mode: `retained-binding-no-query`
- HexShield authoritative verification: `observed`
- HexShield observed-state ID: `6fb8d837-fa99-4f3a-a0a6-710217821dc6`
- HexShield writer SOA serial: `2026072503`
- Hidden primary, secondary-1, secondary-2, site A authoritative VIP, and site B authoritative VIP A RRset: `10.20.60.81`, `10.20.60.82`

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -count=1
```

Result: pass after adding retained HexShield binding metadata and filter mismatch coverage.

```bash
make contract-check-strict
```

Result: pass.

```bash
make fmt-check
```

Result: pass.

```bash
make docs-check
```

Result: pass after reviewed material hash synchronization.

```bash
make tracker-check
```

Result: pass.

```bash
make secret-scan
```

Result: pass.

```bash
docker run --rm -v "$PWD":/work -w /work golang:1.22-alpine gofmt -w services/manager-api/internal/api/hexshield.go services/manager-api/internal/api/hexshield_test.go services/manager-api/internal/api/server.go services/manager-api/internal/rbac/rbac.go services/manager-api/internal/store/store.go services/manager-api/internal/store/zone_change_set.go services/manager-api/internal/store/zone_change_set_postgres.go
```

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestHexShieldApplicationRecord' -count=1 -v
```

Result: pass.

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestHexShield' -count=1 -v
```

Result: pass after adding gateway/VIP value scope enforcement.

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run TestHexShield -count=1 -v
```

Result: pass after adding `TestHexShieldApplicationRecordCompilesIntoSignedAgentZoneRecordSets` for commit `ed1f41e4`.

```bash
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
```

Result: pass after adding the HexShield opt-in path in commit `d6b019373842a82480c8c262ebcf4300580aedd8`.

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run TestHexShield -count=1 -v
```

Result: pass after adding SOA advancement and replay coverage in commit `d6b019373842a82480c8c262ebcf4300580aedd8`; pass again after adding drift-sensitive authoritative-verification coverage in commit `16302618d69ff0fd0111af7e3c585e320c4e5fe2`.

```bash
make lab-hexshield-agent-ha-smoke
```

Result: pass on 2026-07-25 as bounded local lab evidence after commit `16302618d69ff0fd0111af7e3c585e320c4e5fe2`.

Retained runtime evidence:

- Observation artifact: `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- Observation artifact SHA-256: `bb88c989fd80d061e4a18887e102ec2ec12abdd448ecd73459a3bc504b8203ab`
- HexShield observed-state artifact SHA-256: `aa5b91c4af31152300da635821f6fd7f6d36cef9fec01c2fcf64a9ce5b57a35c`
- HexShield authoritative-verification response SHA-256: `999817a3bbcb652319d94537527a3b78e6331a6ec416dfeb059498d3c1c47d3e`
- Zone: `acme-agent-1784930587.corp.internal.`
- HexShield FQDN: `hexshield-app.acme-agent-1784930587.corp.internal.`
- HexShield change ID: `31879542-422c-4917-99ea-4f3e3f5db9a5`
- Initial request statuses: `desired_state_recorded`, `pending_agent_delivery`, `not_observed`
- Zone writer status: `succeeded`
- Writer SOA serial: `2026072503`
- Hidden primary, secondary-1, secondary-2, site A VIP, and site B VIP A RRset: `10.20.60.81`, `10.20.60.82`
- Site A authoritative VIP: `127.0.0.1:1156` UDP/TCP through `ha-auth-dnsdist-site-a`
- Site B authoritative VIP: `127.0.0.1:1256` UDP/TCP through `ha-auth-dnsdist-site-b`
- Observed-state ID: `deeb6eb7-167a-4ae7-8aff-06b9531b7737`
- Observed-state RRset digest: `684df5cc80b5b1bf2bdc1625556d6c4fb167cee82071b2cd32cc2d9e87be9608`
- Authoritative verification: `observed`
- Convergence state: `CONVERGED`
- Drift result: `NONE`
- Retryable: `false`

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_route_baseline_is_exact
```

Result: pass.

```bash
cd hexdns-console && bunx prettier --write src/lib/api/queries.ts src/routes/_app.integrations.tsx src/lib/role.tsx e2e/specs/integrations-token-api-truth.spec.ts
```

Result: pass.

```bash
cd hexdns-console && bun run build
```

Result: pass.

```bash
cd hexdns-console && bunx playwright test e2e/specs/integrations-token-api-truth.spec.ts
```

Result: pass, 4/4.

```bash
cd hexdns-console && bun run lint
```

Result: pass on rerun after Playwright created the ignored `test-results` directory; 0 errors and 16 pre-existing Fast Refresh warnings.

## Remaining Gates

- Production VIP and production independent observer evidence remain open.
- Production Postgres/PowerDNS proof remains open.
- Production Agent PowerDNS application and production secondary/VIP convergence for HexShield application records remain open.
- Broader Docker/UAT evidence remains open.
- Clean-target frontend Docker qualification remains blocked by `HDNS-T0398`.
