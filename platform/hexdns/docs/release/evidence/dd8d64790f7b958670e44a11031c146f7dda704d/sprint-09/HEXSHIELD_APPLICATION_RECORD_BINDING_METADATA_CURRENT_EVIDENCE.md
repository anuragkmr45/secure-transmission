# HexShield Application-Record Binding Metadata Current Evidence

Date: 2026-07-25

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED`

## Scope

This evidence covers a bounded Manager/store correction for the HexShield application-record contract. HexDNS now persists the HexShield request binding alongside the governed zone change set, so later readback operations can recover the application FQDN, record type, request ID, service/application metadata, TTL, values, gateway cluster, and desired RRset without relying on caller-supplied query filters.

This binding proof feeds the stable bounded HexShield integration-candidate package at `contracts/hexdns-hexshield/v1` and the candidate manifest at `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`. It is still not production VIP proof, production Postgres/PowerDNS proof, production independent-observer proof, UAT, release, or GA evidence.

## Implemented Paths

- `POST /api/v1/integrations/hexshield/application-records`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/observed-state`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification`
- `zone_change_sets.integration_kind`
- `zone_change_sets.integration_metadata`

## Code Paths

- `services/manager-api/migrations/080_zone_change_set_integration_metadata.sql`
- `services/manager-api/internal/api/hexshield.go`
- `services/manager-api/internal/api/hexshield_test.go`
- `services/manager-api/internal/models/zone_change_set.go`
- `services/manager-api/internal/store/store.go`
- `services/manager-api/internal/store/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set_postgres.go`
- `services/manager-api/internal/store/zone_change_set_test.go`
- `services/manager-api/openapi/openapi.yaml`
- `scripts/dev/lab-acme-dns01-agent-writer-smoke.sh`
- `docs/integrations/HEXSHIELD_APPLICATION_RECORD_CONTRACT.md`

## Behavior Verified

- HexShield application-record requests store `integrationKind=hexshield_application_record` and request-binding metadata with the same governed zone change set that stores the resulting desired state.
- Read endpoints can omit `fqdn` and `recordType`; the retained binding selects the application RRset.
- Supplied `fqdn` and `recordType` filters must match the retained binding or the read fails with `HEXSHIELD_APP_RECORD_FILTER_MISMATCH`.
- The response readback retains the original request ID, service identity, application ID, generation, owner, environment, site, namespace, FQDN, record name, record type, TTL, values, gateway cluster, and desired RRset.
- Store replay and direct change-set reads retain integration metadata in the seed store.
- The Postgres zone change-set path stores integration metadata as a JSON object and uses `{}` for generic change sets with no integration metadata.
- `make lab-hexshield-agent-ha-smoke` now reads `GetApplicationRecordChange` without `fqdn` or `recordType` after the HexShield request is recorded, proving retained binding readback through the live lab Manager/Postgres path.
- The same smoke now calls HexShield authoritative verification without `fqdn` or `recordType` after independent observed-state evidence is posted, proving retained binding selection for independent verification readback.

## Commands Run

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/hexshield.go services/manager-api/internal/api/hexshield_test.go services/manager-api/internal/models/zone_change_set.go services/manager-api/internal/store/store.go services/manager-api/internal/store/zone_change_set.go services/manager-api/internal/store/zone_change_set_postgres.go services/manager-api/internal/store/zone_change_set_test.go
```

Result: pass.

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -count=1
```

Result: pass.

```bash
make contract-check-strict
```

Result: pass.

```bash
make fmt-check
```

Result: pass.

```bash
git diff --check
```

Result: pass.

```bash
make tracker-check
```

Result: pass.

```bash
make secret-scan
```

Result: pass.

`make docs-check` initially failed only because reviewed material path hashes and the new migration path needed synchronization after the code, OpenAPI, and migration changes.

```bash
make docs-check
```

Result: pass after reviewed material hash synchronization.

```bash
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
```

Result: pass after adding filterless HexShield readback assertions to the lab smoke.

```bash
make lab-hexshield-agent-ha-smoke
```

Result: pass on 2026-07-25 at current source after adding retained-binding smoke assertions.

Retained machine evidence:

- Artifact: `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- Artifact SHA-256: `00fdf2e7ff8d09a8788c5af5c8bf4c65af6e01462ab2c62d6638a5d097c66d53`
- Schema: `hexdns-live-acme-dns01-agent-writer-ha-v1`
- Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED`
- Zone: `acme-agent-1784933509.corp.internal.`
- HexShield FQDN: `hexshield-app.acme-agent-1784933509.corp.internal.`
- HexShield change ID: `c78b6873-fecc-4f11-8e94-dcefbdd887c2`
- HexShield retained binding readback: `true`
- HexShield authoritative verification filter mode: `retained-binding-no-query`
- HexShield authoritative verification: `observed`
- HexShield observed-state ID: `6fb8d837-fa99-4f3a-a0a6-710217821dc6`
- HexShield writer SOA serial: `2026072503`
- Hidden primary, secondary-1, secondary-2, site A authoritative VIP, and site B authoritative VIP A RRset: `10.20.60.81`, `10.20.60.82`

## Remaining Gates

- Production VIP and production independent observer evidence remain open.
- Production Postgres/PowerDNS proof remains open.
- Production Agent PowerDNS application and production secondary/VIP convergence for HexShield application records remain open.
- Broader Docker/UAT evidence remains open.
- Clean-target frontend Docker qualification remains blocked by `HDNS-T0398`.
