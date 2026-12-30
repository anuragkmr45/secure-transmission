# ACME DNS-01 Postgres Compile DB Row Projection Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_AND_RUNTIME_VERIFIED_BOUNDED_LOCAL_POSTGRES

Related tasks: HDNS-B0018, HDNS-S005

Source commit: `7edcde107d1708f21d42dcc9008f8966dab91f09`

Reviewed file hashes:

- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`: `378bafe3a4407c1cae76881e9a580254c28fa097c22e4ac4b112d73c4dafa884`
- `services/manager-api/internal/store/acme_dns01_intent_postgres_integration_test.go`: `2970b0bbe68d5a4a69cb9c703a11d1f88875e7a24937614060dfd35af5135a7d`

## Summary

Postgres ACME DNS-01 desired-state compile paths now return and audit the
database row produced by `UPDATE ... RETURNING` instead of the tentative
in-memory intent projection from the shared compiler. This keeps the desired
and cleanup-desired compile results aligned with the authoritative Postgres
`updated_at` trigger clock and avoids stale returned/audited proof metadata.

The live Postgres DB-clock regression now verifies that both publication
compile and cleanup compile return status, generation, delivery ID, and
`updated_at` values matching the stored database row.

This is bounded Manager Postgres store hardening only. It does not add
production DNS/VIP behavior, production independent observer evidence,
production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
acceptance, UAT, release, or GA readiness. HDNS-B0018 and HDNS-S005 remain In
Progress.

## Verification

Commands passed after implementation:

```sh
docker run --rm --network hexdns_acme_compile_net -v "$PWD/services/manager-api:/app" -w /app -e HEXDNS_POSTGRES_INTEGRATION_URL='postgres://hexdns:hexdns@hexdns_acme_compile_pg:5432/hexdns?sslmode=disable' -e HEXDNS_MIGRATIONS_DIR=/app/migrations golang:1.22-alpine go test ./internal/store -run '^TestPostgresACMEDNS01ChallengeIntentDBClockCoversPublicationProofs$' -count=1 -v
docker run --rm --network hexdns_acme_compile_net -v "$PWD/services/manager-api:/app" -w /app -e HEXDNS_POSTGRES_INTEGRATION_URL='postgres://hexdns:hexdns@hexdns_acme_compile_pg:5432/hexdns?sslmode=disable' -e HEXDNS_MIGRATIONS_DIR=/app/migrations golang:1.22-alpine go test ./internal/store -run '^TestPostgresACMEDNS01ChallengeIntent' -count=1 -v
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -run 'ACMEDNS01ChallengeIntent' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py --tracker docs/planning/HEXDNS_DELIVERY_TRACKER.csv
python3 scripts/quality/update_active_execution_index.py --validate-only
```

`make contract-check-strict` failed before evidence sync with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/store/acme_dns01_intent_postgres.go`. The
candidate manifest was then repinned to source commit
`7edcde107d1708f21d42dcc9008f8966dab91f09`.

Candidate manifest SHA-256 after repin:

```text
6351a635f8e010e23fead88701ca34b252501b40bd135e64f53496e6a68468e2  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Cleanup

The disposable live-Postgres container `hexdns_acme_compile_pg` and network
`hexdns_acme_compile_net` were removed after the source commit. Post-cleanup
audits found no matching slice-specific containers, volumes, networks, Python
cache folders, coverage files, or `.DS_Store` artifacts.
