# ACME DNS-01 Postgres Live Fixture Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: `243bc70780b0211e7bfa5d43f85c11e8c3f47a36`

Reviewed file hash:

- `services/manager-api/internal/store/acme_dns01_intent_postgres_integration_test.go`: `e2d174941e4c4f88a562ac7e62d120f085617a00a15605ee1120ddf35828fcbe`

## Summary

Two live Postgres ACME DNS-01 integration fixtures now use
`dns.CanonicalZoneName(zone.Name)` when constructing challenge FQDNs, matching
the ACME DNS-01 store validator's requirement for absolute canonical challenge
names while preserving the API-facing zone model.

The stale-value replacement fixture now creates a migrated-schema-valid expired
requested row by setting `created_at <= present_requested_at < expires_at <=
now` before invoking the real expiry transition. This keeps the test aligned
with the table constraint that `expires_at` must remain after
`present_requested_at`.

This repaired the previously unusable live Postgres evidence for duplicate
active-value rejection and stale same-value replacement after terminal expiry.
The slice is test/evidence harness repair only. It does not add production
DNS/VIP behavior, production independent observer evidence, production
PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT,
release, or GA readiness. HDNS-B0018 and HDNS-S005 remain In Progress.

## Expected-Red Proof

Before the fixture repair:

- `TestPostgresACMEDNS01ChallengeIntentRejectsDuplicateLiveValue` failed at the
  first create because the challenge FQDN was not canonical absolute;
- `TestPostgresACMEDNS01ChallengeIntentExpiresStaleValueBeforeReplacement`
  failed first at the same non-canonical create, then at direct expiry setup
  because the test tried to write `expires_at` before `present_requested_at`.

## Verification

Commands passed after implementation:

```sh
docker run --rm --network hexdns_acme_stale_replace_test -v "$PWD/services/manager-api:/app" -w /app -e HEXDNS_POSTGRES_INTEGRATION_URL='postgres://hexdns:hexdns@hexdns_acme_stale_replace_pg:5432/hexdns_manager?sslmode=disable' -e HEXDNS_MIGRATIONS_DIR=../../migrations golang:1.22-alpine go test ./internal/store -run 'TestPostgresACMEDNS01ChallengeIntent(RejectsDuplicateLiveValue|ExpiresStaleValueBeforeReplacement)' -count=1 -v
docker run --rm --network hexdns_acme_stale_replace_test -v "$PWD/services/manager-api:/app" -w /app -e HEXDNS_POSTGRES_INTEGRATION_URL='postgres://hexdns:hexdns@hexdns_acme_stale_replace_pg:5432/hexdns_manager?sslmode=disable' -e HEXDNS_MIGRATIONS_DIR=../../migrations golang:1.22-alpine go test ./internal/store -run 'TestPostgresACMEDNS01ChallengeIntent' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

## Cleanup

The disposable live-Postgres container `hexdns_acme_stale_replace_pg` and
network `hexdns_acme_stale_replace_test` were removed after the source commit.
Post-cleanup Docker audits found no project-scoped HexDNS, HexShield, ACME,
Manager, frontend, or lab containers, volumes, or networks.
