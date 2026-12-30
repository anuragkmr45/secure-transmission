# ACME DNS-01 Postgres Expired Cleanup Compile Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: `ec21e2d62d86349d13a4930229cfcd1e8860a98f`

Reviewed file hashes:

- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`: `6a743dc29b165adaf37e0445f37baa38aec024eebec0e5fa8d46491aa115a042`
- `services/manager-api/internal/store/acme_dns01_intent_postgres_integration_test.go`: `3801133b6b9d3a65f7684093d168161f42b5e9854e97b971b38602785520fccf`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `75186e1a667c0e312eff0bfbeadb262c13013c60d12449be02bfded67dddca6d`

## Summary

Postgres ACME DNS-01 cleanup desired-state compilation now allows an already
expired but fully observed challenge intent to move from `cleanup_requested` to
`cleanup_desired`. This matches the cleanup lane's purpose: after a proof has
expired, the Agent still needs a desired-state generation that removes only the
ACME TXT value while preserving unrelated TXT siblings.

The presentation compile path still keeps its active `expires_at > now()` guard.
Only the cleanup compile SQL predicate drops the active-expiry requirement.
Cleanup-requested transitions now stamp `cleanup_requested_at` with database
`now()` so the timestamp is covered by the row update trigger before protected
cleanup values are listed for Agent publication.

The HexShield integration candidate is repinned to the source commit because
`services/manager-api/internal/store/acme_dns01_intent_postgres.go` is reviewed
candidate material.

This is bounded Manager Postgres store source-test and candidate-pin hardening
only. It does not add production DNS/VIP behavior, production independent
observer evidence, production PostgreSQL/PowerDNS proof, clean-target
HDNS-T0398, external acceptance, UAT, release, or GA readiness. HDNS-B0018 and
HDNS-S005 remain In Progress.

## Expected-Red Proof

Before implementation, the live Postgres regression exposed two cleanup-lane
failures:

- expired observed cleanup intents were not listed for cleanup desired-state
  publication because `cleanup_requested_at` was not covered by the database
  `updated_at` proof;
- after the timestamp coverage fix, cleanup compile still returned conflict
  because the cleanup desired SQL update required `expires_at > now()`.

## Verification

Commands passed after implementation:

```sh
docker run --rm --network hexdns_acme_cleanup_compile_test_3 -v "$PWD/services/manager-api:/app" -w /app -e HEXDNS_POSTGRES_INTEGRATION_URL='postgres://hexdns:hexdns@hexdns_acme_cleanup_compile_pg_3:5432/hexdns_manager?sslmode=disable' -e HEXDNS_MIGRATIONS_DIR=../../migrations golang:1.22-alpine go test ./internal/store -run 'TestPostgresACMEDNS01ChallengeIntentCompileCleanupAllowsExpiredObservedIntent|TestPostgresACMEDNS01ChallengeIntent(StaleCleanupRejectsFutureCutoffBeforeTransaction|ProtectedValueListsRejectFutureNowBeforeDatabaseUse|RejectsBackwardUpdatedAtTransition)' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(CompileCleanupDesiredStateRemovesExactValueOnly|CleanupRequestedListRejectsFutureCleanupProof|CleanupCompileRejectsFutureCleanupProof|MarkStaleCleanupRequested|ProtectedValueListsRejectFutureNow)|TestPostgresACMEDNS01ChallengeIntentCompileCleanupAllowsExpiredObservedIntent' -count=1
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make docs-check
make tracker-check
make contract-check-strict
```

`make contract-check-strict` failed before candidate repin with the expected
stale source-pin diagnostic for
`services/manager-api/internal/store/acme_dns01_intent_postgres.go`, then
passed after `hexdns_commit_sha` was repinned to
`ec21e2d62d86349d13a4930229cfcd1e8860a98f`.

## Cleanup

The disposable live-Postgres container
`hexdns_acme_cleanup_compile_pg_3` and network
`hexdns_acme_cleanup_compile_test_3` were removed after the source commit.
Post-cleanup Docker audits found no project-scoped HexDNS, HexShield, ACME,
Manager, frontend, or lab containers, volumes, or networks.
