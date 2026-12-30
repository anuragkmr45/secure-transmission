# ACME DNS-01 Protected Value List Clock Guard Evidence

- Source commit: `a9565ef7cf54d88e9e79aa7591e1dc721e1f778c`
- Scope: bounded HDNS-B0018/S005 Manager store hardening.
- Behavior: SeedStore and PostgresStore ACME DNS-01 requested and cleanup protected-value list paths reject zero or future caller `now` values before state lookup, database use, protected-value disclosure, retained intent mutation, or audit writes. Accepted requested-list times are normalized to UTC before expiry filtering.

## Verification

- Expected-red focused regression failed before implementation: `TestPostgresACMEDNS01ChallengeIntentProtectedValueListsRejectFutureNowBeforeDatabaseUse` reached nil database use instead of returning `ErrConflict`.
- Focused regression after implementation passed:
  `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentProtectedValueListsRejectFutureNow|TestPostgresACMEDNS01ChallengeIntentProtectedValueListsRejectFutureNowBeforeDatabaseUse' -count=1 -v`
- Adjacent ACME DNS-01 store subset passed; live Postgres integration cases skipped where `HEXDNS_POSTGRES_INTEGRATION_URL` was unset.
- Full Dockerized Manager store package passed:
  `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -count=1 -v`
- Manager package gate passed:
  `make test-manager`
- Source gates passed before evidence sync except the expected stale HexShield candidate diagnostic:
  `make fmt-check`, `make secret-scan`, `git diff --check`, `python3 scripts/quality/validate_tracker.py`, `python3 scripts/quality/update_active_execution_index.py --validate-only`.
- `make contract-check-strict` failed before candidate repin with the expected stale source-pin diagnostic for:
  `services/manager-api/internal/store/acme_dns01_intent.go`,
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go`.
- After repin, standalone HexShield candidate checker passed:
  `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Candidate Pin

- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  `hexdns_commit_sha`: `a9565ef7cf54d88e9e79aa7591e1dc721e1f778c`
- Candidate manifest SHA-256:
  `8d709762fc14cb367a117cda6793a52db4438bc92aec115c4ecd543c7a792210`

## Cleanup

- Removed ignored `.DS_Store` artifacts.
- Project Docker audit found no matching HexDNS/HexShield/ACME/manager/frontend/lab containers, volumes, or networks after the source commit.

## Remaining Gates

This is bounded Manager store source-test and candidate-pin hardening only. Production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
