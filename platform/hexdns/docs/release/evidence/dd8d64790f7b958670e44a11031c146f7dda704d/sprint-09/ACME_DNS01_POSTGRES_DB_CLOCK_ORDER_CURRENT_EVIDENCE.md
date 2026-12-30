# ACME DNS-01 Postgres DB Clock Order Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: e589da15f1dcb6aef1cffefcb8588d2cb64bd0be

Reviewed source file hashes:

- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`: `04e0a0eee6606280ff8dc813e8d89662978496824a03ccb120d2f7e3415beb3f`
- `services/manager-api/internal/store/acme_dns01_intent_postgres_integration_test.go`: `bdfed8dae5b909552077f9357be8f14a35eb89496e6e8d2688f78bf7a76e8494`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `0faa360e02320feb82873d8ef7379fe263f210c0c21f4da5d0f860a8814a5aa7`

## Summary

Postgres ACME DNS-01 proof-stamping transitions now include SQL-side DB-clock ordering guards before returning retained proof rows. Desired-state mutation paths require `now() > present_requested_at`; Agent acknowledgement requires `now() > present_requested_at`; observation-pending requires `now() > agent_acknowledged_at`; observed requires `now() > observation_pending_at`; direct and stale cleanup-requested paths require `now() > observed_at`; cleanup-delivered requires `now() > cleanup_requested_at`; cleaned requires `now() > cleanup_delivered_at`.

This prevents same-instant or backward DB-clock proof edges from being returned as trustworthy Postgres ACME DNS-01 lifecycle evidence after an update. The new focused regression locks the Postgres SQL contract down even on machines without a live `HEXDNS_POSTGRES_INTEGRATION_URL`.

The HexShield integration candidate is repinned to source commit `e589da15f1dcb6aef1cffefcb8588d2cb64bd0be` because `services/manager-api/internal/store/acme_dns01_intent_postgres.go` is reviewed candidate material.

## Verification

Commands passed before evidence sync:

```sh
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^TestPostgresACMEDNS01ChallengeIntent(DBClockTransitionSQLRequiresStrictProofOrder|StaleCleanupRejectsFutureCutoffBeforeTransaction|ProtectedValueListsRejectFutureNowBeforeDatabaseUse)$' -count=1 -v
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'Test(ACMEDNS01ChallengeIntent(.*Cleanup|.*Observed|.*Publication|.*Replay|.*Proof|.*ActiveConflict)|PostgresACMEDNS01ChallengeIntent)' -count=1
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Status|Check|Present|Cleanup|Replay)' -count=1
make test-manager
make fmt-check
make tracker-check
make secret-scan
git diff --check
```

`make docs-check` failed before this evidence sync only on reviewed material hash drift for the two touched Postgres files. `make contract-check-strict` failed before candidate repin only with the expected stale `hexdns_commit_sha` diagnostic for `services/manager-api/internal/store/acme_dns01_intent_postgres.go`.

Commands passed after evidence, tracker and candidate sync:

```sh
python3 scripts/quality/update_active_execution_index.py
make docs-check
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
make tracker-check
```

## Boundary

This is bounded Manager Postgres store source-test and candidate-pin hardening only. It does not prove production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS deployment proof, clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
