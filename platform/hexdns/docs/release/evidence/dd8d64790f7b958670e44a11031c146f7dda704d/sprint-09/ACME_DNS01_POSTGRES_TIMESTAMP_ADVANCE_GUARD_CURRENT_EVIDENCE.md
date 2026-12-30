# ACME DNS-01 Postgres Timestamp Advance Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: 03be57c1f6e80526ecbb3f1c39de368b9d6819bc

Reviewed source file hashes:

- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`: `c571aa8830037ad1c6cabe417886ec967c9f642de3dd95e7ae86a3bc7887bec6`
- `services/manager-api/internal/store/acme_dns01_intent_postgres_integration_test.go`: `aba5c449f633df40a6b558c3985e05c1c38ffaa43078cec704dfefd38854ee72`
- `services/manager-api/internal/store/acme_dns01_intent.go`: `8378a80a385d56ee039f0fb19febf71468ef4cfa527fa1799f0f2935a3282291`
- `services/manager-api/internal/store/acme_dns01_intent_test.go`: `190918a5507db67e953b976817542a98a4586adfa6bfafcc876e14fe766ddbb9`
- `services/manager-api/internal/api/acme_dns01_test.go`: `d168fb3238c44bbe915178b7c83137e40837aa0b52ea13b8fae245661b439414`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `d2f03396cfa2ebaacacc2d5417beddbb12ab5dc6e93f5a82c33e9b0c4675383c`

## Summary

The Postgres ACME DNS-01 retained intent transition path now matches the seed-store timestamp advance boundary. Direct desired and queued transitions, delivery-claim queued, Agent-acknowledged, observation-pending, observed, expired, cleanup-requested, stale cleanup-requested, cleanup-delivered, and cleaned mutations all reject rows whose retained `updated_at` is later than the transition timestamp before mutating state or writing audit evidence.

The Postgres desired-state compile paths also use one captured transition timestamp when calling the shared compile helpers, preserving the same monotonic advance check for present and cleanup desired-state compilation.

The HexShield integration candidate is repinned to source commit `03be57c1f6e80526ecbb3f1c39de368b9d6819bc` because `services/manager-api/internal/store/acme_dns01_intent_postgres.go` is reviewed candidate material.

This is bounded Manager Postgres store source-test and candidate-pin hardening only. Production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.

## Expected-Red Proof

Command:

```sh
docker run --rm -e HEXDNS_POSTGRES_INTEGRATION_URL='postgres://postgres:postgres@host.docker.internal:54115/hexdns_test?sslmode=disable' -e HEXDNS_MIGRATIONS_DIR=/workspace/services/manager-api/migrations -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestPostgresACMEDNS01ChallengeIntentRejectsBackwardUpdatedAtTransition -count=1 -v
```

Result before implementation:

- The focused live-Postgres regression failed because `MarkACMEDNS01ChallengeIntentDesired` returned success instead of `ErrConflict` after the test seeded a retained intent row with a future `updated_at`.

## Verification

Commands passed after implementation:

```sh
docker run --rm -e HEXDNS_POSTGRES_INTEGRATION_URL='postgres://postgres:postgres@host.docker.internal:54115/hexdns_test?sslmode=disable' -e HEXDNS_MIGRATIONS_DIR=/workspace/services/manager-api/migrations -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestPostgresACMEDNS01ChallengeIntentRejectsBackwardUpdatedAtTransition -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Mark|Requested|Expired|Cleanup|Transitions|Observed|Compile)|TestPostgresACMEDNS01ChallengeIntentRejectsBackwardUpdatedAtTransition' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01.*(Status|Intent|Cleanup|Propagation|Check)' -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
```

`make contract-check-strict` and the standalone HexShield candidate checker failed before manifest repin with the expected stale `hexdns_commit_sha` diagnostic for `services/manager-api/internal/store/acme_dns01_intent_postgres.go`. After repinning `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`, the standalone candidate checker passed with manifest SHA-256 `d2f03396cfa2ebaacacc2d5417beddbb12ab5dc6e93f5a82c33e9b0c4675383c`.

Cleanup audit before the source commit removed generated `.hexdns-airgap-work` and found no project-scoped HexDNS/HexShield/lab/Postgres containers, volumes, or networks.
