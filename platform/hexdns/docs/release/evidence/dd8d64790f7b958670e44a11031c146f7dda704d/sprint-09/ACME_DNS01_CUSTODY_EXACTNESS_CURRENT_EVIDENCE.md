---
title: ACME DNS-01 custody exactness evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Custody Exactness Evidence

Source commit: `3bc8efacfc0f925a058c062953b05511daff5b83`

## Summary

Manager ACME DNS-01 store normalization now requires exact protected-value
custody metadata before any intent is stored or audited. Direct SeedStore and
PostgresStore create paths reject padded encrypted protected values, padded
protected-value key identities, padded certificate request identities and
padded correlation identities instead of silently trimming them into accepted
retained proof.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `db007040a19a4d51d1e42c18a92304986e6cb6377f4be052505196863e9ee8f7` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `0d1879fb0befba87830bd6f6e8e2e03ac35f60a9e6f10fa3e94bec4fbd967e75` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `f3f1458866e08f6ad5f576aa820a3133eb05b29bfc0767e61ac9c108a5d9da36` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentValidationFailsClosed -count=1 -v` failed because the store accepted a padded protected value and returned success instead of `ErrConflict`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(ValidationFailsClosed|CreateReadAndIdempotency|RequestedListRejectsCorruptPublicationProof|CleanupRequestedListRejectsCorruptPublicationProof)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Present|Status|Cleanup)' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `make contract-check-strict`

`make contract-check-strict` failed before the HexShield manifest repin with
the expected stale-candidate diagnostic for
`services/manager-api/internal/store/acme_dns01_intent.go`. After
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned
to source commit `3bc8efacfc0f925a058c062953b05511daff5b83`, the strict
contract gate passed.

## Cleanup

Cleanup removed generated `.hexdns-artifact-escape-canary-*` directories.
Audit found no containers or Docker volumes after the source commit.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test and HexShield
candidate-pin hardening only. It does not prove production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
