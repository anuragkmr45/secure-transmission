---
title: ACME DNS-01 proof identity exactness evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Proof Identity Exactness Evidence

Source commit: `67d0fb634c5d9642bf72efd2bcc261481b558888`

## Summary

Manager ACME DNS-01 store normalization now requires exact retained proof
identity inputs for the TXT value fingerprint, ACME owner and requester
identity. Direct SeedStore and PostgresStore create paths reject padded values
for those fields instead of silently trimming them into valid retained proof
metadata before storage or audit.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `785a7acecda21bf1ab139af6e652c663a0f849d1889f306d458dcb95b19cd683` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `5d7e0886801b0e42864b2ca675dc0dd28928f2b3ab247cd614fdf950fb2de1dc` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `86849abbabd928d92c81f5b210747416326998b6dea3ec1e4d02230f903d0152` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentValidationFailsClosed -count=1 -v` failed because the store accepted a padded value fingerprint and returned success instead of `ErrConflict`.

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
to source commit `67d0fb634c5d9642bf72efd2bcc261481b558888`, the strict
contract gate passed.

## Cleanup

Cleanup audit found no transient repo cache artifacts, no containers and no
Docker volumes before the source commit.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test and HexShield
candidate-pin hardening only. It does not prove production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
