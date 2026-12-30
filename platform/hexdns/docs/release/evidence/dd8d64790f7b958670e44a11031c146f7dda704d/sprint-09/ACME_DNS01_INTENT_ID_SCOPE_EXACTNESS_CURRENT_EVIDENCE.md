---
title: ACME DNS-01 intent ID scope exactness evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Intent ID Scope Exactness Evidence

Source commit: `62d9e9f3a89919b71ae2e92e41eb69740cd23681`

## Summary

Manager ACME DNS-01 direct store intent-ID scoped transitions now require exact
intent ID input. SeedStore desired and queued transitions no longer trim padded
IDs before lookup, and the shared PostgresStore intent lookup rejects padded IDs
before row lookup or transition mutation.

Padded intent IDs now fail closed with `ErrNotFound` before retained intent
mutation, replay, or audit writes, matching the existing exact read path.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `0ba6e985055e7002cbb9a56aca1899d0025312f53f0450e619e117655acb86d9` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `84402e2a320e9cdc5a3ddf910f52be0aaff23110b482961c3c7523ed090d2620` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `e8ec0e2f8b0a7a9170dc6ee34382e759db52a97ba9548caebede07ace6163ee8` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `58645aea23010f5554e33ac4070392782296ee7201a96f5aedb2f058d04cb976` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentIDScopeRejectsPaddedID -count=1 -v` failed because padded intent IDs advanced desired and queued transitions.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_postgres.go services/manager-api/internal/store/acme_dns01_intent_test.go`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(IDScopeRejectsPaddedID|MarkObservedRejectsPaddedFingerprint|ZoneScopeRejectsPaddedZoneID|CompileDesiredStateMergesTXTValuesAndMarksDesired|MarkDesiredValidationFailsClosed|MarkQueuedValidationFailsClosed)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Present|Status|Cleanup|Check)' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`

`make contract-check-strict` failed before the HexShield manifest repin with
the expected stale-candidate diagnostic for
`services/manager-api/internal/store/acme_dns01_intent.go` and
`services/manager-api/internal/store/acme_dns01_intent_postgres.go`. After
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned
to source commit `62d9e9f3a89919b71ae2e92e41eb69740cd23681`, the strict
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
