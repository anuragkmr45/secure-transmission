---
title: ACME DNS-01 stale cleanup cutoff guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Stale Cleanup Cutoff Guard Evidence

Source commit: `7a864a61e5175ffebe91e263a5816e9955dbe7d4`

## Summary

Manager ACME DNS-01 stale cleanup now rejects zero or future `staleBefore`
cutoffs inside both SeedStore and PostgresStore before state lookup,
transaction start, retained intent mutation, or audit writes. Accepted cutoffs
are normalized to UTC before proof selection. This aligns the direct store
boundary with the public cleanup-stale API, which derives a past cutoff from
the operator-supplied `older_than_seconds` threshold.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `b9a5e46ac4ec7e5c1c89e15ab3e637aae53cf29477137fa86ad4a9aa4223ff97` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `05083392b0db65927680b64d3778c406cf4de4abeb3ee679f333478f69d1c523` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `be89ed03a0ec21fe6e817b9e1cd52d082c6fb8ba76eb944fb8378946286db451` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres_integration_test.go` | `36d5118c2b0a5b6e3c56f2aa41d67fc84fc8fbcc25c5a820920a949d2dca649d` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `a8d33f240aa87ca36c837be96c7ff45ad78db45883c6566249d0ca8d69fab222` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMarkStaleCleanupRequestedRejectsFutureCutoff|TestPostgresACMEDNS01ChallengeIntentStaleCleanupRejectsFutureCutoffBeforeTransaction' -count=1 -v` failed because the Postgres path reached `BeginTx` instead of rejecting the future cutoff before database use.

Passed after the fix:

- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine gofmt -w internal/store/acme_dns01_intent.go internal/store/acme_dns01_intent_postgres.go internal/store/acme_dns01_intent_test.go internal/store/acme_dns01_intent_postgres_integration_test.go`
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMarkStaleCleanupRequestedRejectsFutureCutoff|TestPostgresACMEDNS01ChallengeIntentStaleCleanupRejectsFutureCutoffBeforeTransaction' -count=1 -v`
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent.*(Stale|CleanupRequested|CleanupRequestedReplay|LifecycleRequiresRetainedAgentPublicationProof|MarkObserved|MarkExpired|MarkCleaned|Compile)' -count=1 -v`
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.22-alpine go test ./internal/store -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`

`make contract-check-strict` failed before the HexShield manifest repin with
the expected stale `hexdns_commit_sha` diagnostic for
`services/manager-api/internal/store/acme_dns01_intent.go` and
`services/manager-api/internal/store/acme_dns01_intent_postgres.go`. After
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned
to source commit `7a864a61e5175ffebe91e263a5816e9955dbe7d4`, the candidate
manifest SHA-256 is
`a8d33f240aa87ca36c837be96c7ff45ad78db45883c6566249d0ca8d69fab222`.

## Cleanup

Cleanup audit before and after the source commit found no matching
project-scoped HexDNS/HexShield/ACME/manager/frontend/lab containers, volumes,
or networks.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test and candidate-pin
hardening only. It does not prove production DNS/VIP behavior, production
independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
