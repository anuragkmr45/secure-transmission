# ACME DNS-01 Expiry Deadline Proof Guard Current Evidence

- Date: 2026-07-28
- Source commit: `ce0cba3d769b153f0bdc21a28ac48776fdb5592e`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API/store ACME DNS-01 status-truth hardening.

## Change

ACME DNS-01 status and store expiry handling now treats a retained expiry
deadline as valid proof only when both `presentRequestedAt` and `expiresAt` are
canonical UTC RFC3339Nano timestamps and `expiresAt` is after the original
present request timestamp.

A retained row whose deadline is earlier than the request is contradictory
evidence. Status polling now projects it as ambiguous, suppresses the public
`expiresAt` proof, leaves the retained intent unchanged, and avoids writing an
`acme_dns01.intent.expired` audit event. Store expiry scanning now no-ops for
the same contradictory proof instead of marking the row expired.

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because a
retained ACME DNS-01 intent with `expiresAt` before `presentRequestedAt` was
accepted as terminal expired proof:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusDoesNotExpireDeadlineBeforeRequest|TestACMEDNS01ChallengeIntentMarkExpiredRequiresExpiryAfterRequest' -count=1
```

Result: expected failure. The API status response returned `expired`, included
`failureCode=ACME_DNS01_INTENT_EXPIRED`, exposed `expiresAt`, and the store
expiry scan returned an expired row for a deadline-before-request proof.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusDoesNotExpireDeadlineBeforeRequest|TestACMEDNS01ChallengeIntentMarkExpiredRequiresExpiryAfterRequest' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile)' -count=1
```

Result: pass.

```sh
make test-manager
make fmt-check
python3 scripts/quality/validate_tracker.py
make docs-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
python3 scripts/quality/check_hexshield_contract_candidate.py
```

Result: pass after this evidence sync.

The HexShield integration candidate was checked after source commit `ce0cba3d769b153f0bdc21a28ac48776fdb5592e`
and failed with the expected stale `hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go` and
`services/manager-api/internal/store/acme_dns01_intent.go`. The candidate was
then repinned to `ce0cba3d769b153f0bdc21a28ac48776fdb5592e` with `generated_at` unchanged at
`2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`d0aa172cd7740b90f698ee0347eb14a6fda4cdec2ed90655f561ea9d014e4316`.

Post-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API/store source-test evidence only. Production DNS/VIP
behavior, production independent observer evidence, production PostgreSQL and
PowerDNS proof, clean-target `HDNS-T0398`, external acceptance, UAT, release,
and GA remain open.
