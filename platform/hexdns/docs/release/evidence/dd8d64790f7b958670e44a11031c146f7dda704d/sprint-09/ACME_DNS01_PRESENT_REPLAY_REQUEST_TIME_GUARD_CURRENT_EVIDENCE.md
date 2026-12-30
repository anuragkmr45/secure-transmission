# ACME DNS-01 Present Replay Request-Time Guard Current Evidence

- Date: 2026-07-28
- Source commit: `5af5b4893a026ce4fc5d6bc71db941c8729b4736`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API/store ACME DNS-01 same-key present replay proof hardening.

## Change

ACME DNS-01 same-key present replay validation now requires retained request-time
proof to be coherent before treating an existing intent as still pending Agent
publication. SeedStore, PostgreSQL replay handling and the API replay predicate
now reject retained rows whose `presentRequestedAt`/`expiresAt` proof is
malformed or whose expiry deadline is not after the original present request.

## Expected-Red Proof

Before the implementation, the focused Dockerized Manager API regression failed
because corrupt retained request-time proof still replayed as `202 Accepted`:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine gofmt -w internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01PresentRejectsSameKeyCorruptRequestTimeReplayAsPending -count=1
```

Result: expected failure. Same-key present replay accepted both
`presentRequestedAt=not-rfc3339` and an expiry deadline before the retained
present request.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine gofmt -w internal/api/acme_dns01.go internal/api/acme_dns01_test.go internal/store/acme_dns01_intent.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01PresentRejectsSameKeyCorruptRequestTimeReplayAsPending|TestACMEDNS01PresentRejectsSameKeyExpiredIntentReplayAsPending|TestACMEDNS01PresentReplaysRetainedPendingIntentStatuses|TestACMEDNS01PresentReplayPendingRejectsCorruptAgentAcknowledgementProof|TestACMEDNS01StatusDoesNotExpireDeadlineBeforeRequest|TestACMEDNS01StatusRecordsExpiredPendingIntentBeforeProjection|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Replay|Proof)' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|ReplayPendingRejectsCorruptAgentAcknowledgementProof|RejectsSameKeyCorruptRequestTimeReplayAsPending|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned|CleanupDelivered)' -count=1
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

Result: `make test-manager`, `make fmt-check`, `make secret-scan`, and
`git diff --check` passed before the source commit. The full standard
documentation/evidence gate set passed again after tracker, active-index and
HexShield candidate synchronization.

The HexShield integration candidate was checked after source commit
`5af5b4893a026ce4fc5d6bc71db941c8729b4736` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go` and
`services/manager-api/internal/store/acme_dns01_intent.go`. The candidate was
then repinned to `5af5b4893a026ce4fc5d6bc71db941c8729b4736` with
`generated_at` unchanged at `2026-07-27T09:16:14Z`. The repinned candidate
SHA-256 is
`27132947e296ca61eca5295e4cdb513eb074aca7daf5f6d8e2d4112376a8b7fb`, and the
candidate checker passes.

Pre-source-commit and post-evidence cleanup audits found no project-scoped
lab/HexDNS containers, volumes, networks or images, and no `.hexdns-lab`,
`.hexdns-airgap-work`, Python cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API/store source-test evidence only. Production DNS/VIP
behavior, production independent observer evidence, production PostgreSQL and
PowerDNS proof, clean-target `HDNS-T0398`, external acceptance, UAT, release,
and GA remain open.
