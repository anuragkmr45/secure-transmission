# ACME DNS-01 Ambiguous Proof Marker Status Guard Current Evidence

- Date: 2026-07-28
- Source commit: `620806d9d93ba1dcfa5d82f76d7cd1a8b9ad8e5b`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API ACME DNS-01 ambiguous status projection hardening.

## Change

ACME DNS-01 status projection now always routes retained `ambiguous` intents
through the masking path. Ambiguous rows with retained delivery markers now
continue to report ambiguous status while suppressing `desiredGeneration`,
`deliveryID`, timestamps, cleanup markers, and failure markers instead of
exposing untrusted proof fragments.

## Expected-Red Proof

Before the implementation, the focused Dockerized Manager API status regression
failed because retained ambiguous rows with delivery fragments still exposed
those markers:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(ambiguous_with_retained_desired_generation_marker|ambiguous_with_retained_delivery_id_marker)' -count=1
```

Result: expected failure. Both cases returned
`providerStatus=ambiguous`, but the response still exposed
`DesiredGeneration=41` or the retained delivery identifier.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(ambiguous_with_retained_desired_generation_marker|ambiguous_with_retained_delivery_id_marker|ambiguous_with_retained_Agent_marker)' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned|CleanupDelivered)' -count=1
```

Result: pass.

```sh
make test-manager
make fmt-check
make secret-scan
git diff --check
```

Result: pass before the source commit.

The HexShield integration candidate was checked after source commit
`620806d9d93ba1dcfa5d82f76d7cd1a8b9ad8e5b` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`. The candidate was then
repinned to `620806d9d93ba1dcfa5d82f76d7cd1a8b9ad8e5b` with `generated_at`
unchanged at `2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`22430ed346b10d13443fc237d3ff43ecfa2d5394b507a12bac40eabe6d909bfe`, and the
candidate checker passes.

Pre-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API source-test evidence only. Production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL and PowerDNS
proof, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA
remain open.
