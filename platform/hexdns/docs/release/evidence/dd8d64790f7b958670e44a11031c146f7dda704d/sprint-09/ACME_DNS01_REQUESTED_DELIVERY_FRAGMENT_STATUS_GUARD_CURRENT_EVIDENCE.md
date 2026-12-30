# ACME DNS-01 Requested Delivery Fragment Status Guard Current Evidence

- Date: 2026-07-28
- Source commit: `9e5a4e5a38fdf67fac3a7c1bb68abddc7ed59796`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API ACME DNS-01 status projection hardening.

## Change

ACME DNS-01 status projection now treats retained `desiredGeneration` or
`deliveryID` data on a `requested` intent as a future delivery proof fragment.
A retained row cannot report normal `intent_recorded` progress while exposing
delivery markers that only become valid after desired-state generation and
Agent delivery binding.

Requested rows with delivery fragments now project as `ambiguous` and suppress
`desiredGeneration`, `deliveryID`, and proof timestamps.

## Expected-Red Proof

Before the implementation, the focused Dockerized Manager API status regression
failed because retained `requested` rows with future delivery fragments
projected normal pending publication state:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(requested_with_future_desired_generation_marker|requested_with_future_delivery_id_marker)' -count=1
```

Result: expected failure. The `requested` row with `desiredGeneration=41`
returned `providerStatus=intent_recorded` and exposed `DesiredGeneration=41`.
The `requested` row with only `deliveryID` returned
`providerStatus=intent_recorded` and exposed the retained delivery identifier.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/(requested_with_future_desired_generation_marker|requested_with_future_delivery_id_marker)' -count=1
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
`9e5a4e5a38fdf67fac3a7c1bb68abddc7ed59796` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`. The candidate was then
repinned to `9e5a4e5a38fdf67fac3a7c1bb68abddc7ed59796` with `generated_at`
unchanged at `2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`dc5954b9fc1e1aff87a6e3c60fec90bb5c85bc1a1301e09e61ad19dba4b2feb7`, and the
candidate checker passes.

Pre-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API source-test evidence only. Production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL and PowerDNS
proof, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA
remain open.
