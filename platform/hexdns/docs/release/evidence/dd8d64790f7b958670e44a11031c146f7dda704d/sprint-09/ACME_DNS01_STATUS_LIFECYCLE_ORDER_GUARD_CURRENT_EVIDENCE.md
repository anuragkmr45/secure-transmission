# ACME DNS-01 Status Lifecycle Order Guard Current Evidence

- Date: 2026-07-28
- Source commit: `bff95c4ec3b5f6387e8132a1675ed78ca4e72159`
- Scope: bounded HDNS-B0018/S005 Manager API status-truth hardening.

## Change

ACME DNS-01 status projection now treats retained lifecycle metadata as valid
only when `createdAt` and `updatedAt` are both canonical UTC RFC3339Nano
timestamps and `createdAt` is not later than `updatedAt`.

An expired retained intent with impossible lifecycle order now remains
ambiguous instead of being converted to terminal expired evidence, suppressing
the contradictory lifecycle timestamps and avoiding `acme_dns01.intent.expired`
audit mutation.

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because a
retained requested intent with `createdAt=2099-01-01T00:00:00Z` and an earlier
`updatedAt` was reported as `expired` and exposed the impossible `createdAt`
value:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusDoesNotExpireMalformedRetainedLifecycleTimestamp' -count=1
```

Result: expected failure in
`TestACMEDNS01StatusDoesNotExpireMalformedRetainedLifecycleTimestamp/createdAt_after_updatedAt`.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusDoesNotExpireMalformedRetainedLifecycleTimestamp|TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof|TestACMEDNS01ChallengeIntentMarkObservedRecordsOnlyPendingMatchingProof|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresObservedProof|TestACMEDNS01ChallengeIntentCleanupCompile' -count=1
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

Result: pass.

The HexShield integration candidate was checked after the source commit and
failed with the expected stale `hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`; the candidate was then
repinned to `bff95c4ec3b5f6387e8132a1675ed78ca4e72159`. The repinned
candidate SHA-256 is
`998bd46ad82580de23dba428b85dffb06f25a7c0afb935278bb8503565075c94`.

Cleanup audit found no project-scoped lab/HexDNS containers, volumes, networks
or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python cache, coverage,
build, or dist artifacts.

## Remaining Gates

This is Manager API source-test evidence only. Production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain
open.
