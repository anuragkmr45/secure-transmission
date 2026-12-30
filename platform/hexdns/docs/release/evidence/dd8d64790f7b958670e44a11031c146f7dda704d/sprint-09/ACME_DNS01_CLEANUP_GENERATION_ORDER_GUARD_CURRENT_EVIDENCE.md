# ACME DNS-01 Cleanup Generation Order Guard Current Evidence

- Date: 2026-07-28
- Source commit: `d4d5e65cbb76a0cd62ec3a5708fb82d5988ee939`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API/store ACME DNS-01 proof-chain hardening.

## Change

ACME DNS-01 cleanup proof now requires `cleanupGeneration` to be newer than the
retained present `desiredGeneration`. A cleanup compile request that tries to
reuse the present generation is rejected, and retained cleanup-delivery proof
with `cleanupGeneration <= desiredGeneration` is treated as contradictory.

SeedStore and PostgresStore now enforce the same generation-order predicate for
cleanup compile, cleanup delivered mutation, cleaned mutation, cleaned replay,
and public status projection.

## Expected-Red Proof

Before the implementation, the focused Dockerized store regression failed
because stale cleanup generation proof was accepted:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentCleanup(CompileRequiresNewerCleanupGeneration|DeliveredRequiresNewerCleanupGeneration)' -count=1
```

Result: expected failure. Cleanup compile accepted `CleanupGeneration=9` with
`DesiredGeneration=9`, and cleanup delivery advanced a retained
`cleanup_desired` row when the cleanup generation equaled the present
generation.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/api/acme_dns01.go services/manager-api/internal/api/acme_dns01_test.go services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_postgres.go services/manager-api/internal/store/acme_dns01_intent_test.go services/manager-api/internal/store/node_delivery_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/cleanup_delivered_with_stale_cleanup_generation|TestACMEDNS01ChallengeIntentCleanup(CompileRequiresNewerCleanupGeneration|DeliveredRequiresNewerCleanupGeneration)|TestNodeConfigApplyMarksCleanupDesiredACMEDNS01IntentsDelivered' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned|CleanupDelivered)|TestNodeConfigApplyMarksCleanupDesiredACMEDNS01IntentsDelivered' -count=1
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
`d4d5e65cbb76a0cd62ec3a5708fb82d5988ee939` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`,
`services/manager-api/internal/store/acme_dns01_intent.go`, and
`services/manager-api/internal/store/acme_dns01_intent_postgres.go`. The
candidate was then repinned to `d4d5e65cbb76a0cd62ec3a5708fb82d5988ee939` with
`generated_at` unchanged at `2026-07-27T09:16:14Z`. The repinned candidate
SHA-256 is
`dd7f9d47c462f74fad8c4e77c95da5af1e5085b36d2e15885ad01d4ec5c817dd`.

Post-source-commit cleanup audit found no project-scoped lab/HexDNS containers,
volumes, networks or images, and no `.hexdns-lab`, `.hexdns-airgap-work`, Python
cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API/store source-test evidence only. Production DNS/VIP
behavior, production independent observer evidence, production PostgreSQL and
PowerDNS proof, clean-target `HDNS-T0398`, external acceptance, UAT, release,
and GA remain open.
