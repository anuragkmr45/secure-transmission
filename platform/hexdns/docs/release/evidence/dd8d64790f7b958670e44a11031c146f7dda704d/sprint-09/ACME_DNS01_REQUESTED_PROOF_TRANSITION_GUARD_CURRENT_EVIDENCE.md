# ACME DNS-01 Requested Proof Transition Guard Current Evidence

- Date: 2026-07-28
- Source commit: `6657f9cfd38b866d2d58c5fd1d0424c2d3a92fd4`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager store ACME DNS-01 requested-to-desired proof hardening.

## Change

ACME DNS-01 requested intent proof now requires coherent request-time deadline
metadata before the store exposes a retained row to desired-state compilation or
advances it to `desired`. The clean pending proof predicates now require valid
`presentRequestedAt`/`expiresAt` ordering for requested, desired, queued,
delivered, Agent-acknowledged, and observation-pending states without applying
the active-expiry window to later cleanup proof.

## Expected-Red Proof

Before the implementation, the focused Dockerized store regression failed
because corrupt requested rows were still listed for desired-state compilation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine gofmt -w internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentRequestedProofRequiresRequestTimeForCompileAndDesired -count=1
```

Result: expected failure. Requested rows with
`presentRequestedAt=not-rfc3339` or expiry deadline before the retained present
request were returned from `ListRequestedACMEDNS01ChallengeIntentProtectedValues`
and could advance toward desired-state compilation.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine gofmt -w internal/store/acme_dns01_intent.go internal/store/acme_dns01_intent_test.go && docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store ./internal/api -run 'TestACMEDNS01ChallengeIntentRequestedProofRequiresRequestTimeForCompileAndDesired|TestACMEDNS01PresentRejectsSameKeyCorruptRequestTimeReplayAsPending|TestACMEDNS01PresentRejectsSameKeyExpiredIntentReplayAsPending|TestACMEDNS01PresentReplaysRetainedPendingIntentStatuses|TestACMEDNS01ChallengeIntent.*(MarkDesired|MarkQueued|Expire|Expired|Replay|Proof)' -count=1
```

Result: pass.

An initial broader Manager run exposed that cleanup proof must not depend on an
unexpired present deadline after observation; the predicate was narrowed and the
failed cleanup regressions were rerun:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentRequestedProofRequiresRequestTimeForCompileAndDesired|TestACMEDNS01ChallengeIntentCompileCleanupDesiredStateRemovesExactValueOnly|TestNodeConfigApplyMarksCleanupDesiredACMEDNS01IntentsDelivered' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|ReplayPendingRejectsCorruptAgentAcknowledgementProof|RejectsSameKeyCorruptRequestTimeReplayAsPending|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned|CleanupDelivered|MarkDesired|MarkQueued)' -count=1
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
`6657f9cfd38b866d2d58c5fd1d0424c2d3a92fd4` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/store/acme_dns01_intent.go`. The candidate was
then repinned to `6657f9cfd38b866d2d58c5fd1d0424c2d3a92fd4` with
`generated_at` unchanged at `2026-07-27T09:16:14Z`. The repinned candidate
SHA-256 is
`5e1ae5a142285333fb590c9e431f927a96a37e1459d1f94ef8044d1ebc635661`, and the
candidate checker passes.

Pre-source-commit and post-evidence cleanup audits found no project-scoped
lab/HexDNS containers, volumes, networks or images, and no `.hexdns-lab`,
`.hexdns-airgap-work`, Python cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager store source-test evidence only. Production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL and PowerDNS
proof, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA
remain open.
