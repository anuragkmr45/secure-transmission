# ACME DNS-01 Present Replay ACK Proof Guard Current Evidence

- Date: 2026-07-28
- Source commit: `9eddb85e795e97f7a31450f2f7ce21f9a638dee9`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager API ACME DNS-01 same-key present replay proof hardening.

## Change

ACME DNS-01 same-key present replay validation now requires retained
`agent_acknowledged` intents to carry a clean Agent acknowledgement proof before
the API treats them as still pending Agent publication. The API replay predicate
now verifies the retained acknowledgement timestamp is canonical and not earlier
than the original present request, while preserving valid pending replay behavior
for clean Agent-acknowledged rows.

## Expected-Red Proof

Before the implementation, the focused Dockerized Manager API regression failed
because malformed and request-before-ACK-retained proof was still accepted by the
API replay predicate:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01PresentReplayPendingRejectsCorruptAgentAcknowledgementProof -count=1
```

Result: expected failure. The API replay predicate accepted
`agentAcknowledgedAt=not-rfc3339` and an acknowledgement timestamp earlier than
`presentRequestedAt` as pending same-key replay proof.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01PresentReplayPendingRejectsCorruptAgentAcknowledgementProof|TestACMEDNS01PresentReplaysRetainedPendingIntentStatuses|TestACMEDNS01PresentRejectsSameKeyRequestedReplayWithFutureProof|TestACMEDNS01PresentRejectsSameKeyExpiredIntentReplayAsPending' -count=1
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine gofmt -w internal/api/acme_dns01.go internal/api/acme_dns01_test.go
```

Result: pass.

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|ReplayPendingRejectsCorruptAgentAcknowledgementProof|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*(Expire|Expired|Proof|Replay|Lifecycle|CleanupCompile|Observed|CleanupRequested|Cleaned|CleanupDelivered)' -count=1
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
`9eddb85e795e97f7a31450f2f7ce21f9a638dee9` and failed with the expected stale
`hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`. The candidate was then
repinned to `9eddb85e795e97f7a31450f2f7ce21f9a638dee9` with `generated_at`
unchanged at `2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`107068fbbbdb97a48f2dfbf3c18423debf193fba800a782b49480b26cdfba8f2`, and the
candidate checker passes.

Pre-source-commit and post-evidence cleanup audits found no project-scoped
lab/HexDNS containers, volumes, networks or images, and no `.hexdns-lab`,
`.hexdns-airgap-work`, Python cache, coverage, build, or dist artifacts.

## Remaining Gates

This is Manager API source-test evidence only. Production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL and PowerDNS
proof, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA
remain open.
