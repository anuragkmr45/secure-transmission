---
title: ACME DNS-01 requested replay proof fragment guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Requested Replay Proof Fragment Guard Evidence

Source commit: `8f75fec0af16d7aa671c7132b2c0bfc439a595be`

## Summary

Manager ACME DNS-01 present idempotency replay now rejects retained future
publication proof fragments. A same-key replay may still return `202 Accepted`
for valid pending Agent-publication states, but the retained intent must match
the proof chain for its status:

- `requested` rows must not contain desired generation, delivery identity, Agent
  acknowledgement, observation, cleanup, or failure markers.
- `desired`, `queued`, and `delivered` rows must contain desired generation and
  delivery identity, but no Agent acknowledgement, observation, cleanup, or
  failure markers.
- `agent_acknowledged` rows must contain desired generation, delivery identity,
  and Agent acknowledgement, but no observation, cleanup, or failure markers.

This prevents a corrupted retained `requested` row from being hidden behind a
fresh `awaiting_agent_publication` replay response.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01PresentRejectsSameKeyRequestedReplayWithFutureProof -count=1` failed because same-key present replay returned `202 Accepted` for a retained `requested` intent with future delivery proof.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01PresentRejectsSameKeyRequestedReplayWithFutureProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntent.*Requested|TestACMEDNS01ChallengeIntent.*Desired|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof|TestACMEDNS01ChallengeIntentCompileDesiredState|TestACMEDNS01ChallengeIntentCleanupCompile' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` before the manifest repin, then
passed after `hexdns_commit_sha` was updated to
`8f75fec0af16d7aa671c7132b2c0bfc439a595be`.

## Cleanup

Post-test cleanup audit found no project-scoped `lab_` or `hexdns` containers,
volumes, or images before the source commit and after the source commit.

## Remaining Gates

This is bounded Manager API source-test and candidate-pin evidence only. It
does not prove production DNS/VIP/independent observation, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` and `HDNS-S005` remain In Progress.
