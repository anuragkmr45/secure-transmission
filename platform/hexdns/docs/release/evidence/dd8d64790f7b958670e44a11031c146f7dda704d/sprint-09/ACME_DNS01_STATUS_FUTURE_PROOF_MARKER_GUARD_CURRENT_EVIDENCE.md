---
title: ACME DNS-01 status future proof marker guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Status Future Proof Marker Guard Evidence

Source commit: `1bc7666e94c8738f5bbcf1da6e3e66b0a2862df1`

## Summary

Manager ACME DNS-01 status serialization now treats retained future lifecycle
proof markers as ambiguous when they appear under an earlier intent status. A
requested intent cannot report retained observed proof, an observed intent
cannot report cleanup-request proof, and a cleanup-delivered intent cannot
expose a cleaned timestamp before the retained status reaches the matching
lifecycle stage.

Ambiguous projections continue to blank proof/progress timestamps and delivery
proof markers, and report `providerStatus`, `agentStatus`, and
`propagationState` as `ambiguous` with success/progress booleans false.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the serializer fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1` failed because requested, observed, and cleanup-delivered statuses exposed future lifecycle proof markers.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` before the manifest repin,
then passed after `hexdns_commit_sha` was updated to
`1bc7666e94c8738f5bbcf1da6e3e66b0a2862df1`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager API source-test and candidate-pin evidence only. It
does not prove production DNS/VIP/independent observation, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` and `HDNS-S005` remain In Progress.
