---
title: ACME DNS-01 status value fingerprint guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Status Value Fingerprint Guard Evidence

Source commit: `0fb6378e3d39c73ec04c1ed1ef407eb0b2e3ec91`

## Summary

Manager ACME DNS-01 status projection now validates retained DNS-01 value
fingerprint proof before reporting normal lifecycle progress. The retained
fingerprint must be exact lowercase SHA-256 hex.

If the retained fingerprint is malformed, the status response projects
`intentStatus=ambiguous`, `providerStatus=ambiguous`, `agentStatus=ambiguous`
and `propagationState=ambiguous` through the existing proof-masking path. Status
polling also skips pending-intent expiry mutation when retained challenge
identity or value fingerprint proof is corrupt, so a damaged row returns a
truthful ambiguous status instead of surfacing a store conflict while trying to
record expiry.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `e0f3aa042fd3322403a04c8a9d9585be3e15a271c404859c6810f0523e829175` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `84c9a32cb7355f9093a6645f451795b3d723eb20bf668e72fb054457cbb60b82` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `99f604bddfb9f80808e45a2da14d3a08594fd41731aafb1c4161d5a2b5a0034a` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Status(DoesNotExpireMalformedRetainedValueFingerprint|SeparatesPresentObservationFromCleanupAbsenceProof)' -count=1` failed because an expired requested intent with `ValueFingerprint=not-a-sha256` returned HTTP 409 through the expiry mutation path, and a retained requested intent with the same malformed fingerprint projected normal `intent_recorded` progress.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Status(DoesNotExpireMalformedRetainedValueFingerprint|SeparatesPresentObservationFromCleanupAbsenceProof)' -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01(Status|Present(ReplaysRetainedPendingIntentStatuses|RejectsSameKeyRequestedReplayWithFutureProof|RejectsSameKeyExpiredIntentReplayAsPending)|Cleanup(RecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|RejectsCleanupRequestedReplayWithFutureProof)|CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured)|TestACMEDNS01.*Proof|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof|TestACMEDNS01ChallengeIntentMarkObservedRecordsOnlyPendingMatchingProof|TestACMEDNS01ChallengeIntentMarkCleanupRequestedRequiresObservedProof|TestACMEDNS01ChallengeIntentCleanupCompile' -count=1`
- `make test-manager`
- `make fmt-check`
- `python3 scripts/quality/validate_tracker.py`
- `make docs-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate manifest has been repinned to source commit
`0fb6378e3d39c73ec04c1ed1ef407eb0b2e3ec91`; the candidate checker passed after
the repin.

## Cleanup

Post-test cleanup audit found no project-scoped `lab_` or `hexdns` containers,
volumes, networks, images, `.hexdns-lab`, `.hexdns-airgap-work`, or Python cache
artifacts before the evidence commit. One unused `powerdns/pdns-auth-49:latest`
image matching the project Docker audit filter was removed, and the follow-up
Docker image audit was clean.

## Remaining Gates

This is bounded Manager API source-test and candidate-pin evidence only. It
does not prove production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS deployment, clean-target `HDNS-T0398`,
external HexShield/SecureCommKit acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
