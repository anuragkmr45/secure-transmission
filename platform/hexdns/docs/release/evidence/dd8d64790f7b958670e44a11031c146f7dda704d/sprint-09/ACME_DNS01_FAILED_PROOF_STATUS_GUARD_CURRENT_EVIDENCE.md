---
title: ACME DNS-01 failed proof status guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Failed Proof Status Guard Evidence

Source commit: `ab99b7826649b904bed95dcc03ab9978fd5bfc3e`

## Summary

Manager ACME DNS-01 status serialization now suppresses retained success-proof
booleans for `failed` and explicit `ambiguous` terminal intent labels when
those rows contain contradictory present or cleanup observation proof. Such rows
project as `providerStatus=ambiguous`, `agentStatus=ambiguous`, and
`propagationState=ambiguous`, with `authoritativeObserved=false`,
`cleanupObserved=false`, and `independentAuthoritativeObserved=false`.

This extends the same proof-projection rule used for contradictory `expired`
rows: terminal failure or ambiguity cannot simultaneously be reported as
successful authoritative DNS-01 observation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Expected-red before the implementation fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1` failed because `failed` and `ambiguous` intents with contradictory retained observation proof still reported `authoritativeObserved=true` and `independentAuthoritativeObserved=true`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` before the manifest repin,
then passed after `hexdns_commit_sha` was updated to
`ab99b7826649b904bed95dcc03ab9978fd5bfc3e`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `lab_` or `hexdns` containers, volumes, or images.

## Remaining Gates

This is bounded Manager API source-test and HexShield candidate-pin evidence
only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
