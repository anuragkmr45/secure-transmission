---
title: ACME DNS-01 terminal failure proof status guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Terminal Failure Proof Status Guard Evidence

Source commit: `d258593d9f16561c86a3be1eccd314fd0433cf3f`

## Summary

Manager ACME DNS-01 status serialization now requires retained terminal failure
proof before projecting `failed` or `expired` intent rows as normal terminal
statuses. A corrupted or legacy row with `status=failed` or `status=expired`
but no `failureCode` or `failureReason` now projects as `ambiguous`.

Rows that retain explicit terminal failure proof continue to project as
`failed` or `expired`, and non-ambiguous terminal responses continue exposing
their failure code and reason. Ambiguous status responses keep suppressing
failure fields, proof timestamps, delivery proof markers, authoritative
observation booleans, and cleanup observation booleans.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api ./internal/store -run 'TestACMEDNS01Status|TestACMEDNS01.*Proof|TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure|TestACMEDNS01ChallengeIntent.*Expired|TestACMEDNS01ChallengeIntentLifecycleRequiresRetainedAgentPublicationProof' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` before the manifest repin,
then passed after `hexdns_commit_sha` was updated to
`d258593d9f16561c86a3be1eccd314fd0433cf3f`.

## Cleanup

Pre-commit cleanup audit found no project-scoped `lab_` or `hexdns`
containers, volumes or images, and no `.hexdns-lab`, Python cache, coverage or
tmp artifacts.

## Remaining Gates

This is bounded Manager API source-test and HexShield candidate-pin evidence
only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
