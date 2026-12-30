---
title: ACME DNS-01 expired time proof guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Expired Time Proof Guard Evidence

Source commit: `37d40d866c6e870c53995a4fefcb776afa15c75a`

## Summary

Manager ACME DNS-01 terminal expiry proof requires a canonical past `expiresAt`
timestamp in addition to terminal failure code/reason proof.

Expired retained-intent replay ignores rows whose `expiresAt` is malformed,
non-canonical, or still in the future. Public status projection also treats an
`expired` status label with future or malformed expiry time as ambiguous and
blanks proof timestamps, delivery markers, and failure fields.

Current source extends that guard to pending expiry mutation and non-terminal
status projection. A malformed retained `expiresAt` can still block unsafe
forward progress, but it no longer authorizes the store to write terminal
`expired` proof. Public status projection treats any malformed retained
`expiresAt` as ambiguous instead of reporting pending Agent publication or
cleanup status.

This prevents malformed timestamp fragments from becoming terminal expiry proof
or from preserving a retryable pending status claim.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `edeb7b1e205b22b5d5a45800fba31d002a6cb0aa0b0ac7a6ab4395cf599d8131` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `e75f3c709ba1fa005c88a7e717986816339c65768efd34e905c76522b20eea08` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `85bbb34d2c5190d9ca89e83f3c3b5958d34a2c15552a7b58ebbfe7df0a8094c9` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store ./internal/api -run 'TestACMEDNS01ChallengeIntentMarkExpiredRequiresCanonicalExpiresAt|TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1`
- `make test-manager`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go`,
`services/manager-api/internal/store/acme_dns01_intent.go` before the manifest
repin, then passed after `hexdns_commit_sha` was updated to
`37d40d866c6e870c53995a4fefcb776afa15c75a`.

## Cleanup

Pre-commit cleanup audit found no project-scoped `lab_` or `hexdns`
containers, volumes or images, and no `.hexdns-lab`, Python cache, coverage or
tmp artifacts.

## Remaining Gates

This is bounded Manager API/store source-test and HexShield candidate-pin
evidence only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
