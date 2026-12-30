---
title: ACME DNS-01 terminal failure code status guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Terminal Failure Code Status Guard Evidence

Source commit: `caf6167e049913ef95c2fd0f79530c9853cb30b7`

## Summary

Manager ACME DNS-01 status serialization now validates that retained terminal
failure proof matches the terminal status label. `expired` rows require
`failureCode=ACME_DNS01_INTENT_EXPIRED` plus a non-empty failure reason and
canonical past expiry proof. `failed` rows require complete terminal failure
proof with an allow-listed terminal publication/cleanup failure code and a
clean non-empty reason.

Retained terminal rows with swapped, unknown, request-validation, or malformed
failure-code/reason proof now project as `ambiguous`, suppressing failure
fields, proof timestamps, delivery markers and observation booleans. This
prevents a corrupted row from reporting `expired` with a failed propagation
cause, or `failed` with expiry, arbitrary, input-validation, or control-character
proof.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1`
- `make test-manager`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` before the manifest repin,
then passed after `hexdns_commit_sha` was updated to
`caf6167e049913ef95c2fd0f79530c9853cb30b7`.

## Cleanup

Pre-commit cleanup audit found no project-scoped `lab_` or `hexdns`
containers, volumes or images, and no `.hexdns-lab`, Python cache, coverage or
tmp artifacts.

## Remaining Gates

This is bounded Manager API source-test and HexShield candidate-pin evidence
only. It does not prove production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
