# ACME DNS-01 Ambiguous Intent Status Guard Current Evidence

Date: 2026-07-28

Source commit: `e95c2403420802c63b8a52b9e4745049dfcbcf18`

Reviewed file hashes:

- `services/manager-api/internal/api/acme_dns01.go`: `cd10b8ab9bf18600e69c85d12b5aeac20b8ba3bbd99a443c663de4c5c6f9d8fd`
- `services/manager-api/internal/api/acme_dns01_test.go`: `7f186fabcabcf5c6d45683503949110b6ffcadf37609f02616e2ca53a2c4d079`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `e3b49bfdb2ace5a0f7d884fc9dda12c4e2a31138540e3c2658db97b19dd87c15`

## Scope

Ambiguous ACME DNS-01 status projection now masks the public `intentStatus` field to `ambiguous`.

Before this slice, ambiguous projections already suppressed delivery markers and proof timestamps, but `intentStatus` still echoed the retained status label. Unsupported or contradictory retained rows could therefore expose public status vocabulary that did not match the proof-chain classification. The serializer now keeps `intentStatus`, `providerStatus`, `agentStatus`, and `propagationState` aligned on `ambiguous` whenever retained proof is ambiguous.

## Verification

Expected-red verification before implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1`
- Failed because ambiguous projections still exposed retained labels such as `observed`, `requested`, `desired`, `queued`, `failed`, `expired`, `cleaned`, and unsupported retained status text through `intentStatus`.

Commands passed after implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for `services/manager-api/internal/api/acme_dns01.go` before the candidate metadata repin and passed after `hexdns_commit_sha` was repinned to `e95c2403420802c63b8a52b9e4745049dfcbcf18`.

## Cleanup

Post-run cleanup audit found no project-scoped lab/HexDNS containers, volumes, or networks and no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache, or coverage artifacts.

## Limits

This is bounded Manager API source-test and candidate-pin evidence only. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open.
