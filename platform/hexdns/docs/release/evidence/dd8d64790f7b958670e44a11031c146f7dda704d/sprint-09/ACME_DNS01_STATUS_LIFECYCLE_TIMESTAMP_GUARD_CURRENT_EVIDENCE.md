# ACME DNS-01 Status Lifecycle Timestamp Guard Current Evidence

Date: 2026-07-28

Source commit: `e4352fb5f800bca3d10f3adf987368234ca5bd76`

Reviewed file hashes:

- `services/manager-api/internal/api/acme_dns01.go`: `5a976ad07a70d8ef5744999ebdab4fc5a89d7c60df1e1a672429c63a6d842482`
- `services/manager-api/internal/api/acme_dns01_test.go`: `1ba4dfc614d1178c3d3beecd95d294694d615994989eebfcef74e83428f0b56f`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `8930eb8ccdc9e1b0ef0f66695116d749c5f86baad342125086877306f69a9638`

## Scope

ACME DNS-01 status projection now omits malformed public lifecycle timestamps.

Before this slice, ambiguous retained proof with malformed `expiresAt` and non-ambiguous retained rows with malformed `createdAt` or `updatedAt` could echo those malformed strings through the public status response. That violated the status result timestamp contract and let clients treat malformed retained metadata as current API evidence. The serializer now emits `expiresAt`, `createdAt`, and `updatedAt` only when each value is a canonical UTC RFC3339Nano timestamp.

## Verification

Expected-red verification before implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1`
- Failed because the status response exposed malformed `expiresAt`, `createdAt`, and `updatedAt` values.

Commands passed after implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for `services/manager-api/internal/api/acme_dns01.go` before the candidate metadata repin and passed after `hexdns_commit_sha` was repinned to `e4352fb5f800bca3d10f3adf987368234ca5bd76`.

## Cleanup

Pre-commit cleanup audit found no project-scoped lab/HexDNS containers, volumes, or networks and no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache, or coverage artifacts.

## Limits

This is bounded Manager API source-test and candidate-pin evidence only. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open.
