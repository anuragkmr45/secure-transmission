# ACME DNS-01 Status Delivery Proof Guard Current Evidence

Date: 2026-07-28

Source commit: `19652b13983fa2f1e9b7e1114992c7ad38bae2e4`

Reviewed file hashes:

- `services/manager-api/internal/api/acme_dns01.go`: `bd0619b33730dcaff8feb5e6c57df03073e88b7647034cc686468009ff4bf591`
- `services/manager-api/internal/api/acme_dns01_test.go`: `ec7e4ba092fd3efaa0a414d45e656c63000b8f06a4da509df52a978dae071eca`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `def43423e0ac6e58ca14554f38ac8733655b9e914de2dd07c0d4452606605abf`

## Scope

This slice tightens ACME DNS-01 status projection for retained Agent publication proof.

`desired`, `queued`, and `delivered` intent labels now project as ambiguous unless the retained row also carries a positive desired generation and a valid delivery identity. This prevents stale or corrupt retained rows from exposing public delivery labels or proof markers without the minimum Agent-delivery proof chain.

## Verification

Expected-red verification before implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1`
- Failed for `desired label without delivery proof` and `queued label with malformed delivery proof` because both projected normal pending publication state.

Commands passed after implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for `services/manager-api/internal/api/acme_dns01.go` before the candidate metadata repin and passed after `hexdns_commit_sha` was repinned to `19652b13983fa2f1e9b7e1114992c7ad38bae2e4`.

## Cleanup

Post-run cleanup audit found no project-scoped lab/HexDNS containers, volumes, or networks and no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache, or coverage artifacts.

## Limits

This is bounded Manager API source-test and candidate-pin evidence only. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open.
