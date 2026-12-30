# ACME DNS-01 Unknown Status Guard Current Evidence

Date: 2026-07-28

Source commit: `0ec3368805e550b94a04fb8d33e75e5196bf0d2d`

Reviewed file hashes:

- `services/manager-api/internal/api/acme_dns01.go`: `2717af4ea46e9a9b116ed88c4d224359b20047de46467a44df6a8c841d1696fe`
- `services/manager-api/internal/api/acme_dns01_test.go`: `83e1180975d85f92eb82001e3f3f6fc0925be350177f41335b7c09e2c6921ba1`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `b95af0beb72e60dcce5ec4ee523ff2e778541c2266380c010205febcce796f37`

## Scope

Unsupported retained ACME DNS-01 intent status labels now fail closed during public status projection.

Before this slice, an invalid retained status label projected `providerStatus=unknown`, `agentStatus=unknown`, and `propagationState=unknown`. The status proof classifier now treats unsupported labels as contradictory proof, forcing the response to `ambiguous` and preserving the existing marker suppression behavior.

## Verification

Expected-red verification before implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/unknown_retained_status_label' -count=1`
- Failed because unsupported retained status projected `unknown` instead of `ambiguous`.

Commands passed after implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/unknown_retained_status_label' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for `services/manager-api/internal/api/acme_dns01.go` before the candidate metadata repin and passed after `hexdns_commit_sha` was repinned to `0ec3368805e550b94a04fb8d33e75e5196bf0d2d`.

## Cleanup

Post-run cleanup audit found no project-scoped lab/HexDNS containers, volumes, or networks and no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache, or coverage artifacts.

## Limits

This is bounded Manager API source-test and candidate-pin evidence only. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open.
