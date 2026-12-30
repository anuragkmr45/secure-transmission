---
title: ACME DNS-01 Optional Identity Comma Guard Current Evidence
status: current
evidence_date: 2026-07-29
source_commit: ed14c696b87713b790cc2087d43177378d12fc82
scope: HDNS-B0018, HDNS-S005
---

# ACME DNS-01 Optional Identity Comma Guard Current Evidence

## Summary

Source commit `ed14c696b87713b790cc2087d43177378d12fc82` makes ACME
DNS-01 retained optional identities comma-free for Manager API status
projection and store normalization. Comma-bearing `certificateRequestID` and
`correlationID` values are rejected before intent creation and are treated as
ambiguous retained proof if a corrupt row is later projected through status.

This is bounded Manager API/store source-test and HexShield candidate-pin
hardening only. It does not prove production DNS/VIP behavior, production
independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, or GA.

## Verification

- Expected-red focused Dockerized store regression failed before implementation
  because `comma certificate request identity` was accepted during intent
  creation.
- Expected-red focused Dockerized API status regression failed before
  implementation because comma-bearing retained certificate request and
  correlation identities projected non-ambiguous pending proof.
- Focused Dockerized store regression passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentValidationFailsClosed' -count=1 -v`.
- Focused Dockerized API regression passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1 -v`.
- Adjacent Dockerized ACME DNS-01 store subset passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Create|Validation|RequestedPublication|CleanupPublication|CompileDesired|CompileCleanup|Mark)' -count=1 -v`.
- Adjacent Dockerized ACME DNS-01 API subset passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Status|Present|Cleanup|Check)' -count=1 -v`.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `make secret-scan`,
  `git diff --check`, and `make tracker-check`.
- `make contract-check-strict` failed before candidate repin with the expected
  stale `hexdns_commit_sha` diagnostic for
  `services/manager-api/internal/api/acme_dns01.go` and
  `services/manager-api/internal/store/acme_dns01_intent.go`.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed after
  `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to source commit `ed14c696b87713b790cc2087d43177378d12fc82`.
- Repinned candidate SHA-256:
  `e5a2e2a176d215279f0007cff89be95c09feda090b071ecf21b3ebdff7384f1e`.

## Cleanup

Pre-source-commit cleanup audit found no generated files and no
project-scoped HexDNS, HexShield, lab, Manager, PowerDNS, dnsdist, or ACME
containers, volumes, or networks.
