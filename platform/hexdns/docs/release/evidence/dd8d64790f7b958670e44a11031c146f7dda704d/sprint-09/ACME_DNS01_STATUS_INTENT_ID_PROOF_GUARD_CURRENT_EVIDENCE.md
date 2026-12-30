---
title: ACME DNS-01 Status Intent ID Proof Guard Current Evidence
status: current
evidence_date: 2026-07-29
source_commit: fe312c2c37e8f8724e0c66f024e88df966434d6d
scope: HDNS-B0018, HDNS-S005
---

# ACME DNS-01 Status Intent ID Proof Guard Current Evidence

## Summary

Source commit `fe312c2c37e8f8724e0c66f024e88df966434d6d` makes Manager ACME
DNS-01 status projection fail closed when retained intent IDs are malformed.
Comma-bearing retained IDs now project as ambiguous and do not expose the
malformed `intentId` or ID-derived `auditEvidenceReference`.

This is bounded Manager API source-test and HexShield candidate-pin hardening
only. It does not prove production DNS/VIP behavior, production independent
observer evidence, production PostgreSQL/PowerDNS proof, clean-target
`HDNS-T0398`, external acceptance, UAT, release, or GA.

## Verification

- Expected-red focused Dockerized API status regression failed before
  implementation because `intentId=adci-status,truth` was returned in public
  status and in `auditEvidenceReference` while the row projected as normal
  pending publication.
- Focused Dockerized API status regression passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof/requested_with_malformed_retained_intent_id' -count=1 -v`.
- Adjacent Dockerized ACME DNS-01 API subset passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Status|Present|Cleanup|Check)' -count=1 -v`.
- Adjacent Dockerized ACME DNS-01 store subset passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Create|Validation|RequestedPublication|RequestedList|CleanupRequestedList|CleanupPublication|CompileDesired|CompileCleanup|Mark)' -count=1 -v`.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, and active-index validation.
- `make contract-check-strict` failed before candidate repin with the expected
  stale `hexdns_commit_sha` diagnostic for
  `services/manager-api/internal/api/acme_dns01.go`.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed after
  `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to source commit `fe312c2c37e8f8724e0c66f024e88df966434d6d`.
- Repinned candidate SHA-256:
  `c410647771798a79bc4c54e255b85253d6fa05b98aa7c3512b4fa0d51e7fa8d6`.

## Cleanup

Pre-source-commit and post-source-commit cleanup audits found no generated
cache files and no project-scoped HexDNS, HexShield, lab, Manager, PowerDNS,
dnsdist, ACME, or Postgres containers, volumes, or networks.
