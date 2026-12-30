---
title: ACME DNS-01 Requester Identity Comma Guard Current Evidence
status: current
evidence_date: 2026-07-29
source_commit: b619faa43aea52f4bce81222943ff313ea835e75
scope: HDNS-B0018, HDNS-S005
---

# ACME DNS-01 Requester Identity Comma Guard Current Evidence

## Summary

Source commit `b619faa43aea52f4bce81222943ff313ea835e75` makes ACME
DNS-01 requester identities comma-free in Manager store create normalization
and retained publication proof validation. Comma-bearing requester identities
are rejected before intent creation and are excluded from protected-value
publication lists before desired-state compilation.

This is bounded Manager store source-test and HexShield candidate-pin
hardening only. It does not prove production DNS/VIP behavior, production
independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, or GA.

## Verification

- Expected-red focused Dockerized store regression failed before implementation
  because `RequesterIdentity=securecomm,acme` was accepted during intent
  creation.
- Expected-red focused Dockerized store regression failed before implementation
  because a retained requested row with `RequesterIdentity=securecomm,acme` was
  returned by the requested protected-value publication list.
- Focused Dockerized store regression passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(ValidationFailsClosed|RequestedListRejectsCorruptPublicationProof|CleanupRequestedListRejectsCorruptPublicationProof)' -count=1 -v`.
- Adjacent Dockerized ACME DNS-01 store subset passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Create|Validation|RequestedPublication|RequestedList|CleanupRequestedList|CleanupPublication|CompileDesired|CompileCleanup|Mark)' -count=1 -v`.
- Adjacent Dockerized ACME DNS-01 API subset passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Status|Present|Cleanup|Check)' -count=1 -v`.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, and active-index validation.
- `make contract-check-strict` failed before candidate repin with the expected
  stale `hexdns_commit_sha` diagnostic for
  `services/manager-api/internal/store/acme_dns01_intent.go`.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed after
  `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to source commit `b619faa43aea52f4bce81222943ff313ea835e75`.
- Repinned candidate SHA-256:
  `b9d85793c595e5e2eda1cd19da875599128bf3bbb41f4f1869bc1441fa9739cd`.

## Cleanup

Pre-source-commit cleanup audit found no generated files and no
project-scoped HexDNS, HexShield, lab, Manager, PowerDNS, dnsdist, ACME, or
Postgres containers, volumes, or networks.
