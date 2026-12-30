---
title: ACME DNS-01 Retained Intent ID Guard Current Evidence
status: current
evidence_date: 2026-07-29
source_commit: f945bdeadef3bef15e5c7fcab3cafc3e67493bc6
scope: HDNS-B0018, HDNS-S005
---

# ACME DNS-01 Retained Intent ID Guard Current Evidence

## Summary

Source commit `f945bdeadef3bef15e5c7fcab3cafc3e67493bc6` makes ACME DNS-01
intent IDs reject commas, control characters, invalid UTF-8, whitespace drift,
and overlong values before direct store scope use, desired-state compile input
trust, or retained publication proof trust. Corrupt retained requested rows
with comma/control intent IDs no longer disclose protected DNS-01 values for
Agent publication.

This is bounded Manager store source-test and HexShield candidate-pin
hardening only. It does not prove production DNS/VIP behavior, production
independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, or GA.

## Verification

- Expected-red focused Dockerized store regression failed before implementation
  because retained requested rows with comma/control intent IDs were returned
  by the requested protected-value publication list.
- Focused Dockerized store regression passed:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(RequestedListRejectsCorruptPublicationProof|CleanupRequestedListRejectsCorruptPublicationProof)' -count=1 -v`.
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
  repinned to source commit `f945bdeadef3bef15e5c7fcab3cafc3e67493bc6`.
- Repinned candidate SHA-256:
  `154bd9ca55d6601e450b1fcd613b6dbb530ebe7b6413df0f67d0a1726a11121a`.

## Cleanup

Pre-source-commit and post-source-commit cleanup audits found no generated
cache files and no project-scoped HexDNS, HexShield, lab, Manager, PowerDNS,
dnsdist, ACME, or Postgres containers, volumes, or networks.
