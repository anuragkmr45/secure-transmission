---
title: ACME DNS-01 Retained Proof Zone Exactness Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 41aee2811829035a699b060d247d1537aa9257ab
evidence_date: 2026-07-29
---

# ACME DNS-01 Retained Proof Zone Exactness Current Evidence

Source commit `41aee2811829035a699b060d247d1537aa9257ab` makes the
shared ACME DNS-01 retained publication proof helper require exact caller
zone-name input before trusting retained publication identity metadata.

The store still accepts the normal stored zone form without a trailing dot,
but padded, uppercase, control-character, invalid UTF-8, or empty zone-name
inputs fail closed instead of being silently canonicalized into proof.

## Verification

- Expected-red focused Dockerized store regression failed with the exact-zone
  guard temporarily removed:
  `TestACMEDNS01ChallengeIntentRetainedPublicationProofRequiresExactZoneName`
  accepted `" prod.corp.internal"` as retained publication proof.
- Focused Dockerized store regression passed after the shared proof helper
  rejects malformed zone-name inputs for both SeedStore and PostgresStore
  proof callers.
- Adjacent Dockerized ACME DNS-01 store retained-proof subset passed.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale
  HexShield candidate diagnostic: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, and active-index validation
  passed; `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` changed before
  the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `41aee2811829035a699b060d247d1537aa9257ab`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `77b4feab84b6375b81efd03271557a4cbc350333a8b5d57a2ad6b6fed3ddef29`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `7d4211b1e4e6277b8e86913b5ea2d8478efff17d212777bcaae2c68cf5e64d98`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `7366a535e8e20e149e8b72ef14b48fe7ae9c2b99a273d0ad1b69ce4ebca686e2`

## Cleanup

Pre-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded Manager store source-test and HexShield candidate-pin
hardening only. Production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398,
external acceptance, UAT, release, and GA remain open. `HDNS-B0018` and
`HDNS-S005` remain In Progress.
