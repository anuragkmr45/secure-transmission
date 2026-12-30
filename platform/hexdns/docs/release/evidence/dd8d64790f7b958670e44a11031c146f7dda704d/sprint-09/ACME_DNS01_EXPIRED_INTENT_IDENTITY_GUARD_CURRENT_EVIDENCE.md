---
title: ACME DNS-01 Expired Intent Identity Guard Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 9c6c37cff33bf9c952c6ec7e217785209b35a2eb
evidence_date: 2026-07-29
---

# ACME DNS-01 Expired Intent Identity Guard Current Evidence

Source commit `9c6c37cff33bf9c952c6ec7e217785209b35a2eb` makes Manager
ACME DNS-01 terminal expiry transitions require retained publication identity
proof before a durable intent can be replayed, advanced, audited, or returned
by store expiry selection.

## Verification

- Expected-red focused Dockerized store regression failed before
  implementation: `TestACMEDNS01ChallengeIntentMarkExpiredIgnoresMalformedRetainedIntentID`
  returned and mutated `ID:"adci-expired,malformed"` as terminal expired.
- Focused Dockerized store regression passed after malformed retained IDs are
  ignored for both initial expiry transition and expired replay.
- Adjacent Dockerized ACME DNS-01 store expiry/replay subset passed.
- Adjacent Dockerized ACME DNS-01 API expiry/status subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, `make tracker-check`, and active-index validation passed;
  `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `9c6c37cff33bf9c952c6ec7e217785209b35a2eb`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `a66e582f343c7f1ec830c3b08f82bd8f9fdf5899c01bd294569d83b5608144d9`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `bb1c9686b8bdbb7bc2996ec5a0bb4bba0b1c3d1f367a84f5c834b311778f5193`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go` SHA-256:
  `c6eca69a0c567d8b7a7a939a5d392fecf6a86f4c131d34e0d26f1980317f937d`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `f5849aac467fc7921b7620e691469f958b630dc8a75b5f9bae3b9baee248ab94`

## Cleanup

Post-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded Manager store source-test and HexShield candidate-pin
hardening only. Production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398,
external acceptance, UAT, release, and GA remain open. `HDNS-B0018` and
`HDNS-S005` remain In Progress.
