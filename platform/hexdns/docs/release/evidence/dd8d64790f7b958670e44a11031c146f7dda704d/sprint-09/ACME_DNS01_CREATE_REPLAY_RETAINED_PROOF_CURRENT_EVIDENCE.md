---
title: ACME DNS-01 Create Replay Retained Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 562cf102f1bcebd0b7533ab10ad7501876186a45
evidence_date: 2026-07-29
---

# ACME DNS-01 Create Replay Retained Proof Current Evidence

Source commit `562cf102f1bcebd0b7533ab10ad7501876186a45` makes Manager
ACME DNS-01 idempotent create replay require retained publication identity
proof before returning a retained pending intent.

## Verification

- Expected-red focused Dockerized store regression failed with the guard
  temporarily removed:
  `TestACMEDNS01ChallengeIntentCreateReplayRequiresRetainedPublicationIdentityProof`
  returned a retained requested intent with corrupted protected-value-key proof
  and `Replayed=true`.
- Focused Dockerized store regression passed after SeedStore and PostgresStore
  create replay paths validate retained publication identity proof against the
  owning zone before returning a retained intent.
- Adjacent Dockerized ACME DNS-01 store create/replay/proof-chain subset
  passed.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, `make tracker-check`, and active-index validation passed;
  `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `562cf102f1bcebd0b7533ab10ad7501876186a45`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `22c56ac07b9d27898a21154178023b690b6fa361451373c74552a5823af8f2d0`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `6ac78c0f50f95aa5615e0d6bf3c9545b68c8a7f879b38ad42b886ce0199a81eb`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`
  SHA-256:
  `d1e7c2f9f471a810bf6bd72ebc073d8992e840acfd3960709949bfdfabd01139`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `18d51e6801fe78abc5d1af42e63892b964b568d9e13e2ffa58552a18f60355a7`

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
