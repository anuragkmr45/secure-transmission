---
title: ACME DNS-01 Active Conflict Retained Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 55cc364671d32e72499c5b1ec83f07841f6b3225
evidence_date: 2026-07-29
---

# ACME DNS-01 Active Conflict Retained Proof Current Evidence

Source commit `55cc364671d32e72499c5b1ec83f07841f6b3225` makes Manager
ACME DNS-01 duplicate active-value conflict detection require retained
publication identity proof before a retained intent can block a new create
request with the same challenge value.

## Verification

- Expected-red focused Dockerized store regression failed with the active
  conflict proof guard temporarily removed:
  `TestACMEDNS01ChallengeIntentCreateActiveConflictRequiresRetainedPublicationIdentityProof`
  returned `conflict` for a same-value create because a corrupted retained
  protected-value-key proof was still treated as authoritative active value
  proof.
- Focused Dockerized store regression passed after SeedStore active conflict
  detection validates retained publication identity proof against the owning
  zone before returning `ErrConflict`.
- Postgres active conflict lookup now locks and scans matching active-value
  candidates and only returns a conflict when a candidate retains publication
  identity proof for the owning zone.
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
  repinned to `55cc364671d32e72499c5b1ec83f07841f6b3225`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `d300f4d50192d8bc91fa03063bb88cd828f90c7ebdd54bd131c2c87c87a55ab1`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `4c92bb8627aad3de97aab86d66beda087196424bdab8cdcd20afb4202a79fc96`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`
  SHA-256:
  `379fb44aeaafc5bc58504d6c40931240f32bb72b46e565b124daaa60c8629633`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `5def36395ac17d23a5195e4c120333b21d5d6a94d7f1bb8c3d2aff5343c41dde`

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
