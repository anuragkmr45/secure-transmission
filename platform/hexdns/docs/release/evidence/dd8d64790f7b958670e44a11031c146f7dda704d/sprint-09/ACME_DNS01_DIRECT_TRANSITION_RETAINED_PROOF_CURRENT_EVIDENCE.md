---
title: ACME DNS-01 Direct Transition Retained Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 63f6d35b8cebbe5f5554be92a08876560954699a
evidence_date: 2026-07-29
---

# ACME DNS-01 Direct Transition Retained Proof Current Evidence

Source commit `63f6d35b8cebbe5f5554be92a08876560954699a` makes Manager
ACME DNS-01 direct desired and queued store transitions require retained
publication identity proof before a durable intent can be replayed, advanced,
audited, or returned.

## Verification

- Expected-red focused Dockerized store regression failed before
  implementation: `TestACMEDNS01ChallengeIntentDirectTransitionsRequireRetainedPublicationIdentityProof`
  accepted corrupted retained protected-value-key and owner metadata across
  direct desired transition, desired replay, queued transition, and queued
  replay.
- Focused Dockerized store regression passed after SeedStore and PostgresStore
  direct desired/queued paths validate retained publication identity proof
  against the owning zone before replay or mutation.
- Adjacent Dockerized ACME DNS-01 store requested/desired/queued/proof-chain
  subset passed.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check subset
  passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, `make tracker-check`, and active-index validation passed;
  `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `63f6d35b8cebbe5f5554be92a08876560954699a`; standalone
  candidate validation passed.
- Final evidence gates passed after tracker/evidence sync: `make docs-check`,
  `make tracker-check`, `make fmt-check`, `make secret-scan`, `git diff
  --check`, active-index validation, and `make contract-check-strict`.

## Hashes

- HexShield candidate SHA-256:
  `438ccbda78b242fb3c97733fda66583a4e5871b483b012a4862d2fc6d402ce09`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `228187b910554bfa6ac6110c502fd5440ea20c962fa6eb140b8a78271989704d`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`
  SHA-256:
  `03513c417c9b6e698f67e2464826e7c3ffd0c1a2780a3756b8373c376dcf2380`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `380770668286381c84d40865e26112d4dc4d256a71f24f2c9934dde55271c563`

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
