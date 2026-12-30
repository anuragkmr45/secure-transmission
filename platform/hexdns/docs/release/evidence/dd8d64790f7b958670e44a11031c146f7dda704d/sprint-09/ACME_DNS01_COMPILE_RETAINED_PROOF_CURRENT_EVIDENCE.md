---
title: ACME DNS-01 Compile Retained Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 9d1416427d361289982c6b11b0c0ac7c41ff752a
evidence_date: 2026-07-29
---

# ACME DNS-01 Compile Retained Proof Current Evidence

Source commit `9d1416427d361289982c6b11b0c0ac7c41ff752a` makes Manager
ACME DNS-01 present and cleanup desired-state compile helpers require retained
publication identity proof before a retained row can be projected into desired
TXT state, mutated, audited, or returned.

## Verification

- Expected-red focused Dockerized store regression failed with the compile
  retained-proof guards temporarily removed:
  `TestACMEDNS01ChallengeIntentCompileRequiresRetainedPublicationIdentityProof`
  projected corrupted retained protected-value-key proof into present desired
  state and cleanup desired state.
- Focused Dockerized store regression passed after present and cleanup compile
  require retained publication identity proof against the owning zone.
- Adjacent Dockerized ACME DNS-01 store compile/proof-chain subset passed.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale HexShield
  candidate diagnostic: `make fmt-check`, `make secret-scan`, `git diff
  --check`, `make tracker-check`, and active-index validation passed;
  `make contract-check-strict` failed because
  `services/manager-api/internal/store/acme_dns01_intent.go` changed before
  the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `9d1416427d361289982c6b11b0c0ac7c41ff752a`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `b1f6e77b95be676c9c0fa8430b7434809a2feb46f8e81e44c35f38a35be78555`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `d4821b8cabeb8b8de9f144219654e3e8e1d556f6faece2b5574c75818bafc560`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `3a49156c25603d209511991b3bd3109fd4107285ce4359f68e923a94c7b5a0e4`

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
