---
title: ACME DNS-01 Status Retained Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 1820fe722256a58ca8c5d4a508de7f7c22407c62
evidence_date: 2026-07-29
---

# ACME DNS-01 Status Retained Proof Current Evidence

Source commit `1820fe722256a58ca8c5d4a508de7f7c22407c62` makes Manager
ACME DNS-01 status projection require retained publication identity proof
before a retained row can be reported as normal requested, delivery-pending,
retryable, or observed status.

If the retained publication proof is corrupt or does not bind to the owning
zone, the status response now projects `ambiguous` provider, Agent and
propagation state, suppresses retryable and observation claims, and preserves
only separately valid intent identity/audit references.

## Verification

- Expected-red focused Dockerized API regression failed with the retained
  proof guard temporarily removed:
  `TestACMEDNS01StatusRequiresRetainedPublicationIdentityProof` projected a
  row with corrupt retained publication proof as `requested`,
  `intent_recorded`, `pending_agent_delivery`, and `retryable=true`.
- Focused Dockerized API regression passed after status projection requires
  retained publication identity proof.
- Adjacent Dockerized ACME DNS-01 API status/truth/rejection subset passed.
- Adjacent Dockerized ACME DNS-01 store retained-proof subset passed.
- Adjacent Dockerized ACME DNS-01 API present/status/cleanup/check/replay
  subset passed.
- `make test-manager` passed.
- Source gates passed before evidence sync except the expected stale
  HexShield candidate diagnostic: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, and active-index validation
  passed; `make contract-check-strict` failed because
  `services/manager-api/internal/api/acme_dns01.go`,
  `services/manager-api/internal/store/acme_dns01_intent.go`, and
  `services/manager-api/internal/store/acme_dns01_intent_postgres.go` changed
  before the candidate manifest was repinned.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `1820fe722256a58ca8c5d4a508de7f7c22407c62`; standalone
  candidate validation passed.

## Hashes

- HexShield candidate SHA-256:
  `789302e00404908658458ef56bfacc9a46a4da3994b14f1d8a18c930d7876e3a`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `ca2b64eb9cec461fad3e25833ce0f204ced3ec744207d636d8e4eb90641a5c6d`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `f876de7f87d42a8af614527b5912e456a0d8665efe27a3c8b2e927d9325f7501`
- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `2b30e46a6515ef356068670d2e361814d8cfce96f56d707aa63391b3805c26c1`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`
  SHA-256:
  `442fe39f061b6f467acee1be82403cd8ce6cc150495db2cf89368ca1439e27fc`

## Cleanup

Pre-source-commit cleanup audit found no generated cache files and no
project-scoped HexDNS/HexShield/lab/Manager/PowerDNS/dnsdist/ACME/Postgres
Docker containers, volumes, or networks.

## Remaining Gates

This is bounded Manager API/store source-test and HexShield candidate-pin
hardening only. Production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398,
external acceptance, UAT, release, and GA remain open. `HDNS-B0018` and
`HDNS-S005` remain In Progress.
