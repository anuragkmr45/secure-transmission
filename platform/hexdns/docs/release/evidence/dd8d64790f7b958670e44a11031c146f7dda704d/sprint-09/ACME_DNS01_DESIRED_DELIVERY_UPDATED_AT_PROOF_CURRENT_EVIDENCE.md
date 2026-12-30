---
title: ACME DNS-01 Desired Delivery UpdatedAt Proof Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 14df5763d5a316354b823192d6eb5ad87d6398ca
evidence_date: 2026-07-29
---

# ACME DNS-01 Desired Delivery UpdatedAt Proof Current Evidence

Source commit
`14df5763d5a316354b823192d6eb5ad87d6398ca` makes
ACME DNS-01 desired/queued/delivered delivery proof require `updatedAt` to be
later than the retained present-request timestamp before Manager store replay,
duplicate active-value conflict detection, or public status projection can trust
the retained delivery generation and delivery ID markers.

Previously, a retained desired row could carry a valid generation and delivery
ID while `updatedAt` only proved the original present request. That stale
delivery proof could replay as a valid desired intent or block a fresh same
challenge-value create as an active conflict.

## Verification

- Expected-red focused Dockerized Manager store regression failed before
  implementation because a desired retained row with `updatedAt ==
  presentRequestedAt` replayed successfully instead of returning `ErrConflict`.
- Focused Dockerized Manager store regression passed after desired delivery
  proof requires a post-request `updatedAt`.
- Focused Dockerized Manager API status truth regression passed after stale
  desired delivery proof projects as ambiguous and masks delivery markers.
- Adjacent Dockerized ACME DNS-01 store create/active-conflict/desired/queued/
  delivered/proof/expired/observed/cleanup subset passed.
- Adjacent Dockerized ACME DNS-01 API status/present/cleanup/check/replay/
  managed-publication subset passed.
- `make test-manager` passed.
- Source gates passed before candidate repin except the expected stale
  HexShield candidate diagnostic: `make fmt-check`, `make docs-check`,
  `make tracker-check`, `make secret-scan`, `git diff --check`, and
  active-index validation passed; `make contract-check-strict` failed stale
  for `services/manager-api/internal/api/acme_dns01.go` and
  `services/manager-api/internal/store/acme_dns01_intent.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `14df5763d5a316354b823192d6eb5ad87d6398ca`;
  `make contract-check-strict` passed after repin.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `9bc2f3872f1731d80be5907cd7d1189a236418012ccfc18c8e055a87083b1273`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `ddea85a6bc8e351add7a3b7070ee31fa4e4903e885a9a68097a1cffecba6c452`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `f4986182129fb34c708f06299c2b8b573283b4c83938eca374e1f9981b73a63c`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `13e8bbdb234bc240d5bde472f6d462966fdb805b9cef4e7e16745889fe305ec2`
- HexShield candidate SHA-256:
  `595464f07451d90ba6a46becb7dc34230a14693cea8fa4dbe6fb407b82e3ceeb`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store/API source-test hardening only.
It does not prove production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`,
external SecureCommKit or HexShield acceptance, UAT, release, production, or GA
readiness.
