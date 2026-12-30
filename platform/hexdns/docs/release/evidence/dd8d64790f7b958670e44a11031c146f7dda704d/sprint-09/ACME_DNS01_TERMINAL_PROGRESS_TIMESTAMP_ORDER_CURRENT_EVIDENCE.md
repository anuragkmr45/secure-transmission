---
title: ACME DNS-01 Terminal Progress Timestamp Order Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: c72940b2f948c60abdd8665ab789e71f8de07553
evidence_date: 2026-07-29
---

# ACME DNS-01 Terminal Progress Timestamp Order Current Evidence

Source marker `c72940b2f948c60abdd8665ab789e71f8de07553` makes ACME DNS-01 terminal failed/expired progress
proof require Agent progress timestamps to be causally ordered. A retained
terminal row with `AgentAcknowledgedAt == PresentRequestedAt`, or
`ObservationPendingAt == AgentAcknowledgedAt`, no longer proves retained Agent
progress for Manager store expired replay or public status projection.

Previously, terminal failed/expired proof used non-strict timestamp ordering for
retained Agent progress markers. That allowed same-instant Agent acknowledgement
or publication markers to satisfy terminal progress proof even though they did
not prove Agent progress after the preceding phase.

## Verification

- Focused Dockerized Manager store regression passed after an expired retained
  row with same-instant Agent acknowledgement progress proof no longer replays
  as valid expired proof.
- Focused Dockerized Manager API status truth regression passed after a failed
  retained row with same-instant Agent acknowledgement proof projects as
  ambiguous instead of normal failed status.
- Adjacent Dockerized ACME DNS-01 store expired/failed/observed/proof/timestamp/
  replay/cleanup subset passed.
- Adjacent Dockerized ACME DNS-01 API status/check/present/cleanup/replay subset
  passed.
- `make test-manager` passed.
- Source gates before evidence sync: `make fmt-check`, `make secret-scan`,
  `git diff --check`, `make tracker-check`, and active-index validation passed;
  `make docs-check` failed only on reviewed-hash drift for the four touched Go
  files before this evidence sync.
- `make contract-check-strict` failed before candidate repin with the expected
  stale HexShield candidate diagnostic for
  `services/manager-api/internal/api/acme_dns01.go` and
  `services/manager-api/internal/store/acme_dns01_intent.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was
  repinned to `c72940b2f948c60abdd8665ab789e71f8de07553`;
  `make contract-check-strict` passed after repin.
- Post-sync source/evidence gates passed: `make fmt-check`,
  `make docs-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, active-index validation, and
  `make contract-check-strict`.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256:
  `15a43ee91999ab049180112d655a41091f4c1984fbebd5da55430ca9f7d8f821`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256:
  `2ae63774afbec25baf62fb95d02f135c0843acdbee6c0357ff3bc93b8f2e9651`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256:
  `c727a51db00f4f079b6e19e321c11a60ccbc8812378362fac1b1ee6faca91e74`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256:
  `8c87a984773462213a53500052c441a40e6d766df38321001ffb4e16acefba9a`
- HexShield candidate SHA-256:
  `44e39eab785167d4b643c56755e8403e5eacd497781cb9fe0221a0230190f44f`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store/API source-test hardening only. It
does not prove production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`,
external SecureCommKit or HexShield acceptance, UAT, release, production, or GA
readiness.
