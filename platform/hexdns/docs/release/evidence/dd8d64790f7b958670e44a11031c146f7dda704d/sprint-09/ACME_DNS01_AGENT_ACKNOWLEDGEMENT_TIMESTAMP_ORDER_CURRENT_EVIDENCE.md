---
title: ACME DNS-01 Agent Acknowledgement Timestamp Order Current Evidence
status: current
scope: HDNS-B0018, HDNS-S005
source_commit: 74c6d4ba29a69868eaa316c828c5e149c3171762
evidence_date: 2026-07-29
---

# ACME DNS-01 Agent Acknowledgement Timestamp Order Current Evidence

Source marker `74c6d4ba29a69868eaa316c828c5e149c3171762` makes normal ACME DNS-01 Agent acknowledgement proof require `AgentAcknowledgedAt` to be later than `PresentRequestedAt`. A retained live row with `AgentAcknowledgedAt == PresentRequestedAt` no longer proves causal Agent progress for Manager store observed transitions or public status projection.

Previously, the normal Agent acknowledgement proof accepted same-instant timestamps. That could make retained Agent acknowledgement evidence look causally valid even though it did not prove the Agent acted after the Manager requested DNS-01 presentation.

## Verification

- Focused Dockerized Manager store regressions passed after same-instant Agent acknowledgement proof is ignored for observed transitions.
- Focused Dockerized Manager API status truth regression passed after same-instant Agent acknowledgement proof projects as ambiguous.
- Adjacent Dockerized ACME DNS-01 store Agent acknowledgement/observed/proof/timestamp/replay/cleanup/expired/failed subset passed.
- Adjacent Dockerized ACME DNS-01 API status/check/present/cleanup/replay subset passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `make secret-scan`, `git diff --check`, `make tracker-check`, and active-index validation.
- `make docs-check` failed before reviewed-hash sync only on reviewed material hash drift for the four touched Go files.
- `make contract-check-strict` failed before candidate repin with the expected stale HexShield candidate diagnostic for `services/manager-api/internal/api/acme_dns01.go` and `services/manager-api/internal/store/acme_dns01_intent.go`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned to `74c6d4ba29a69868eaa316c828c5e149c3171762`.
- Post-sync source/evidence gates passed: `make fmt-check`,
  `make docs-check`, `make tracker-check`, `make secret-scan`,
  `git diff --check`, active-index validation, and
  `make contract-check-strict`.

## Hashes

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256: `3177ff4850cdb3de5f9ef30b029c8513ecb3b4315170841f92652497cd4cbf4c`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256: `6dc1fc70820e2d45201ccd5ea9e7d3fec4fe71bd8f43e634082146d060c4d8b7`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256: `15565a2cdcf4fe00a1e30acf8e403f0c52c1c25b16db2d1493440a95e3111b60`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256: `53807c6dba5429de4f68481199c64afc5c49870e1818a024d89abe89c16488f8`
- HexShield candidate SHA-256:
  `2ea9da00a6fc435dcd8bc221c4b9ca900750c6dff2380012589d688276795c16`

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store/API source-test hardening only. It does not prove production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`, external SecureCommKit or HexShield acceptance, UAT, release, production, or GA readiness.
