# Manager DNS-01 Status Vocabulary Contract Evidence

Date: 2026-07-26

Scope: bounded Manager ACME DNS-01 public response status vocabulary hardening.

Material commits:

- `07ff89b531066f93661fe64a26a36fc18118d919`
- `7b7adfd76841cb78a399ed93e9dcb6be0253a66b`

## Change

- Manager OpenAPI now publishes Manager-specific ACME DNS-01 status components for record-result intent status, provider status, propagation state, status-polling intent status, status-polling provider status, status-polling propagation state, cleanup-stale provider status, and cleanup-stale propagation state.
- `ACMEDNS01RecordResult`, `ACMEDNS01StatusResult`, and `ACMEDNS01CleanupStaleResult` now route public lifecycle/status fields through those components instead of inline or loose string enums.
- The Manager vocabulary intentionally includes compatibility-only public states such as `synced` and `pending_check`, while the HexShield package vocabulary remains narrower for fenced Agent intent semantics.
- `check_hexshield_contract_candidate.py` now fails closed if Manager ACME DNS-01 status components drift from runtime-reviewed vocabularies or if public response fields stop referencing those components.
- `test_validators.py` includes focused negative regressions for loose Manager DNS-01 status refs and unreviewed Manager status expansion.
- The HexShield integration-candidate manifest now pins the reviewed material commit that includes the Manager OpenAPI status closure.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `528936e5d7fc8a0a3223c93ac9f8bfe9c28bdcd90e8c5a78203174e1374eca8f`
- `scripts/quality/check_hexshield_contract_candidate.py`: `e55ea58faea3cb9288564a9969d78290211390ac9de1833dde770bae77e62eb1`
- `scripts/quality/tests/test_validators.py`: `9192bbbf3d7636f57b5ef1a3e09e7c184f8d21f346b0fb1738fb3262ecc93a00`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `8eb4b685362370a4d73b31727ba6686dac81cd1a48f7ac71b5c4b8d48c84177e`

## Verification

- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` suite with 176 tests.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for Manager ACME DNS-01 public status vocabularies. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
