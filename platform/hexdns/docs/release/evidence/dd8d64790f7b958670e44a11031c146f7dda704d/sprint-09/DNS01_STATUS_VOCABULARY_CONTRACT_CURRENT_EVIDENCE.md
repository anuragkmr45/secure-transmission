# DNS-01 Status Vocabulary Contract Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 result status vocabulary contract hardening.

Material commits:

- `97560c0128abdcfe610a42456923c88c1390819b`

## Change

- HexShield DNS-01 result JSON Schema now routes record, status, and cleanup-stale `providerStatus` fields through exact status `$defs` instead of arbitrary strings.
- HexShield DNS-01 status results now route `agentStatus` through an exact status `$def`.
- HexShield packaged OpenAPI now publishes matching `DNS01RecordProviderStatus`, `DNS01IntentProviderStatus`, `DNS01AgentStatus`, and `DNS01CleanupStaleProviderStatus` components.
- `check_hexshield_contract_candidate.py` now fails closed if the JSON Schema status enums, OpenAPI status components, or result-field references drift.
- The HexShield integration-candidate manifest now pins the reviewed material commit and refreshed DNS-01 result schema/OpenAPI hashes.
- `test_validators.py` includes focused negative regressions for loose string status fields and unexpected external status expansion.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml`: `4a69fc900c6630d62cbc8bc483b04c6e654bdec4ff36da11cd2e5915690c5cb7`
- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json`: `b3ae73ed011b1e5f99359c1efb6aa7a40ff80afd3c0343d9d93bc57e50560500`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `394a3c838533300b7620b4f46bfb3704298d47d3f90e1e3199dc8fe34c256413`
- `scripts/quality/check_hexshield_contract_candidate.py`: `4e179bdfd4cbaecffc1131356e448503e1caad73e383d52e06aff499047d41a9`
- `scripts/quality/tests/test_validators.py`: `5c3c16f23c419ca9cc2a868e5446245d8929e0b6ce87aca5908d2a15144fddf2`

## Verification

- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` suite with 174 tests.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for the shipped HexShield DNS-01 result status vocabularies. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
