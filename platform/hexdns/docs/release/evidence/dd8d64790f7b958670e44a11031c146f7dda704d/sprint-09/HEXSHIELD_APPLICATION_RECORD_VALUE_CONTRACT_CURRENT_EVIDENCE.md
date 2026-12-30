# HexShield Application Record Value Contract Evidence

Date: 2026-07-26

Material commit: `e9b96924f7c637e953e456841de4cb45a578ee4e`

Validator follow-up: `1ad8ca70`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This evidence records a bounded HexShield application-record request and contract hardening. It proves Manager API validation and packaged contract behavior only; it does not add or claim new production DNS publication, authoritative VIP, secondaries, Agent delivery, or independent observer proof.

## Change Summary

- Runtime HexShield application-record requests now reject empty, boundary-whitespace, or control-character `values[]` and `approvedGatewayVIPs[]` before DNS canonicalization and before desired-state change creation.
- `hexshield-application-record-request.schema.json` now routes `values[]` and `approvedGatewayVIPs[]` through bounded `recordValue` items.
- `hexshield-application-record-result.schema.json` now routes top-level, desired-record-set, and observed-state `values[]` through bounded `recordValue` items.
- `contracts/hexdns-hexshield/v1/openapi.yaml` now publishes a reusable `HexShieldRecordValue` component and uses it for request, result, record-set, and observed-state value arrays.
- `check_hexshield_contract_candidate.py` fails closed if the JSON Schema or OpenAPI definitions/array refs drift back to loose string items.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to material commit `e9b96924`.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml`: `2f4f6fe888d9b841a1611671948d1caf78811d1ac2d8c5648369c96dc76ae78d`
- `contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-request.schema.json`: `ea675d753591cfa7230372a3e919a316b933b2d01e45e8bb67208a1587f19571`
- `contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json`: `e521a2baed41924544a636dda9ae9029cf7bde73e66eac20dd17ca474741eb04`
- `services/manager-api/internal/api/hexshield.go`: `2fd34121a9c1ef6a54822987335f7fa437216cee63639eba019fa5439ecf9558`
- `services/manager-api/internal/api/hexshield_test.go`: `d4abf7d9c31cb6c4fe8521be99250e222a09f98c059581f8b816a07a72f5ac53`
- `scripts/quality/check_hexshield_contract_candidate.py`: `f595f56a967c60a8736cac9941930e4a8c6aad53d66095fab7fce7228474607b`
- `scripts/quality/tests/test_validators.py`: `b82ff52f3ac88ef2dff7bb952a759e3e72132de2e4b6028e8fa570f3f8c2a488`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `b0fd9cc919f3c810d6bdf741fccd4aaa9fd58d7097382bae4d6553b22a4adf8e`

## Verification

- PASS: `make test-manager`
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_application_record_value_contracts_use_exact_record_value_items`
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` with 46 tests.
- PASS: `python3 scripts/quality/check_hexshield_contract_candidate.py`
- PASS: `make contract-check-strict`
- PASS: `make fmt-check`
- PASS: `make docs-check`
- PASS: `make tracker-check` with full validator suite 181/181.
- PASS: `make secret-scan`
- PASS: `git diff --check`
- PASS: `python3 scripts/quality/update_active_execution_index.py`

## Remaining Gates

Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external HexShield acceptance, UAT, release, and GA remain open.
