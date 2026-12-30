# HexShield Manager Application Result Schema Evidence

Date: 2026-07-26
Source commit: 2d197d67082a2b580ab07521f70ece655203972a
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager OpenAPI now closes the main HexShield application-record result schema and routes `failureCode` through the reviewed HexShield application-record failure-code component.

## Evidence

- `services/manager-api/openapi/openapi.yaml` sets `HexShieldApplicationRecordResult.additionalProperties=false`.
- `services/manager-api/openapi/openapi.yaml` routes `HexShieldApplicationRecordResult.failureCode` through `HexShieldApplicationRecordFailureCode`.
- `scripts/quality/check_hexshield_contract_candidate.py` fails closed if the Manager result schema reopens or if the failure-code field drifts back to a loose string.
- `scripts/quality/tests/test_validators.py` includes focused coverage for the failure-code reference.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to the reviewed material commit.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `857c8ddd5f61783602fb590fc8d213c0e0b6a58cf9b955d656b8be8266db43c5`
- `scripts/quality/check_hexshield_contract_candidate.py`: `cd92ab4ae51e357f3df0a6177acd7bcb6a581b3bbdde0384c43726842018999b`
- `scripts/quality/tests/test_validators.py`: `6bb491254231c78cf71e91eddfee67243f2b1a8b57f572fabf71ff19a3e7b045`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `3ee4dafaf5909ebcf7d82cd92e886ffaa4b2481d8060625ed36e2251936ac2d6`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_application_record_result_contracts_pin_lifecycle_statuses -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_openapi_response_contracts_require_closed_refs -v` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `git diff --check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed after manifest synchronization.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 182 tests.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.

## Limits

This is bounded Manager OpenAPI and static-validator evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence.
