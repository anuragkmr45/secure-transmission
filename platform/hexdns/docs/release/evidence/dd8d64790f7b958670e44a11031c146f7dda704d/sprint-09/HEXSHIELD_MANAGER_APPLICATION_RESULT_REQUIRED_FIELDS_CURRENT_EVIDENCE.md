# HexShield Manager Application Result Required Fields Evidence

Date: 2026-07-26
Source commit: 6a64ddddcd41f4690daab4e8dcf9e7aa593ce988
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager OpenAPI now makes the HexShield application-record result require the contract's core lifecycle fields, including the result-level `updatedAt` timestamp that runtime already serializes.

## Evidence

- `services/manager-api/openapi/openapi.yaml` adds `HexShieldApplicationRecordResult.required` for the core result identity, zone, lifecycle, audit, timestamp, and link fields.
- `services/manager-api/openapi/openapi.yaml` adds result-level `updatedAt` with `format: date-time`.
- `scripts/quality/check_hexshield_contract_candidate.py` now fails closed if the packaged contract or Manager OpenAPI drop the required application-result fields.
- `scripts/quality/tests/test_validators.py` includes focused negative coverage that removes `updatedAt` from the required field list.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to the reviewed material commit.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `6bf5a3d8b7685f2f5921ac2283cba4e4503e3ea8375c6c0e2ab72d48300762f3`
- `scripts/quality/check_hexshield_contract_candidate.py`: `fe5a29b543050068738333ba4ea40a8da5edfde94321fc5c05d06ec9b4d4b518`
- `scripts/quality/tests/test_validators.py`: `cb2ea04a38a22916cbdfa6841997046d39cf98f051c54b45e4ecc0b0f5199f87`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `4e46621517ccd57c4931a19f352e0813b9fa8a91dc8ea917bf7ba110f4758df9`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_application_record_result_contracts_pin_lifecycle_statuses -v` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `git diff --check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed after manifest synchronization.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 182 tests.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `go test ./services/manager-api/internal/api` could not run in the local shell because `go` is not installed.

## Limits

This is bounded Manager OpenAPI and static-validator evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence.
