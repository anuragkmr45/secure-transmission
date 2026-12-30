# ACME DNS-01 Route Response Contract Evidence

Date: 2026-07-26
Source commit: b3bb51af902dac7c7d8d2a24daeb27a35a4fa04e
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if any public Manager ACME DNS-01 route drifts away from its dedicated OpenAPI response component.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` requires dedicated response refs for ACME DNS-01 capabilities, present, status, cleanup, propagation check, and cleanup-stale routes.
- The guarded status codes include present `200`/`201`/`202`, cleanup `200`, status `200`, check `200`, cleanup-stale `200`/`202`, and capabilities `200`.
- `scripts/quality/tests/test_validators.py` includes fixture coverage for every guarded ACME DNS-01 response route and negative coverage proving the checker rejects route drift to a generic envelope response.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `687f3f512b81ea1cc7b9b1ad8c311fe21135dfd115d55f9a27ef2581a1519e71`
- `scripts/quality/tests/test_validators.py`: `655e79551b39a01c0263643775afdd0b252d6ecf6a440e540fd98e262f4ded07`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_openapi_response_contracts_require_closed_refs -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `git diff --check` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 182 tests.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.

## Limits

This is bounded static OpenAPI route-response guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
