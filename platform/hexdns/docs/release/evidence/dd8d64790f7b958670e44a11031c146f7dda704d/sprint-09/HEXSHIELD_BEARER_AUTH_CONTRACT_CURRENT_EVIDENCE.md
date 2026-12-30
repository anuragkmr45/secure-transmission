# HexShield Bearer Auth Contract Evidence

Date: 2026-07-26
Source commit: 514dde9110c9b7a2c9bca8a8e9797f985e4b8375
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if the shipped HexShield package OpenAPI contract stops declaring global bearer authentication or weakens the `BearerAuth` HTTP bearer security scheme.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` now validates top-level `security: - BearerAuth: []` and the `components.securitySchemes.BearerAuth` `type: http` / `scheme: bearer` declaration in `contracts/hexdns-hexshield/v1/openapi.yaml`.
- `scripts/quality/tests/test_validators.py` includes negative coverage for dropping global security and for changing the bearer scheme to a different scheme.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `be3108632ab086a1a840366f79411840377147abf1da7e06026df719b31a09dd`
- `scripts/quality/tests/test_validators.py`: `58380537a9703d33ca6cdd7319812e98e4a124e631281e829dcd1add078582f4`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_package_requires_global_bearer_auth -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 186 tests.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded static HexShield package OpenAPI bearer-auth guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
