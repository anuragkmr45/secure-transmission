# HexShield Idempotency Parameter Contract Evidence

Date: 2026-07-26
Source commit: a65321241aedd901481d85729c619a005a40e0ac
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if shipped mutating HexShield package routes stop advertising the required `Idempotency-Key` OpenAPI header parameter.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` now validates OpenAPI route parameter references through `require_openapi_path_parameter_refs`.
- The guard covers `POST /api/v1/integrations/hexshield/application-records` and the DNS-01 `present`, `cleanup`, `cleanup-stale`, and propagation `check` routes in `contracts/hexdns-hexshield/v1/openapi.yaml`.
- `scripts/quality/tests/test_validators.py` includes negative coverage for replacing the parameter with another header ref and for dropping the parameters block from a DNS-01 route.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `d0e7eb9b829b4917da8308fa565933ba75b5359c1bfe975afdc3241f81a5e59d`
- `scripts/quality/tests/test_validators.py`: `a40c39170a01ea05337f5adc522357c6e948edf0d1f7dd203dd8498ee798f55c`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_package_mutating_routes_require_idempotency_parameter -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 185 tests.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded static HexShield package OpenAPI route-parameter guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
