# ACME DNS-01 Capabilities Route Response Guard Evidence

Date: 2026-07-26
Source commit: ab61cffd0f7eee99da0f27de4a54a4265c4d70a3
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if the public Manager ACME DNS-01 capabilities route stops returning the dedicated `ACMEDNS01CapabilitiesResponse` OpenAPI response component.

## Evidence

- `services/manager-api/openapi/openapi.yaml` already publishes `GET /api/v1/integrations/acme-dns01/capabilities` with a `200` response referencing `#/components/responses/ACMEDNS01CapabilitiesResponse`.
- `scripts/quality/check_hexshield_contract_candidate.py` now includes that route in the required OpenAPI response reference guard next to the HexShield capability and state routes.
- `scripts/quality/tests/test_validators.py` includes positive fixture coverage for the ACME DNS-01 capabilities route and negative coverage proving the checker rejects a drift to the generic envelope response.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `d2450939651707fc7f132d64e3da87005e78bde4fd4eceed164f7e88d7e4dc4b`
- `scripts/quality/tests/test_validators.py`: `1882bd4fab354ddcfc88d1b3072aa8002335785558e209cdc8860622c5332f2e`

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
