# ACME DNS-01 Request Body Route Contract Evidence

Date: 2026-07-26
Source commit: 2d228d2d251fc1c716a9e4debcd9763073959b4b
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if any public Manager ACME DNS-01 POST route stops wiring its request body through the dedicated ACME DNS-01 OpenAPI request schema.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` adds `require_openapi_path_request_body_refs`.
- The guard requires the present, cleanup, check, and cleanup-stale routes to reference `ACMEDNS01PresentRequest`, `ACMEDNS01CleanupRequest`, `ACMEDNS01CheckRequest`, and `ACMEDNS01CleanupStaleRequest`.
- `scripts/quality/tests/test_validators.py` includes positive fixture coverage for the four guarded POST route request bodies and negative coverage proving the checker rejects drift to a generic envelope request schema.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `de7f534992337a6d9177daa111f4d15dcdba3860e6f2069cce868759162acca9`
- `scripts/quality/tests/test_validators.py`: `d43d8051c552cae72afb8c9ff705eca09f3706de103a91bfe631daa8e7d592f7`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_acme_dns01_openapi_routes_require_request_body_refs -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `git diff --check` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 183 tests.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.

## Limits

This is bounded static OpenAPI route request-body guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
