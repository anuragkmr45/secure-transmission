# HexShield Candidate Package Metadata Contract Evidence

Date: 2026-07-26
Source commit: a1cf540acfb9338c63bac12253dd73beb35dea79
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if the candidate manifest drifts from the reviewed package identity, route list, schema hash index, contract file hash index, fixture hash index, fixture bundle hash, or error-code package identity.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` now validates exact `schema`, `integration_candidate`, `generated_at`, `product`, `product_version`, `manager_openapi_version`, `contract_semantic_version`, `api_version`, `contract_package`, and `route_list` metadata in `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`.
- The checker pins the reviewed `request_response_schema_hashes`, `error_code_list`, `contract_file_hashes`, `fixture_hashes`, and aggregate `fixtures_hash` values.
- Hash-index validation rejects missing entries, duplicate paths, changed digests, unexpected fields, and malformed SHA-256 values before downstream fixture/schema checks.
- `scripts/quality/tests/test_validators.py` includes negative coverage for stale candidate identity, omitted reviewed contract file hash, changed schema digest, and changed fixture bundle digest.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `975e8b74be6657ba0eef4f6c14c843a1c0278dc5cab2ff45a832f301c82cd9d7`
- `scripts/quality/tests/test_validators.py`: `82ddc1f9171286862ae83a2ab430c21625d981582fd5b7b81d928567bc685c59`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_candidate_package_metadata_is_exact -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 189 tests.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded static HexShield integration-candidate package metadata guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
