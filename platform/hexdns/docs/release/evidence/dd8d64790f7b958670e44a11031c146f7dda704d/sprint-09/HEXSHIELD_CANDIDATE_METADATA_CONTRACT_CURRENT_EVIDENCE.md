# HexShield Candidate Metadata Contract Evidence

Date: 2026-07-26
Source commit: cb571fe6c8491a3c717aa18ecbe11d138ea063ce
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if the candidate manifest drifts from reviewed authentication, authorization, TLS, capability, evidence-level, or release-eligibility metadata.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` now validates exact `capability_list` membership, including application-record and DNS-01 support capabilities beyond route operation names.
- The checker now validates exact `authentication_method`, `authorization_scopes`, `required_tls_mode`, `live_evidence_level`, and `release_eligibility` values in `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`.
- `scripts/quality/tests/test_validators.py` includes negative coverage for missing gateway-value authorization scope, missing independent-observation capability, production-ready relabeling, and weakened transport metadata.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `d844493902d134ad7a9b06f39d8fe22a48925f802dd8eac958c403bfad02038c`
- `scripts/quality/tests/test_validators.py`: `bf94b7db039ebf38399cc018b038a51ebc0bf41584682edc9aa36768852fe34d`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_candidate_metadata_is_exact_and_non_production -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 187 tests.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded static HexShield integration-candidate manifest metadata guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
