# HexShield Runtime Evidence Metadata Contract Evidence

Date: 2026-07-26
Source commit: 4ed544ab6accce1acb863567df1060e3b6aa0f08
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if the candidate manifest drifts from the reviewed bounded-lab runtime evidence identity, test command list, macro-slice gates, test result, or non-production limitations.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` now validates exact `test_command`, `test_result`, `macro_slice_gates`, `limitations`, and `runtime_evidence` metadata in `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`.
- The runtime evidence guard pins the retained binding readback proof identity, authoritative-verification mode, lab artifact SHA-256, change and observed-state IDs, observed RRset, source set, SOA serial, FQDN, and zone.
- `scripts/quality/tests/test_validators.py` includes negative coverage for dropping the independent-observation gate, removing the production-independent-observer limitation, weakening the runtime evidence source set, and skipping the HexShield lab smoke command.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `9f293770758c7fe459ef98db26997455df7bceded772af03ca8d11817d87a346`
- `scripts/quality/tests/test_validators.py`: `7aa1b596652a3e9a5bf06d41394c9d8f2ce079057a05a7d8f0272f21bee10e19`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_candidate_runtime_metadata_is_exact -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 188 tests.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded static HexShield integration-candidate runtime-evidence metadata guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
