# HexShield Observer State Vocabulary Contract Evidence

Date: 2026-07-26

Material commits: `3ce5aeb6db9e4c0e79d1ac12c25fec1f813c2e14`, `4534f9cb86abcdf5b596b4a42faf187d6f28f269`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This evidence records a bounded HexShield OpenAPI and validator hardening for observer provenance, dnsdist/VIP result, and secondary transfer state vocabularies. It proves packaged contract and candidate-checker behavior only; it does not add or claim new production DNS publication, authoritative VIP, secondaries, Agent delivery, or independent observer runtime proof.

## Change Summary

- `contracts/hexdns-hexshield/v1/openapi.yaml` now publishes `HexShieldObservationSource`, `HexShieldDNSDistVIPResult`, and `HexShieldSecondaryTransferState` components.
- `HexShieldApplicationObservedState.observationSource` and `HexShieldIndependentObserverEvidence.observationSource`, `dnsdistVipResult`, and `secondaryTransferState` now route through exact reviewed components instead of loose string fields.
- `services/manager-api/openapi/openapi.yaml` now mirrors those HexShield observer-state vocabulary components so Manager and packaged HexShield OpenAPI surfaces remain aligned.
- `check_hexshield_contract_candidate.py` now fails closed if those components, refs, or shipped fixture states drift to arbitrary strings or unsupported values.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to material commit `4534f9cb`.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml`: `9d735884afb55947834ab7c919430a1c339525ecd3eaeeca22ab299a36b9046e`
- `services/manager-api/openapi/openapi.yaml`: `f7184107e25cb0b167b041e46d7ac3989326942f3b8a4631388162a938f449e7`
- `scripts/quality/check_hexshield_contract_candidate.py`: `994a9fe6099115b27b3610703b9adb39ec472d12320e04b40533bff46e85aacb`
- `scripts/quality/tests/test_validators.py`: `8264b8b2260aee021f5ddc440e5439c9b6703d36909e48f3addb68265f607733`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `355333a098b60b2aef490a4c8d720c3eaca440041d881339780f857954610a68`

## Verification

- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_application_record_result_contracts_pin_lifecycle_statuses`
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` with 46 tests.
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
- PASS: `make contract-check-strict`
- PASS: `make fmt-check`
- PASS: `make docs-check`
- PASS: `make tracker-check` with full validator suite 181/181.
- PASS: `make secret-scan`
- PASS: `git diff --check`
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`

## Remaining Gates

Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external HexShield acceptance, UAT, release, and GA remain open.
