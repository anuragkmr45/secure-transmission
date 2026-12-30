# HexShield Independent Observer Value Contract Evidence

Date: 2026-07-26

Material commit: `664069577a62ec8d710b80ad30a0793364168ffc`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This evidence records a bounded HexShield OpenAPI and validator hardening for independent observer evidence values. It proves packaged contract and candidate-checker behavior only; it does not add or claim new production DNS publication, authoritative VIP, secondaries, Agent delivery, or independent observer runtime proof.

## Change Summary

- `contracts/hexdns-hexshield/v1/openapi.yaml` now routes `HexShieldIndependentObserverEvidence.values[]` through the bounded `HexShieldRecordValue` component instead of loose string items.
- `check_hexshield_contract_candidate.py` now fails closed if independent observer evidence values drift back to unconstrained string array items.
- `scripts/quality/tests/test_validators.py` includes the independent observer evidence values array in the exact-value OpenAPI regression.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to material commit `66406957`.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml`: `97eb85741d13f7d5fe22b3abae04b8050068f4fa29ee786a5a8e1823439d8da3`
- `scripts/quality/check_hexshield_contract_candidate.py`: `ac04f45b5e55272107b7b5e2013da136dc4611f2facc8d820745e73116f48b4b`
- `scripts/quality/tests/test_validators.py`: `f038334da60119369878a3b199f71a5c05b4b6d031aaa08e67386a43e04b697a`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `bfd7ff78ccbd6ad7779f9dc93149816b5a74f9b4bbaf598b7367304ec4067d59`

## Verification

- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_application_record_value_contracts_use_exact_record_value_items`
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
