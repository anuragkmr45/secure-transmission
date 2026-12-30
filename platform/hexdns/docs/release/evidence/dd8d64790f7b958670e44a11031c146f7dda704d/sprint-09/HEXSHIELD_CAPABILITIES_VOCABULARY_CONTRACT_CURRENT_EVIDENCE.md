# HexShield Capabilities Vocabulary Contract Evidence

Date: 2026-07-26

Material commit: `0ff17eb591cc149aca160a0b4ff9fdcaae3a5613`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This evidence records a bounded static contract hardening for the shipped HexShield capabilities package. It does not add or claim new production authoritative DNS, VIP, secondaries, Agent publication, or independent observer proof.

## Change Summary

- `contracts/hexdns-hexshield/v1/openapi.yaml` now routes HexShield capability operations, application-record allowed and forbidden record types, DNS-01 permissions/truth arrays, authorization permissions/scope prefixes, and top-level authoritative/request truth arrays through exact reviewed component enums instead of broad string arrays.
- `scripts/quality/check_hexshield_contract_candidate.py` now fails closed if those components, array item references, or capabilities fixture truth/vocabulary sets drift.
- `scripts/quality/tests/test_validators.py` adds negative coverage for the OpenAPI vocabulary refs and expands fixture truth checks for application-record, authorization, and top-level truth-model fields.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to the material commit with the refreshed packaged OpenAPI hash.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml`: `345aedaed319109c7820854d9acdef01e029278b27566920b940be83c52c4a1f`
- `scripts/quality/check_hexshield_contract_candidate.py`: `51313222d79a0b2f70d5286659693be9c0674d1b98ee68bd04459b85256a9b76`
- `scripts/quality/tests/test_validators.py`: `e7f77174f26fbc808900f5893846e1303ba8dfc32e18ad7811c913433ab55bcc`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `9057feef2de388474c6ca2f5803d608aa54abd937fb2eefc13e28fc9da7f08de`

## Verification

- PASS: `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_capabilities_openapi_contracts_pin_vocabularies scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_capabilities_fixture_preserves_dns01_truth_model`
- PASS: `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` with 45 tests.
- PASS: `python3 scripts/quality/check_hexshield_contract_candidate.py`
- PASS: `make contract-check-strict`
- PASS: `make fmt-check`
- PASS: `make docs-check`
- PASS: `make tracker-check` with full validator suite 180/180.
- PASS: `make secret-scan`
- PASS: `git diff --check`
- PASS: `python3 scripts/quality/update_active_execution_index.py`

## Remaining Gates

Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external HexShield acceptance, UAT, release, and GA remain open.
