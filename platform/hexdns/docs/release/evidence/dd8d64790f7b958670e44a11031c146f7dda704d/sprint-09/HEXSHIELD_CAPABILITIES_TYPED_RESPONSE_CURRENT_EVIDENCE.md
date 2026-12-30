# HexShield Capabilities Typed Response Evidence

Date: 2026-07-26
Source commit: 443b7bac8b91d6fb1b397d543f882f6b4d117fdd
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager OpenAPI now advertises a typed HexShield capabilities response envelope instead of a generic `EnvelopeResponse`.

The corrected route is:

- `GET /api/v1/integrations/hexshield/capabilities`

## Evidence

- `services/manager-api/openapi/openapi.yaml` routes the capabilities `200` response through `HexShieldCapabilitiesResponse`, whose `data` references `HexShieldCapabilities`.
- Manager OpenAPI now defines closed HexShield capabilities objects for application-record policy, DNS-01 route/truth model, authorization, TTL, and top-level request/authoritative truth.
- Capabilities array fields now use exact reviewed components for operations, allowed and forbidden record types, DNS-01 permissions and truth exclusions, authorization scopes, and authoritative success requirements.
- `scripts/quality/check_hexshield_contract_candidate.py` fails closed if the Manager capabilities route response drifts back to a generic envelope or if the Manager capabilities component refs, array item refs, or object closure drift.
- `scripts/quality/tests/test_validators.py` includes a focused negative regression for generic-envelope capabilities route drift.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to the reviewed material commit.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `9364575e31b562ba4b2d09be4174cb021fc2c08956af2626d81482b00f738636`
- `scripts/quality/check_hexshield_contract_candidate.py`: `01e21c552bd35b5030b61b9208d1a0574f19d433c29f2a5e1baed3e4431aabb5`
- `scripts/quality/tests/test_validators.py`: `51c4208657567cb9c5a52d1a43bb677508183b484615b1bfb28a587778c83d2a`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `6b92c1735c69cdb77e0f7a572c50a94fdd2ec1fa9a732c4381317bde36f6311c`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_openapi_response_contracts_require_closed_refs -v` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `git diff --check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed after manifest synchronization.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 182 tests.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.

## Limits

This is bounded Manager OpenAPI and static-validator evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence.
