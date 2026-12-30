# HexShield Manager Route Typed Responses Evidence

Date: 2026-07-26
Source commit: 8b535e35bb0b7cd25004a1530a7b2cfc9b9940de
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager OpenAPI now advertises typed HexShield response envelopes for the application-record desired-state and authoritative-verification routes instead of generic `EnvelopeResponse`.

The corrected routes are:

- `GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification`

## Evidence

- `services/manager-api/openapi/openapi.yaml` routes desired-state `200` responses through `HexShieldDesiredStateEnvelopeResponse`, whose `data` references `HexShieldDesiredStateResponse`.
- `services/manager-api/openapi/openapi.yaml` routes authoritative-verification `200` responses through `HexShieldAuthoritativeVerificationResponse`, whose `data` references `HexShieldAuthoritativeVerification`.
- Manager OpenAPI now defines the compact `HexShieldAuthoritativeVerification` schema with `authoritativeVerification`, `convergenceState`, `driftResult`, `failureCode`, and `independentObserverEvidence` references.
- `scripts/quality/check_hexshield_contract_candidate.py` fails closed if the two Manager route responses drift back to generic envelopes or if the compact Manager HexShield DTO refs/closed objects drift.
- `scripts/quality/tests/test_validators.py` includes a focused negative regression for the generic-envelope route drift.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_openapi_response_contracts_require_closed_refs -v`
- `python3 scripts/quality/check_openapi_routes.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
- `git diff --check`

All commands passed before evidence synchronization.

## Limits

This is bounded Manager OpenAPI and static-validator evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence.
