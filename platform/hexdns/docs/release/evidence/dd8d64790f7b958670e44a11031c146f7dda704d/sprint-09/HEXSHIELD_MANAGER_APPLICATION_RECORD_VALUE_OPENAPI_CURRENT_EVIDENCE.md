# HexShield Manager Application-Record Value OpenAPI Evidence

Date: 2026-07-26
Source commit: 26a5c85b72246283f4bc7eff3bada9a1ac327096
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager OpenAPI now advertises the same bounded HexShield application-record
value shape as the shipped HexShield package and runtime validation. The public
Manager `HexShieldApplicationRecordRequest.values[]` and
`approvedGatewayVIPs[]` arrays route through `HexShieldRecordValue` instead of
loose string items.

## Evidence

- `services/manager-api/openapi/openapi.yaml` defines
  `HexShieldRecordValue` with `minLength: 1`, `maxLength: 253`, and the exact
  no-boundary-whitespace/no-control-character pattern.
- Manager OpenAPI routes both `HexShieldApplicationRecordRequest.values[]` and
  `approvedGatewayVIPs[]` through `#/components/schemas/HexShieldRecordValue`.
- `scripts/quality/check_hexshield_contract_candidate.py` now fails closed if
  the Manager OpenAPI value arrays drift away from `HexShieldRecordValue`.
- The same checker now verifies the Manager HexShield application-record POST
  request body remains wired to `HexShieldApplicationRecordRequest`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is
  repinned to the reviewed candidate material commit above.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `c225a44cc7e3aeb01f2473e1cdffc87ef93f2181e8684fbe941957e11567d22f`
- `scripts/quality/check_hexshield_contract_candidate.py`: `072c05f15ed1db0466e91cf35bd8c902764e3865b020a8b719e1ca25f67d9854`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `28580eccc3883beda268f53818ec8c5c431430cd94928f1169cedaf4a8f474d7`

## Verification

- `python3 scripts/quality/check_openapi_routes.py` passed.
- `python3 -m py_compile scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed after the candidate source repin.
- `make contract-check-strict` passed after the source and candidate repin.
- `make docs-check` passed.
- `make fmt-check` passed.
- `make tracker-check` passed with tracker validation, traceability validation, and 189/189 validator tests.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed after the evidence sync.

## Limits

This is bounded static Manager OpenAPI and candidate-checker evidence. It does
not prove production DNS/VIP behavior, production independent observation,
external HexShield acceptance, clean-target `HDNS-T0398`, UAT, release, or GA.
`HDNS-S005` remains In Progress.
