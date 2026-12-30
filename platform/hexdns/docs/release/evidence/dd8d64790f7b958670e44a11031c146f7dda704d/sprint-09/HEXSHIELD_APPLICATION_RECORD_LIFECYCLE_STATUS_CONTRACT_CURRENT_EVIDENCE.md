# HexShield Application-Record Lifecycle Status Contract Evidence

Date: 2026-07-26

Scope: bounded HexShield application-record lifecycle status vocabulary contract hardening.

Material commits:

- `202b120b2a3eafbf86655ce25a70089c415090bd`

## Change

- HexShield application-record result JSON Schema now routes `approvalState`, `deliveryStatus`, `agentStatus`, `appliedStatus`, `authoritativeVerification`, `convergenceState`, and `driftResult` through exact `$defs`.
- HexShield observed-state schema fields now route `convergenceState` and `driftState` through exact `$defs`.
- Packaged HexShield OpenAPI and Manager OpenAPI now publish matching lifecycle status components instead of loose strings.
- Packaged OpenAPI authoritative-verification and independent-observer evidence status fields now reuse the same lifecycle status components.
- `check_hexshield_contract_candidate.py` now fails closed if application-record lifecycle status enums or refs drift in JSON Schema, packaged OpenAPI, or Manager OpenAPI.
- `test_validators.py` includes focused negative regressions for loose application-record status strings and unreviewed status expansion.
- `application-record-response-accepted.json` now matches runtime accepted-response vocabulary: `convergenceState=not_observed` and `driftResult=unknown`.
- The HexShield integration-candidate manifest now pins the reviewed material commit and refreshed application-record schema, OpenAPI, fixture, and fixture-bundle hashes.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml`: `a79ff90aa520925376dcb083bbf8cefc02eaf8e07c519141f07ce4fdb6c892a1`
- `contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json`: `96a3a8ec0ddbdc21fdda50734f18e559aab11db5fc4de6e100b0014646dae759`
- `contracts/hexdns-hexshield/v1/fixtures/application-record-response-accepted.json`: `317678ac0b68e725a0cb14429a0424c2d57d5480cbf6b4ab93f22b36d41d064b`
- `services/manager-api/openapi/openapi.yaml`: `7c3e2a2bf64c40062dc4451347107e4719e002f6b96304bf445db71f2edbc1ad`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `3e4e16e338e119df95ac1f503ed35eaa9d91f4933303a7fcf7417b3e0b9a0ccf`
- `scripts/quality/check_hexshield_contract_candidate.py`: `5905363e0f850f0591ade05270f273b008f2d8b52204ffbd740a56012bdd4dfd`
- `scripts/quality/tests/test_validators.py`: `9aeee1abdca77660406221cf84fac96f6860b4d7ea99fb8ad5fdb1e8113e5041`

## Verification

- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` suite with 175 tests.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for shipped HexShield application-record lifecycle status vocabularies. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
