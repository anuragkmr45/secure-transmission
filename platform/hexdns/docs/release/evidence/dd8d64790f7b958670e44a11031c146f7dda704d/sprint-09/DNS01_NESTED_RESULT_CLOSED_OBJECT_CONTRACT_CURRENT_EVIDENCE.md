# DNS-01 Nested Result Closed-Object Contract Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 nested result truth and evidence object contract validation.

Material commits:

- `dbbdb2882ec32ba8bdb5d9853d49507dc6edfc02`
- `c9d63763c9c888d3909ccd912d037496e635261b`

## Change

- HexShield DNS-01 result JSON schema now defines closed nested `mutationEvidence`, `statusEvidence`, `checkEvidence`, and `truthModel` objects.
- Record, status, cleanup-stale, and propagation-check result schemas now route nested `evidence` and `truthModel` fields through those closed definitions instead of unconstrained objects.
- The packaged HexShield OpenAPI now publishes closed `DNS01MutationEvidence`, `DNS01StatusEvidence`, `DNS01CheckEvidence`, and `DNS01TruthModel` components and routes result properties through exact `$ref` references.
- `check_hexshield_contract_candidate.py` now fails closed if those nested JSON schema definitions, packaged OpenAPI components, or result-property references drift.
- The HexShield integration-candidate manifest now pins the reviewed material commit and refreshed DNS-01 result schema/OpenAPI hashes.
- `test_validators.py` includes a focused negative regression for missing closed nested DNS-01 result references.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml`: `09ef48f3b06eeb0c2baa50fdc5436da0f1b666452b0512474350f5e90eb3703c`
- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json`: `3f9daadc395a3d0e0f50525b427fa9314e56416d28d381f1ed8df14a78042f70`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `f2cfe0c089b0abe1a938cebc10e80011fae7d436b61d3ebbdb469a020cc8d724`
- `scripts/quality/check_hexshield_contract_candidate.py`: `70fa6d9e41a72ad3e4a405b48f405dc52c72c7b5dbc235642ddf9de7856242eb`
- `scripts/quality/tests/test_validators.py`: `b3d83ed7e089f32937bc5e2dcf19f69f7eaf7725acd78f88447a2441f1f5d7aa`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_nested_result_contracts_require_closed_refs DocumentAndContractNegativeTests.test_dns01_result_contracts_reject_unknown_members -v` passed.
- `python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed with 170 tests.
- `make docs-check` passed.
- `make tracker-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py --validate-only` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for the shipped HexShield DNS-01 nested evidence and truth-model result objects. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
