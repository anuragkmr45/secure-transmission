# DNS-01 Result Closed-Object Contract Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 result contract closed-object validation.

Material commits:

- `00de24641dff4a78c0fc2d0786cfe0e14d5ee0f7`
- `c733a87b278d872c3479098fc5bf13f4aa6658c2`

## Change

- HexShield DNS-01 result JSON schema definitions now set `additionalProperties=false` for record results, status results, cleanup-stale results, and propagation-check results.
- The packaged HexShield OpenAPI DNS-01 result components now set `additionalProperties: false` for the same result envelopes.
- `check_hexshield_contract_candidate.py` now fails closed if DNS-01 result JSON schema definitions or packaged OpenAPI result components stop rejecting unknown top-level members.
- The HexShield integration-candidate manifest now pins the reviewed material commit and refreshed DNS-01 result schema/OpenAPI hashes.
- `test_validators.py` includes a focused negative regression for missing closed-object enforcement in DNS-01 result JSON schema and packaged OpenAPI.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_result_contracts_reject_unknown_members -v` passed.
- `python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed with 167 tests.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for the shipped HexShield DNS-01 result envelopes. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
