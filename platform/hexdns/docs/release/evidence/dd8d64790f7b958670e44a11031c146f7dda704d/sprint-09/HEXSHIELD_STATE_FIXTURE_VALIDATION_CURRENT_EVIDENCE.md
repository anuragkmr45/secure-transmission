# HexShield State Fixture Validation Evidence

Date: 2026-07-26

Scope: bounded HexShield integration-candidate validation for desired-state and authoritative-verification fixtures.

Material commit: `096081af2f412f8676a2d1f9bbccd284139c9295`

## Change

- `check_hexshield_contract_candidate.py` now validates the shipped `application-record-desired-state-response.json` fixture.
- The desired-state fixture check requires contract version, change ID, integer desired generation, lowercase SHA-256 desired digest, a complete application RRset, unique RRset values, and matching inclusion of that RRset in `zoneDesiredState.recordSets`.
- `check_hexshield_contract_candidate.py` now validates the shipped `application-record-authoritative-verification-observed.json` fixture.
- The authoritative-verification fixture check requires contract version, supported verification state, retryability truth for observed results, durable `zone_change_set:` audit evidence, observed digest shape, independent observer evidence, and digest/convergence/drift consistency between the top-level response and independent observer payload.
- `test_validators.py` includes negative regressions for missing desired-state RRset linkage, retryable observed authoritative verification, and mismatched independent observer digest.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_hexshield_desired_state_fixture_requires_rrset_linkage DocumentAndContractNegativeTests.test_hexshield_authoritative_verification_fixture_requires_observed_truth -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static validation for two HexShield integration-candidate fixtures that were shipped but not previously covered by the schema fixture loop. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
