# HexShield Observed-State Fixture Validation Evidence

Date: 2026-07-26

Scope: bounded HexShield application-record observed-state fixture consistency validation.

Material commit: `85d86ad0b35042cdc3068dfaa9f62c196abd4c80`

## Change

- `check_hexshield_contract_candidate.py` now validates application-record result fixture observed-state semantics beyond generic schema shape.
- Observed application-record fixtures now fail closed when `observedGeneration`, `observedDigest`, `desiredRecordSet`, `observedState.rrsetDigest`, FQDN, record type, convergence, drift or complete RRset values contradict the top-level result.
- Not-observed application-record fixtures now fail closed if they include observed proof fields.
- `test_validators.py` includes a negative regression for inconsistent observed-state fixture metadata.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_hexshield_application_record_observed_fixture_requires_consistent_observed_state -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static validation for shipped HexShield application-record observed-state fixtures. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
