# DNS-01 Authoritative Check Fixture Validation Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 observed check fixture truth validation.

Material commit: `237b3d459eaa818380eca659a6d179f274ab7c4c`

## Change

- `check_hexshield_contract_candidate.py` now validates DNS-01 check result fixture semantics beyond generic schema shape.
- Propagated DNS-01 check fixtures now fail closed unless `authoritativeObserved=true`, `retryable=false`, and request-time independent authoritative query evidence is present.
- Provider readback alone no longer satisfies fixture validation for DNS-01 propagation proof.
- DNS-01 check evidence now fails closed if raw TXT value fields are returned.
- `test_validators.py` includes a negative regression for provider-readback-only success, propagated-without-authoritative-observation, and raw TXT evidence leakage.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_check_fixture_requires_independent_authoritative_observation -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static validation for the shipped HexShield DNS-01 observed check fixture. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
