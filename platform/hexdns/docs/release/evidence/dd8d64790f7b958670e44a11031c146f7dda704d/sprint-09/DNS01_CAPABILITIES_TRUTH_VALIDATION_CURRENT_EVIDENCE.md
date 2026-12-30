# DNS-01 Capabilities Truth Validation Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 capabilities fixture truth validation.

Material commit: `7932e18c1fa8236748893eaf5389baf8bf275423`

## Change

- `check_hexshield_contract_candidate.py` now validates DNS-01 capabilities fixture semantics beyond route-key presence.
- Capabilities fixtures now fail closed unless DNS-01 routes match the exact expected Manager paths.
- DNS-01 permissions and the `dns01:zone:<zone-name>` scope pattern must remain explicit.
- The DNS-01 truth model must keep accepted intents distinct from Agent apply, authoritative DNS liveness, and DNS-01 propagation.
- DNS-01 success must require both fenced Agent publication and authoritative TXT observation.
- Capabilities must continue to state that authoritative polling is bounded, cleanup preserves sibling TXT values, cleanup requires exact TXT matching, and status responses do not return raw TXT values.
- `test_validators.py` includes a negative regression for route drift, missing DNS-01 permission, missing accepted-intent exclusions, missing fenced-Agent success requirement, and raw TXT status overclaiming.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_hexshield_capabilities_fixture_preserves_dns01_truth_model -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed with 166 tests.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static validation for the shipped HexShield DNS-01 capabilities fixture. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
