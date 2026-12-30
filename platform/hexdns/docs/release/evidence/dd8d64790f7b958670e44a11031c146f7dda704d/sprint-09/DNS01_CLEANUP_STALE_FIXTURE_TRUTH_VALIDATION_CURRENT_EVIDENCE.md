# DNS-01 Cleanup-Stale Fixture Truth Validation Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 cleanup-stale response fixture truth validation.

Material commit: `a28dc5430d1955361322b59257b17193abfd03ad`

## Change

- `check_hexshield_contract_candidate.py` now validates cleanup-stale fixture semantics beyond generic schema shape.
- Cleanup-stale response fixtures now fail closed unless they remain `cleanup_intent_recorded` and retryable while Agent cleanup publication is pending.
- Cleanup-stale fixtures must carry exactly one unique durable intent per cleaned stale value and a non-negative preserved count.
- Cleanup-stale fixtures must reference cleanup-stale audit evidence rather than one observed authoritative proof.
- Cleanup-stale truth metadata must continue to state that provider cleanup and authoritative absence have not yet been observed.
- Cleanup-stale truth metadata must preserve fresh manual and sibling TXT values.
- Cleanup-stale fixtures must not include raw TXT fields or provider/authoritative cleanup overclaim evidence fields.
- `test_validators.py` includes a negative regression for missing/duplicate durable intents, overclaimed provider absence proof, raw TXT leakage, and missing truth exclusions.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_cleanup_stale_fixture_preserves_agent_intent_truth_model -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed with 165 tests.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static validation for the shipped HexShield DNS-01 cleanup-stale response fixture. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
