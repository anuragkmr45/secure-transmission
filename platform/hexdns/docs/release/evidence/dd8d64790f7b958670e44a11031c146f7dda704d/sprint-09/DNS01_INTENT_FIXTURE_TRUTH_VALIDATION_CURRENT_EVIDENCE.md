# DNS-01 Intent Fixture Truth Validation Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 present and cleanup intent-recorded fixture truth validation.

Material commit: `131911028661432f9761f334331149a7eecf907f`

## Change

- `check_hexshield_contract_candidate.py` now validates DNS-01 present and cleanup intent-recorded result fixture semantics beyond generic schema shape.
- Intent-recorded fixtures now fail closed unless they remain retryable and bind `auditEvidenceReference` to the durable DNS-01 `intentId`.
- Present fixtures must keep `truthModel.means` as Agent publication pending and explicitly state that intent recording does not mean Agent applied, authoritative DNS live, or DNS-01 propagated.
- Cleanup fixtures must keep `truthModel.means` as Agent cleanup publication pending and explicitly state that intent recording does not mean provider cleanup observed or authoritative absence observed.
- Intent evidence must retain the expected fenced-Agent or cleanup-pending fields and must not return raw TXT value fields.
- `test_validators.py` includes a negative regression for DNS-live truth-model drift, mismatched intent audit references, and raw TXT evidence leakage.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_record_result_fixture_preserves_intent_recorded_truth_model -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static validation for shipped HexShield DNS-01 intent-recorded fixtures. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
