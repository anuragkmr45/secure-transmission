# DNS-01 Status Fixture Truth Validation Evidence

Date: 2026-07-26

Scope: bounded HexShield DNS-01 status fixture truth validation.

Material commit: `240341e91cea2cebc50814c8df5724ced4303976`

## Change

- `check_hexshield_contract_candidate.py` now validates DNS-01 status fixture semantics beyond generic schema shape.
- Status fixtures now fail closed unless `auditEvidenceReference` exactly matches the durable DNS-01 `intentId`.
- Status fixtures must preserve the expected Agent status, provider status, retryability and `manager-durable-intent` evidence source.
- Status fixtures must prove raw TXT values are not returned and must not include raw TXT value fields.
- Pending and cleaned status fixtures now fail closed if they include state-specific overclaim evidence fields such as authoritative observation, independent authoritative query, provider absence proof, or provider readback.
- `test_validators.py` includes a negative regression for mismatched intent audit references, overclaimed authoritative evidence, and raw TXT evidence leakage.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_status_fixture_binds_intent_and_rejects_overclaiming_evidence -v` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static validation for shipped HexShield DNS-01 status fixtures. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
