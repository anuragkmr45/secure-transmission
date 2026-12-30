# Manager DNS-01 Evidence Vocabulary Contract Evidence

Date: 2026-07-26

Scope: bounded Manager ACME DNS-01 public evidence vocabulary hardening.

Material commits:

- `0dd1ea38d60465feb40ee6397808e45c2ab72a8c`

## Change

- Manager OpenAPI now publishes shared ACME DNS-01 evidence components for mutation evidence source, mutation evidence mode, check evidence source, check evidence mode, evidence freshness, HexDNS certificate role, and certificate lifecycle owner.
- `ACMEDNS01MutationEvidence` now routes `source`, `mode`, `freshness`, `hexDNSCertificateRole`, and `certificateLifecycleOwner` through exact reviewed components.
- `ACMEDNS01CheckEvidence` now routes `source`, `mode`, and `freshness` through exact reviewed components.
- `check_hexshield_contract_candidate.py` now fails closed if Manager ACME DNS-01 evidence components drift from runtime-reviewed vocabularies or if public evidence fields stop referencing those components.
- `test_validators.py` includes focused negative regressions for loose Manager DNS-01 evidence refs and unreviewed evidence enum expansion.
- The HexShield integration-candidate manifest now pins the reviewed material commit that includes the Manager OpenAPI evidence vocabulary closure.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `11a73119a2d34d49902c4a140eae730a598fcba6a6ec6eb016019cecff26553c`
- `scripts/quality/check_hexshield_contract_candidate.py`: `497e96b711f8b33660fab76aebe4b106698459d83fe785d51f300dacd6e47a82`
- `scripts/quality/tests/test_validators.py`: `9e06254fecd8d7b3875e67896c493c7954dc39ad7dc0487ae4d02db71d35e879`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `f0ab3d4626f4fb8fe8e3a5ad3300d146bdcbbac3c6ca22ead8f68eac3738c26c`

## Verification

- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` suite with 177 tests.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for Manager ACME DNS-01 public evidence vocabularies. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
