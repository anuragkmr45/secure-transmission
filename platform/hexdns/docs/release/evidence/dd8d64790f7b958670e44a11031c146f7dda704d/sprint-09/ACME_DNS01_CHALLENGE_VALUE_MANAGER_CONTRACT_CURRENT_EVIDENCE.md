# ACME DNS-01 Manager Challenge Value Contract Evidence

Date: 2026-07-25

Scope: bounded Manager OpenAPI contract truth for ACME DNS-01 TXT challenge values.

Material commit: `6b8198dd7439c031b3453615ea8e408c1407fc77`

Candidate manifest commit: `995c64c7e3ec247c8618bff8297f483d56b358aa`

## Change

- Manager OpenAPI now publishes shared `ACMEDNS01ChallengeValue`.
- Present `value`, cleanup `value`, and check `expected_value` now reference that shared component instead of repeating inline constraints.
- The shared component carries the runtime ACME DNS-01 TXT proof shape: exactly 43 unpadded base64url characters and write-only.
- `check_hexshield_contract_candidate.py` now fails closed if Manager OpenAPI loses the shared challenge-value schema or request-field references.
- The HexShield integration-candidate manifest was repinned to the reviewed material commit after the Manager OpenAPI contract change.

## Verification

- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded Manager OpenAPI and candidate-checker contract alignment for ACME DNS-01 TXT challenge-value shape. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
