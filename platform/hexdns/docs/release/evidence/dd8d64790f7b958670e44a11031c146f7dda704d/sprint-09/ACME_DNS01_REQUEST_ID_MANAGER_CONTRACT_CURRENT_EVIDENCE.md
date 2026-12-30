# ACME DNS-01 Manager Request ID Contract Evidence

Date: 2026-07-25

Scope: bounded Manager OpenAPI contract truth for ACME DNS-01 request identifiers.

Material commit: `1703123ec6ab3de6746b00d8bc89ab69e5117a18`

Candidate manifest commit: `8f4e7e203b31f60f3b98999d8d42a0ba4ccd8046`

## Change

- Manager OpenAPI `ACMEDNS01RequestID` now matches runtime DNS-01 idempotency-key validation by rejecting commas in addition to surrounding whitespace and control characters.
- The request-id description now states the comma rejection explicitly.
- `check_hexshield_contract_candidate.py` now fails closed if Manager OpenAPI `ACMEDNS01RequestID` loses the runtime bounds, comma/control rejection pattern, or request-body references.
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

This evidence proves bounded Manager OpenAPI and candidate-checker contract alignment for DNS-01 request identifier shape. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
