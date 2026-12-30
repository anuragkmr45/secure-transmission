# ACME DNS-01 Manager Request Object Contract Evidence

Date: 2026-07-25

Scope: bounded Manager OpenAPI contract truth for ACME DNS-01 request object shape.

Material commit: `0edf847a2beb217d8a30a0f5d63c90fa17a8af7d`

## Change

- `check_hexshield_contract_candidate.py` now fails closed if Manager OpenAPI ACME DNS-01 request required-field sets drift from runtime request validation.
- The checker now also fails closed if Manager OpenAPI ACME DNS-01 present, cleanup, cleanup-stale, or check request schemas stop advertising `additionalProperties: false`.
- Runtime already rejects unknown ACME DNS-01 request members before provider mutation or audit success, and Manager OpenAPI already advertises the bounded required fields.

## Verification

- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded Manager OpenAPI and candidate-checker contract alignment for ACME DNS-01 request object shape. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
