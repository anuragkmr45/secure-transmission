# ACME DNS-01 Intent ID Contract Evidence

Date: 2026-07-25

Scope: bounded Manager and HexShield contract truth for durable ACME DNS-01 intent identifiers.

Source commit: `4944d8ec3251f680948e3ebd437794dd425b79f3`

## Change

- Manager OpenAPI now publishes `ACMEDNS01IntentID` for `GET /api/v1/integrations/acme-dns01/status/{intentId}` and ACME DNS-01 record/status result fields.
- HexShield v1 OpenAPI now publishes `DNS01IntentID` for `GetDNS01Status`, DNS-01 record/status results, and cleanup-stale `intents[]`.
- HexShield DNS-01 result JSON schema now publishes `$defs.intentId` and routes record/status/cleanup-stale intent identifiers through that definition.
- The shared contract-candidate checker now fails closed when Manager OpenAPI, HexShield OpenAPI, or the HexShield JSON schema stop enforcing the runtime-aligned intent identifier shape.
- The HexShield integration-candidate manifest hashes were refreshed for the changed OpenAPI and DNS-01 result schema.

Runtime-aligned intent identifier contract:

- string
- minimum length 1
- maximum length 128
- exact text with no surrounding whitespace
- no ASCII control characters

## Verification

- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded published-contract and drift-check alignment for the ACME DNS-01 durable intent identifier shape. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
