# ACME DNS-01 Cleanup-Stale Intent IDs Contract Evidence

Date: 2026-07-25

Scope: bounded Manager cleanup-stale response contract truth for durable ACME DNS-01 intent identifiers.

Material commit: `d376dc85edf26c3f193efb7b2a5be0790b25310e`

Candidate manifest commit: `432cd9f1815278813f1749c6b60581b89c4bbae0`

## Change

- Manager OpenAPI `ACMEDNS01CleanupStaleResult.intentIds[]` now references the shared `ACMEDNS01IntentID` schema.
- The shared schema keeps cleanup-stale durable intent IDs aligned with runtime status-path validation: 1..128 exact non-whitespace/non-control text.
- `check_hexshield_contract_candidate.py` now fails closed if Manager cleanup-stale `intentIds[]` stops referencing `ACMEDNS01IntentID`.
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

This evidence proves bounded Manager OpenAPI and candidate-checker contract alignment for cleanup-stale durable intent identifier arrays. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
