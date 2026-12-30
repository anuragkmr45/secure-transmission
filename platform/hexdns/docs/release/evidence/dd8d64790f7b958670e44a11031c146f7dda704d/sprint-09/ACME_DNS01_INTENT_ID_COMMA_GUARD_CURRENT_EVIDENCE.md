# ACME DNS-01 Intent ID Comma Guard Current Evidence

Source commit: `eb5f1879d4ea7da6ff4b66df4238bb6bb0d6c855`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Summary

ACME DNS-01 status polling now rejects comma-delimited `intentId` path values before retained-intent lookup. This keeps `GET /api/v1/integrations/acme-dns01/status/{intentId}` bound to one exact durable intent identifier and prevents list-like path values from being treated as ordinary missing IDs.

The same delimiter boundary is now published in:

- Manager OpenAPI `ACMEDNS01IntentID`.
- HexShield v1 packaged OpenAPI `DNS01IntentID`.
- HexShield DNS-01 result JSON Schema `$defs.intentId`.
- `check_hexshield_contract_candidate.py` drift validation.

The HexShield integration-candidate manifest was repinned to source commit `eb5f1879d4ea7da6ff4b66df4238bb6bb0d6c855` with `generated_at=2026-07-27T09:16:14Z`.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `services/manager-api/openapi/openapi.yaml` | `462a62e9a7797268e2fe2503d1dea7a81743a4bac43bf2f5983733518f696e2d` |
| `contracts/hexdns-hexshield/v1/openapi.yaml` | `ce4e86733cbf31c372a87234ae66baca96e401325c57bb054098a47df6064357` |
| `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json` | `fc60b26f9e2878af694ba8e9aa0498f1aae059b88bcf192ae0ceb13f51a72a45` |
| `scripts/quality/check_hexshield_contract_candidate.py` | `d1ef821b996159b66b3e67a0e06208d9fae9bc6049eae0e8fb72e798cfac4822` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed before the source commit:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusRejectsCommaDelimitedPathBeforeIntentLookup|TestACMEDNS01StatusRejectsNonCanonicalPathBeforeIntentLookup|TestACMEDNS01StatusRejectsQueryBeforeIntentLookup' -count=1 -v`
- `python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile scripts/quality/check_hexshield_contract_candidate.py`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_openapi_routes.py`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Passed after candidate manifest repin:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`

Full evidence-sync gates are recorded in `docs/planning/CODEX_EXECUTION_STATE.yaml`.

## Remaining Gates

This is a bounded runtime and contract delimiter guard only. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open.
