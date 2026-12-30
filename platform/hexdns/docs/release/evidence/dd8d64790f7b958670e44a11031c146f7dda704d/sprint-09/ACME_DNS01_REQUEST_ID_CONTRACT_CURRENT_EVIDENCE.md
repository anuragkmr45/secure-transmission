# ACME DNS-01 Request ID Contract Evidence

Date: 2026-07-25

Classification: IMPLEMENTED_AND_RUNTIME_VERIFIED for bounded Manager API request-id validation and HexShield contract packaging.

Scope:
- Runtime DNS-01 idempotency validation already accepts either `Idempotency-Key` or body `request_id`, requires 8 to 512 characters, and rejects surrounding whitespace, commas, control characters, duplicate headers, and header/body conflicts.
- HexShield v1 DNS-01 request JSON schema now defines shared `requestId` constraints and references them from present, cleanup, cleanup-stale, and check request bodies.
- HexShield v1 packaged OpenAPI now defines `DNS01RequestID` and references it from all DNS-01 request bodies.
- `check_hexshield_contract_candidate.py` now fails closed if DNS-01 request-id bounds, delimiter/control rejection pattern fragments, or request-body references drift.

Evidence:
- `services/manager-api/internal/api/acme_dns01.go`
- `services/manager-api/internal/api/acme_dns01_test.go`
- `contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json`
- `contracts/hexdns-hexshield/v1/openapi.yaml`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
- `scripts/quality/check_hexshield_contract_candidate.py`

Focused verification:
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestACMEDNS01IdempotencyKeyValidationBoundsRequestID|TestACMEDNS01IdempotencyKeyRejectsMalformedRequestIDFallback|TestACMEDNS01IdempotencyKeyRejectsBlankHeaderInsteadOfFallback|TestACMEDNS01IdempotencyKeyRejectsCommaJoinedHeader|TestACMEDNS01IdempotencyKeyRejectsDuplicateHeaders|TestACMEDNS01IdempotencyKeyRejectsConflictingBodyFallback|TestACMEDNS01IdempotencyKeyAcceptsMatchingHeaderAndBody' -count=1` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed.
- `make fmt-check` passed.
- `make test-manager` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

Limitations:
- This evidence does not add DNS publication, Agent delivery, secondary convergence, production PowerDNS/PostgreSQL, production dnsdist/VIP, independent production authoritative observation, SecureCommKit/HexShield certificate lifecycle automation, UAT, release, or GA proof.
