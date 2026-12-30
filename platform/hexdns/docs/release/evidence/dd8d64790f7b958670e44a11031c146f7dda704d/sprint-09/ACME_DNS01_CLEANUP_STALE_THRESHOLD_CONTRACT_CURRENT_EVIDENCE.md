# ACME DNS-01 Cleanup-Stale Threshold Contract Evidence

Date: 2026-07-25

Classification: IMPLEMENTED_AND_RUNTIME_VERIFIED for bounded Manager API stale-cleanup threshold rejection and HexShield contract packaging.

Scope:
- Runtime `POST /api/v1/integrations/acme-dns01/cleanup-stale` rejects `older_than_seconds` below `300` or above `2592000` before provider mutation.
- Manager OpenAPI now publishes the same `300..2592000` bound for `ACMEDNS01CleanupStaleRequest.older_than_seconds`.
- HexShield v1 DNS-01 request JSON schema and packaged OpenAPI now publish the same `300..2592000` cleanup-stale threshold bound.
- `check_hexshield_contract_candidate.py` now fails closed if the HexShield schema, packaged OpenAPI, or Manager OpenAPI cleanup-stale threshold contract drifts from runtime.

Evidence:
- `services/manager-api/internal/api/acme_dns01.go`
- `services/manager-api/internal/api/acme_dns01_test.go`
- `services/manager-api/openapi/openapi.yaml`
- `contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json`
- `contracts/hexdns-hexshield/v1/openapi.yaml`
- `contracts/hexdns-hexshield/v1/README.md`
- `docs/integrations/HEXSHIELD_APPLICATION_RECORD_CONTRACT.md`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
- `scripts/quality/check_hexshield_contract_candidate.py`

Focused verification:
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestACMEDNS01CleanupStaleRejectsUnauthorizedZoneAndUnsafeThreshold' -count=1` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed after refreshing reviewed OpenAPI hashes.
- `make tracker-check` passed.
- `make fmt-check` passed.
- `make test-manager` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

Limitations:
- This evidence does not add DNS publication, Agent delivery, secondary convergence, production PowerDNS/PostgreSQL, production dnsdist/VIP, independent production authoritative observation, SecureCommKit/HexShield certificate lifecycle automation, UAT, release, or GA proof.
