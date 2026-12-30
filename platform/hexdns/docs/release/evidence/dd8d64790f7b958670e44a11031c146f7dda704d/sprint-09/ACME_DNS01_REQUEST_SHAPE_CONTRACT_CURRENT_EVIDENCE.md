# ACME DNS-01 Request Shape Contract Evidence

Date: 2026-07-25

Classification: IMPLEMENTED_AND_RUNTIME_VERIFIED for bounded Manager API request decoding, validation, and HexShield contract packaging.

Scope:
- DNS-01 cleanup and check request bodies now accept optional `fqdn`.
- When `fqdn` is supplied on cleanup or check, runtime validates it against `challenge_fqdn` using the same `_acme-challenge` target binding used by present.
- Mismatched cleanup/check `fqdn` is rejected with `ACME_DNS01_CHALLENGE_MISMATCH` before provider mutation.
- The HexShield v1 DNS-01 request JSON schema and packaged OpenAPI now match runtime optional fields: present `ttl` defaults, and `fqdn` is optional but validated when provided.
- `check_hexshield_contract_candidate.py` now fails closed on exact DNS-01 request required-field sets for JSON Schema and packaged OpenAPI.
- The HexShield v1 DNS-01 request JSON schema and packaged OpenAPI now set `additionalProperties: false` on present, cleanup, cleanup-stale, and check request bodies to match runtime unknown-member rejection.
- `check_hexshield_contract_candidate.py` now fails closed if any packaged DNS-01 request object stops declaring `additionalProperties: false`.

Evidence:
- `services/manager-api/internal/api/acme_dns01.go`
- `services/manager-api/internal/api/acme_dns01_test.go`
- `services/manager-api/openapi/openapi.yaml`
- `contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json`
- `contracts/hexdns-hexshield/v1/openapi.yaml`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
- `scripts/quality/check_hexshield_contract_candidate.py`

Focused verification:
- `make fmt` passed.
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestACMEDNS01CleanupAndCheckBindFQDNWhenProvided|TestACMEDNS01CleanupAndCheckRejectMismatchedFQDNBeforeProviderMutation|TestACMEDNS01PresentUsesDefaultTTLWhenOmitted|TestACMEDNS01CheckUsesDefaultTimeoutWhenOmitted' -count=1` passed.
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestACMEDNS01RejectsUnknownJSONFieldsOnAllRequestBodies|TestACMEDNS01RejectsDuplicateJSONFieldsOnAllRequestBodies|TestACMEDNS01RejectsTrailingJSONOnAllRequestBodies' -count=1` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed.
- `make fmt-check` passed.
- `make test-manager` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

Limitations:
- This evidence does not add new DNS publication, Agent delivery, secondary convergence, production PowerDNS/PostgreSQL, production dnsdist/VIP, independent production authoritative observation, SecureCommKit/HexShield certificate lifecycle automation, UAT, release, or GA proof.
