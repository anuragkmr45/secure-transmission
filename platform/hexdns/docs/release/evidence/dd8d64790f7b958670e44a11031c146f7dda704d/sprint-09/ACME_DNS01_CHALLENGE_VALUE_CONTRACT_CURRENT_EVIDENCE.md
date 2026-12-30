# ACME DNS-01 Challenge Value Contract Evidence

Date: 2026-07-25

Classification: IMPLEMENTED_AND_RUNTIME_VERIFIED for bounded Manager API challenge-value validation and HexShield contract packaging.

Scope:
- Runtime ACME DNS-01 present, cleanup, and check reject malformed challenge values before provider mutation.
- HexShield v1 DNS-01 request JSON schema now defines shared `challengeValue` constraints: exactly 43 characters, unpadded base64url alphabet only.
- HexShield v1 packaged OpenAPI now defines `DNS01ChallengeValue` and references it from present `value`, cleanup `value`, and check `expected_value`.
- `check_hexshield_contract_candidate.py` now fails closed if challenge-value bounds, pattern, or request-field references drift.

Evidence:
- `services/manager-api/internal/api/acme_dns01.go`
- `services/manager-api/internal/api/acme_dns01_test.go`
- `contracts/hexdns-hexshield/v1/schemas/dns01-requests.schema.json`
- `contracts/hexdns-hexshield/v1/openapi.yaml`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
- `scripts/quality/check_hexshield_contract_candidate.py`

Focused verification:
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'TestACMEDNS01RejectsMalformedValueBeforeProviderMutation|TestACMEDNS01PresentRejectsMalformedProviderTXTReadbackBeforeMutation' -count=1` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed.
- `make fmt-check` passed.
- `make test-manager` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

Limitations:
- This evidence does not add DNS publication, Agent delivery, secondary convergence, production PowerDNS/PostgreSQL, production dnsdist/VIP, independent production authoritative observation, SecureCommKit/HexShield certificate lifecycle automation, UAT, release, or GA proof.
