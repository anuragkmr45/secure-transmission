# HexShield Application-Record Exact-Text Contract Evidence

Date: 2026-07-26

Classification: IMPLEMENTED_AND_RUNTIME_VERIFIED for bounded Manager API exact-text metadata validation and HexShield contract packaging.

Scope:
- Runtime `POST /api/v1/integrations/hexshield/application-records` rejects malformed service identity, application metadata, namespace, gateway cluster, correlation ID, approval ID, approver, and approval reason before the desired-state change set is recorded.
- HexShield v1 application-record request JSON schema now defines shared `exactText` constraints for those metadata fields: non-empty string, maximum 512 characters, no surrounding whitespace, no C0/C1 control characters, and no U+FFFD replacement character.
- HexShield v1 packaged OpenAPI and Manager OpenAPI now publish `HexShieldExactText` and reference it from the same request and approval-context fields.
- `check_hexshield_contract_candidate.py` now fails closed if the exact-text definition, 512-character bound, or any required field reference drifts in the JSON schema, packaged OpenAPI, or Manager OpenAPI.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` now pins reviewed material commit `1d65f5cb8b060de4c638fc0a773f3f976c2aa59f` and refreshed package hashes for the changed request schema and packaged OpenAPI.

Evidence:
- `services/manager-api/internal/api/hexshield.go`
- `services/manager-api/internal/api/hexshield_test.go`
- `services/manager-api/openapi/openapi.yaml`
- `contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-request.schema.json`
- `contracts/hexdns-hexshield/v1/openapi.yaml`
- `contracts/hexdns-hexshield/v1/README.md`
- `docs/integrations/HEXSHIELD_APPLICATION_RECORD_CONTRACT.md`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
- `scripts/quality/check_hexshield_contract_candidate.py`

Focused verification:
- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestHexShield'` passed.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.

Broad verification:
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed.
- `make fmt-check` passed.
- `make test-manager` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

Limitations:
- This evidence does not add production DNS publication, production dnsdist/VIP proof, production Postgres/PowerDNS proof, independent production authoritative observation, clean-target frontend qualification, external HexShield acceptance, UAT, release, or GA proof.
