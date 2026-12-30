---
title: HexShield capabilities fixture operations evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield Capabilities Fixture Operations

Current worktree after commit `8070a480` corrects the packaged HexShield
capabilities fixture and runtime capabilities response so their operation lists
include the DNS-01 propagation check operation already advertised by the
candidate manifest and route map.

## Change

- `contracts/hexdns-hexshield/v1/fixtures/hexshield-capabilities-response.json`
  now includes `CheckDNS01Propagation` in `operations`.
- `services/manager-api/internal/api/hexshield.go` now includes
  `CheckDNS01Propagation` in the runtime capabilities response `operations`
  list, matching the already advertised DNS-01 check route.
- `services/manager-api/internal/api/hexshield_test.go` now verifies each
  advertised DNS-01 route is also present in `operations`.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` refreshes
  the capabilities fixture hash, fixture bundle hash, generated timestamp, and
  HexDNS source commit SHA.
- `scripts/quality/check_hexshield_contract_candidate.py` now fails closed when
  the capabilities fixture operation list drifts from required HexShield v1
  operations or when its DNS-01 route map drifts from the required DNS-01
  operation routes.

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestHexShieldCapabilitiesAdvertisesDNS01DelegationTruth' -count=1 -v
python3 scripts/quality/check_hexshield_contract_candidate.py
python3 -m json.tool contracts/hexdns-hexshield/v1/fixtures/hexshield-capabilities-response.json
python3 -m json.tool evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
python3 -m py_compile scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make docs-check
make contract-check-strict
make tracker-check
make secret-scan
git diff --check
```

## Remaining Gates

This is static contract-package validation evidence only. It does not prove new
runtime publication, production PowerDNS/PostgreSQL, authoritative VIP
convergence, independent production observation, clean-target frontend
qualification, SecureCommKit/HexShield acceptance, UAT, release, production, or
GA readiness.
