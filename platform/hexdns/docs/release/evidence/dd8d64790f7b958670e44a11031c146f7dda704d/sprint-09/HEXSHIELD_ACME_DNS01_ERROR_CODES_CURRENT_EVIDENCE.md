---
title: HexShield ACME DNS-01 error-code package evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield ACME DNS-01 Error-Code Package

Current worktree after commit `1d6dfb1a` reconciles the pinned HexShield v1
contract package with the Manager ACME DNS-01 public error and failure-code
surface.

## Change

- `contracts/hexdns-hexshield/v1/error-codes.json` now includes every
  `ACME_DNS01_*` code emitted by the Manager ACME DNS-01 API and durable intent
  lifecycle store.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` has the
  refreshed error-code artifact hash.
- `scripts/quality/check_hexshield_contract_candidate.py` now fails closed when
  the HexShield package omits a Manager ACME DNS-01 code.

## Verification

Executed in this worktree:

```bash
python3 scripts/quality/check_hexshield_contract_candidate.py
python3 -m json.tool contracts/hexdns-hexshield/v1/error-codes.json
python3 -m json.tool evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
make contract-check-strict
make fmt-check
make docs-check
make tracker-check
make secret-scan
git diff --check
```

## Remaining Gates

This is contract-package and static validation evidence only. It does not prove
new production PowerDNS publication, authoritative VIP convergence,
independent production observation, clean-target frontend qualification,
SecureCommKit/HexShield acceptance, UAT, release, production, or GA readiness.
`HDNS-B0018` remains In Progress.
