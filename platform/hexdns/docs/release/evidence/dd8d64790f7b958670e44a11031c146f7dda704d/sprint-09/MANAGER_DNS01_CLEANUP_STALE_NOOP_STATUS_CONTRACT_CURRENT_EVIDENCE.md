---
title: Manager DNS-01 cleanup-stale no-op status contract evidence
status: current-worktree evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# Manager DNS-01 Cleanup-Stale No-Op Status Contract

Source commit `dbdda9f892fb260469953cc1758926841cf08752` updates the public
Manager OpenAPI cleanup-stale route description so callers can distinguish
terminal no-op stale cleanup from retryable Agent cleanup publication.

## Change

- `services/manager-api/openapi/openapi.yaml` now states that no stale
  automation-owned cleanup intents returns terminal
  `providerStatus=no_stale_intents` with `retryable=false`.
- The same route description states that the no-op result is not provider
  cleanup proof or authoritative DNS absence proof.
- `scripts/quality/tests/test_validators.py` now fails if the Manager DNS-01
  status vocabulary guard loses the no-op status and boundary wording.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is
  repinned to `dbdda9f892fb260469953cc1758926841cf08752` because the Manager
  OpenAPI is candidate material.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml` SHA-256:
  `5893748256964477b2e86bec938946c34e9ad5b1c7d8c4c9b27313726cccd79f`
- `scripts/quality/tests/test_validators.py` SHA-256:
  `9dd0f39f2602a621664c6d2733a62b57923cc316e7138e0814c5eca7aa2bbb8e`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  SHA-256:
  `45a781b412f300f2b78738b0bcfdd51ae649219676278e418ae437bdb40c6150`

## Verification

Executed in this worktree:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_acme_dns01_schema_advertises_agent_cleanup_truth_states -v
python3 scripts/quality/check_openapi_routes.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

The candidate checker failed before the source commit only because
`hexdns_commit_sha` was stale for `services/manager-api/openapi/openapi.yaml`;
it passed after the manifest was repinned.

## Cleanup

No repository cache/build directories were present for removal. No
`com.docker.compose.project=hexdns` containers or volumes were present, and no
project-named HexDNS/HexShield images were found before the source commit.

## Remaining Gates

This is bounded Manager OpenAPI and validator evidence only. It is not
production DNS/VIP/independent observation, clean-target HDNS-T0398, external
acceptance, UAT, release, production, or GA readiness. HDNS-B0018 remains In
Progress.
