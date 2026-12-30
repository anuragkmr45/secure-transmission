---
title: ACME DNS-01 check failure-code evidence
status: current-worktree evidence
updated: 2026-07-28
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Check Failure Code

Source commit: `3a17b3b4150175d375d3d5abe8dcd9d312016716`

Current worktree exposes classified DNS-01 propagation-check failures in the
Manager success envelope payload by returning top-level `failureCode` on
non-propagated `/api/v1/integrations/acme-dns01/check` results.

## Change

- `ACMEDNS01CheckResult` now includes optional `failureCode`.
- Non-propagated check results return
  `ACME_DNS01_PROPAGATION_NOT_VERIFIED` when propagation is not yet verified
  and no terminal retained-intent expiry proof was recorded.
- When a non-propagated check records a retained intent as expired, the response
  and audit classification now return `ACME_DNS01_INTENT_EXPIRED` instead of a
  generic propagation failure.
- Propagated check results omit `failureCode`.
- Manager OpenAPI and SecureCommKit adapter examples document the field.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Executed in this worktree:

```bash
make fmt
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure|TestACMEDNS01CheckRetryableAuthoritativeMissKeepsIntentObservationPending' -count=1
make test-manager
python3 scripts/quality/check_hexshield_contract_candidate.py
make contract-check-strict
make docs-check
make tracker-check
make fmt-check
make secret-scan
git diff --check
```

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` before the manifest repin,
then passed after `hexdns_commit_sha` was updated to
`3a17b3b4150175d375d3d5abe8dcd9d312016716`.

## Remaining Gates

This is bounded Manager API and contract/documentation evidence only. It is not
production PowerDNS/PostgreSQL/dnsdist/VIP proof, independent production
authoritative observation, SecureCommKit/HexShield certificate lifecycle
automation, UAT, release, production, or GA readiness.
