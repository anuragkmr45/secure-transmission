---
title: ACME DNS-01 cleanup intent evidence-source separation
status: current-worktree evidence
updated: 2026-07-28
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Cleanup Intent Evidence Source

Source commit: `d27b04eda61fb11ce38745cd30ef71817948cbd4`

Current source separates durable ACME DNS-01 cleanup intent evidence from durable
present intent evidence in public Manager responses.

## Change

- `POST /api/v1/integrations/acme-dns01/cleanup` now returns
  `evidence.source=manager-durable-cleanup-intent` for
  `202 providerStatus=cleanup_intent_recorded`.
- `POST /api/v1/integrations/acme-dns01/cleanup-stale` now returns the same
  cleanup-specific source when it records stale cleanup intents.
- Present intent and status evidence continue to use `manager-durable-intent`.
- Cleanup intent evidence still uses mode `fenced-agent-intent`, has no provider
  readback proof, and has no independent authoritative absence proof.
- Manager OpenAPI and the HexShield integration-candidate checker now include
  `manager-durable-cleanup-intent` in the Manager mutation evidence source enum.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `services/manager-api/openapi/openapi.yaml` | `12950b0c8aed2ee722469e41a53e885e685ea8882a7272aa7ab37de83a6a8766` |
| `scripts/quality/check_hexshield_contract_candidate.py` | `46a8cfd04c85807de203086f22dd85a9845ee8265179f772ffd399b1620f37b7` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CleanupRecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|TestACMEDNS01CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured|TestACMEDNS01CleanupRecordsCleanedIntentAfterAgentCleanupAbsenceProof' -count=1
make test-manager
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/api/acme_dns01.go` and
`services/manager-api/openapi/openapi.yaml` before the manifest repin, then
passed after `hexdns_commit_sha` was updated to
`d27b04eda61fb11ce38745cd30ef71817948cbd4`.

## Remaining Gates

This is bounded Manager API/OpenAPI/source-test evidence only. It does not prove
production DNS/VIP/independent observation, production PostgreSQL/PowerDNS,
clean-target HDNS-T0398, external HexShield acceptance, UAT, release, or GA.
