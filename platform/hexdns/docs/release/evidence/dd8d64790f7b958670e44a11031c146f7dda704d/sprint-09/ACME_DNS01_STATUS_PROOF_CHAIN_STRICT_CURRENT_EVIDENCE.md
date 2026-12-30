# ACME DNS-01 Status Proof Chain Strict Evidence

Updated: 2026-07-27

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Source commit `d72eb7d8d4350234952e25b31345a4f68512fc08` tightens Manager ACME
DNS-01 status serialization so public status cannot claim Agent acknowledgement,
Agent publication, authoritative present observation, cleanup delivery, cleanup
absence proof, pending observation, or retryability from a lifecycle label alone.

`agent_acknowledged` now requires an acknowledgement timestamp, positive desired
generation, and valid delivery identity. `observation_pending` requires the
acknowledgement proof plus an observation-pending timestamp. `observed` requires
the full Agent publication proof plus `observedAt`. Cleanup requested/desired
states require retained present-observation proof, cleanup-delivered requires
retained present proof plus cleanup request, cleanup delivery, cleanup generation
and delivery identity, and `cleaned` requires the full cleanup absence proof
chain.

Contradictory retained rows now serialize as `providerStatus=ambiguous`,
`agentStatus=ambiguous`, and `propagationState=ambiguous`; they also suppress
`agentAcknowledged`, pending-observation booleans, cleanup booleans, and
`retryable` instead of implying that DNS is live or that cleanup is complete.

The HexShield integration-candidate manifest was repinned to source commit
`d72eb7d8d4350234952e25b31345a4f68512fc08`; `generated_at` remains
`2026-07-27T09:16:14Z`.

Candidate manifest SHA-256 after repin:
`4fd6a24f72874862cc9466e8193145099cb520a84e92508a97c769618f7f9fc2`.

## Expected-Red Evidence

Before the runtime fix, the focused Dockerized Manager API regression failed
because retained labels or lone timestamps overclaimed status:

- `agent_acknowledged` without acknowledgement proof returned
  `AgentAcknowledged=true` and `retryable=true`.
- `observation_pending` without acknowledgement proof returned
  `agent_applied` / authoritative-observation pending.
- `observed` with only `observedAt` returned `authoritative_observed` and
  `AgentAcknowledged=true`.
- cleanup-requested and cleanup-delivered rows without retained present proof
  returned cleanup-progress public states instead of `ambiguous`.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof -count=1 -v`
- `make test-manager`
- `make contract-check-strict`
- `make fmt-check`
- `make docs-check`
- `make tracker-check`
- `make secret-scan`
- `git diff --check`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Remaining Gates

This is bounded Manager API source/test evidence only. It does not prove
production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external
HexShield or SecureCommKit acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` remains In Progress.
