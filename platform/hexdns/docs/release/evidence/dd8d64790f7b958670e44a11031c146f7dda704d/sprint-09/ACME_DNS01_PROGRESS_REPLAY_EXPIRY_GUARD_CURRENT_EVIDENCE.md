---
title: ACME DNS-01 progress replay expiry guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Progress Replay Expiry Guard Evidence

Source commit: `0676164ff586da427390ead6d641c041eb9430cc`

## Summary

Manager ACME DNS-01 store progress replay now rejects stale retained publication
work after the ACME present window has expired. A row already in `desired` or
`queued` status may still replay idempotently while its proof chain is clean and
its `expiresAt` deadline remains active, but an expired retained row now returns
`ErrConflict` without mutation or audit.

The SeedStore and PostgreSQL store use the same active-deadline check in the
`desired` and `queued` replay branches, matching the existing first-transition
expiry guard for requested-to-desired and desired-to-queued advancement.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `338ecd6e2efd40b0853a3a45a891fc0cfed209cb73664229a50bb03c41349080` |
| `services/manager-api/internal/store/acme_dns01_intent_postgres.go` | `b435b975f3de13dd0043ff9d05774cab29841ee38a038bdd3e0ac53f72b329e4` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `6b52ebdb41ad3cab52a68bcf9102c2e7e06287789905c953eec292c5d128aef1` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `7d5b95f32b420b9e9348662f974f49fc915b968134a13ed3fcae781fb1464254` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMark(Desired|Queued)$' -count=1 -v` failed because expired `desired` and `queued` rows replayed successfully.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMark(Desired|Queued)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store ./internal/api -run 'ACMEDNS01|AcmeDNS01|DNS01' -count=1`
- `make test-manager`
- `make fmt-check`
- `python3 scripts/quality/validate_tracker.py`
- `make docs-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale for
`services/manager-api/internal/store/acme_dns01_intent.go` and
`services/manager-api/internal/store/acme_dns01_intent_postgres.go` before the
manifest repin, then passed after `hexdns_commit_sha` was updated to
`0676164ff586da427390ead6d641c041eb9430cc`.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `hexdns`, `lab`, `manager-api`, `acme`, or `hexshield` Docker
containers, volumes, networks, or images.

## Remaining Gates

This is bounded Manager store proof-chain hardening only. It does not prove
production DNS/VIP/independent observation, production PostgreSQL/PowerDNS
behavior, clean-target `HDNS-T0398`, external acceptance, UAT, release,
production, or GA readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
