---
title: ACME DNS-01 store idempotency proof guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Store Idempotency Proof Guard Evidence

Source commit: `09509df13b14f9ba3b27355edf6d446cb1aa7057`

## Summary

Manager ACME DNS-01 store normalization and retained publication proof now use
an ACME-specific idempotency key validator that rejects commas, matching the
public API idempotency key grammar. Direct SeedStore and PostgresStore intent
creation can no longer create comma-bearing DNS-01 idempotency metadata, and
corrupt retained requested rows with comma-bearing keys are no longer eligible
for protected-value publication lists used by desired-state compilation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `c4c8278e5e4bcd5cf09661d1978f41462f9439f5700aa474d03c3fdc8610bac0` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `595084ada55c960e96f980bbaf7458239e1b06a7424bda4d0c97422adccccc02` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `61197ea143f4615ee30655e1f02c0c78c01ce8921fe5955db1772aaf1f57acff` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(ValidationFailsClosed|RequestedListRejectsCorruptPublicationProof|CleanupRequestedListRejectsCorruptPublicationProof)' -count=1 -v` failed because create accepted `IdempotencyKey="acme-dns01,intent-create-001"` and requested publication listing returned a retained row whose idempotency key contained a comma.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(ValidationFailsClosed|RequestedListRejectsCorruptPublicationProof|CleanupRequestedListRejectsCorruptPublicationProof)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Create|.*PublicationProof|.*Compile|.*Replay|ValidationFailsClosed)' -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Present|Status|Cleanup)' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker failed stale before repin with the
expected `hexdns_commit_sha` diagnostic for
`services/manager-api/internal/store/acme_dns01_intent.go`. After
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned
to source commit `09509df13b14f9ba3b27355edf6d446cb1aa7057`, the standalone
candidate checker passed with manifest SHA-256
`61197ea143f4615ee30655e1f02c0c78c01ce8921fe5955db1772aaf1f57acff`.

## Cleanup

Cleanup audit found no transient repo cache artifacts, no containers, no
volumes, and only shared/default Docker networks before the source commit.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test and candidate-pin
hardening only. It does not prove production DNS/VIP behavior, production
independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
