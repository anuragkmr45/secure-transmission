---
title: ACME DNS-01 retained idempotency proof guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Retained Idempotency Proof Guard Evidence

Source commit: `c3306fc4898ab9ca2779200d401bbc67cc9009d0`

## Summary

Manager ACME DNS-01 status projection now applies the same comma rejection to
retained intent idempotency keys that request-time DNS-01 validation already
requires. A damaged retained row with a comma-bearing idempotency key no longer
has enough identity metadata proof to be projected as normal pending or expired
DNS-01 progress.

Instead, status polling projects the intent as `ambiguous`, suppresses retained
proof material, avoids provider mutation, and avoids writing terminal expiry
audit evidence from the malformed row.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `4a094d33df7283b5d1857c50720a200e1c7518074ec04d8b48686f6f62dac3d2` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `07096d1ec22da5477c044308e3b7b469fa84ca51c522648f717501f5859c8622` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `1a26c2d71dbc7061d3476ad0bf7cb1e13395af290a68c751b113374d6b0e503f` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01StatusDoesNotExpireMalformedRetainedIdempotencyKey -count=1 -v` failed because a retained requested row with `IdempotencyKey="acme-agent,status-key"` projected as expired and wrote expiry proof instead of ambiguous status.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusDoesNotExpireMalformedRetained(IdempotencyKey|RequesterIdentity|PresentRequestedAt|Owner)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Status|Present)' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

`make contract-check-strict` failed before candidate repin with the expected
stale `hexdns_commit_sha` diagnostic for
`services/manager-api/internal/api/acme_dns01.go`. After
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned
to source commit `c3306fc4898ab9ca2779200d401bbc67cc9009d0`, the standalone
HexShield candidate checker passed with manifest SHA-256
`1a26c2d71dbc7061d3476ad0bf7cb1e13395af290a68c751b113374d6b0e503f`.

## Cleanup

Cleanup audit found no transient repo cache artifacts, no containers, no
volumes, and only shared/default Docker networks before the source commit.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager API source-test and candidate-pin
hardening only. It does not prove production DNS/VIP behavior, production
independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
