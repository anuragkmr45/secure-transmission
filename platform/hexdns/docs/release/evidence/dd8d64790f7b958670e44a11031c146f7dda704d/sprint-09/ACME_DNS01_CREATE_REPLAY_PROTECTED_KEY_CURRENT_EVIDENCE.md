# ACME DNS-01 Create Replay Protected Key Guard Evidence

updated_at: 2026-07-30T05:35:00+05:30
scope: HDNS-B0018, HDNS-S005
source_commit: c76a7638cee40e7aac9cc362d239b282037b5bef

## Summary

ACME DNS-01 idempotent create replay now rejects a replay that changes the protected-value key identity for the retained pending intent. The Seed and Postgres stores first require retained publication identity proof and pending replay proof, then compare the original create fields including `ProtectedValueKeyID`. A replay that swaps encrypted custody to another key returns `ErrConflict` without mutating the retained intent or writing audit.

## Reviewed Material

- `services/manager-api/internal/store/acme_dns01_intent.go` SHA-256 `4dcd275df0ac07cfc6fc27baf46c3eafdca488c23720d235d1b5bb36ce024ffc`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go` SHA-256 `d1fdd427f33ed32c271a893209e889530bcf4967229d8e1cfccd1e33e3601a57`
- `services/manager-api/internal/store/acme_dns01_intent_test.go` SHA-256 `b3acf0c7a5aa421e7285ee0344f5cebf13e85771c6e4ce3646e1a524f6bbd2ee`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` SHA-256 `f168b3fcea9086dde393ecc330bc04de9362ee6939773076c9812c94848e72cd`

## Verification

- Expected-red focused Dockerized store regression failed before implementation because a same-idempotency-key create replay with a different protected-value key returned the retained intent as a successful replay instead of conflict.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^(TestACMEDNS01ChallengeIntentCreateReadAndIdempotency|TestACMEDNS01ChallengeIntentCreateReplayRejectsChangedProtectedValueKey|TestACMEDNS01ChallengeIntentCreateReplayRequiresRetainedPublicationIdentityProof|TestACMEDNS01ChallengeIntentCreateReplayRejectsExpiredPendingProof)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'ACMEDNS01ChallengeIntent(Create|Replay|Protected|Publication|Cleanup|Observed|Compile|Delivery|Expired|Requested|Status|Proof|Conflict)' -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'ACMEDNS01|DNS01|Acme' -count=1`
- `make test-manager`
- Pre-sync source gates passed before evidence refresh except expected reviewed-hash and HexShield candidate source-pin drift: `make fmt-check`, `make secret-scan`, `git diff --check`, `make tracker-check`, and active-index validation.
- `make docs-check` initially failed only on reviewed-hash drift for the three reviewed store files.
- `make contract-check-strict` initially failed only because `hexdns_commit_sha` was stale for the reviewed ACME DNS-01 store material.
- HexShield integration-candidate manifest repinned to `c76a7638cee40e7aac9cc362d239b282037b5bef` with SHA-256 `f168b3fcea9086dde393ecc330bc04de9362ee6939773076c9812c94848e72cd`.
- Post-sync gates passed: `make fmt-check`, `make docs-check`, `make tracker-check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `git diff --check`, `make secret-scan`, and `make contract-check-strict`.

## Limits

This is bounded HDNS-B0018/S005 Manager store source-test and candidate-pin hardening only. It does not prove production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS deployment proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
