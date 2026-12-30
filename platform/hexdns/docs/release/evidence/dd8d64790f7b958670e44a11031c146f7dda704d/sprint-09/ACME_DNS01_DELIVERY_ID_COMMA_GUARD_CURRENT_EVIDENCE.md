# ACME DNS-01 Delivery ID Comma Guard Current Evidence

Date: 2026-07-29

Source commit: `167935b54ed93d9987a518675d88a083465c294e`

Reviewed file hashes:

- `services/manager-api/internal/api/acme_dns01.go`: `0f081b3e7147c6bff83702f1430dafa7dc901cf9f6821c2704f51698b3232ab0`
- `services/manager-api/internal/api/acme_dns01_test.go`: `cbc42842afcc2e867b105565d889ca75ddb4113fda638761e8729d174d84bf69`
- `services/manager-api/internal/store/acme_dns01_intent.go`: `e66a32c806a904da5d73bdc7eb767058cca0b0bec4b27b05428fbfeb9cd35291`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`: `4b2d155a8ad07d6318add93d565f45b39123d4397580d17503443eb18684a9bf`
- `services/manager-api/internal/store/acme_dns01_intent_test.go`: `db991dedd8dc60fb87fd5d80b533e317da239ff54d0a0fc0e9eca5b78cfcdc1f`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `743ae803524379b9e14e70eef1e914acf1da17e9516c0b19b06474456637401f`

## Scope

ACME DNS-01 delivery IDs are now comma-free anywhere the Manager accepts them as ACME publication proof.

SeedStore and PostgresStore desired-state normalization reject comma-bearing ACME DNS-01 delivery identities before mutation or audit writes. Retained ACME DNS-01 proof helpers in the store and public status projection also reject comma-bearing delivery IDs, so corrupt retained rows project as ambiguous and do not expose delivery proof markers.

## Verification

Focused commands passed:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentMarkDesiredValidationFailsClosed' -count=1 -v`

Adjacent commands passed:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(MarkDesired|MarkQueued|CompileDesired|RequestedPublication|CleanupPublication|Mark.*Delivery|Mark.*Observed|Mark.*Cleanup|Mark.*Expired|Validation|Create)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Status|Present|Cleanup|Check)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestPostgresACMEDNS01' -count=1 -v`
- `make test-manager`

Source gates passed before evidence sync:

- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py --tracker docs/planning/HEXDNS_DELIVERY_TRACKER.csv`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`

`make contract-check-strict` failed before candidate repin with the expected stale `hexdns_commit_sha` diagnostic for `services/manager-api/internal/api/acme_dns01.go`, `services/manager-api/internal/store/acme_dns01_intent.go`, and `services/manager-api/internal/store/acme_dns01_intent_postgres.go`.

## Cleanup

Post-source-commit cleanup removed ignored `.hexdns-airgap-work` leftovers and found no project-scoped HexDNS, HexShield, ACME, manager, frontend, lab, or Postgres containers, volumes, or user networks.

## Limits

This is bounded HDNS-B0018/S005 Manager API/store source-test and HexShield candidate-pin hardening only. It does not prove production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, or GA.
