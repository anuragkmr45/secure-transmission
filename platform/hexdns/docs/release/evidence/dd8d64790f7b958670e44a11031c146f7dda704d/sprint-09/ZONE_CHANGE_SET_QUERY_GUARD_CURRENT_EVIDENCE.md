# Zone Change-Set Query Guard Current Evidence

updated_at: 2026-07-30T19:45:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `829ee4ab77944a792e02e5c3964645e549cf0472`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/zone_change_set.go` | `6da09b6a15768b9d4ba85cfc782975ea919f274da12deb8a234d66fcc572f388` |
| `services/manager-api/internal/api/zone_change_set_test.go` | `d9bfec2c46610d39cedc6e557c59fb60a90ffdf2e7aa059afab98884b3918ab0` |

## Behavior

Manager zone change-set application now rejects unsupported query parameters
before requiring an `Idempotency-Key`, reading the target zone or decoding the
request body. Query-supplied change-set material receives
`INVALID_QUERY_PARAMETER`, is not reflected in the response and does not mutate
desired state or append audit evidence. Valid mutation requests still require an
idempotency key, body-based concurrency proof and existing human-principal
authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler ordering change because no-idempotency query-bearing zone change-set
  requests returned `IDEMPOTENCY_KEY_REQUIRED` before query validation.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestZoneChangeSetRejectsUnsupportedQueryBeforeZoneReadOrMutation$' -count=1 -v`
- Adjacent Dockerized zone change-set subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestZoneChangeSet' -count=1 -v`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- `make docs-check` failed before this evidence sync only because reviewed
  material hashes changed for the two reviewed Manager API zone change-set files
  listed above.
- Post-evidence-sync gates pass after refreshing reviewed material hashes,
  tracker evidence and active execution index:
  - `make docs-check`
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove production change-set application, Agent-applied desired state, production
DNS publication/convergence, production PowerDNS/PostgreSQL/VIP or independent
observer evidence, clean-target `HDNS-T0398`, external acceptance, UAT, release,
production or GA readiness.
