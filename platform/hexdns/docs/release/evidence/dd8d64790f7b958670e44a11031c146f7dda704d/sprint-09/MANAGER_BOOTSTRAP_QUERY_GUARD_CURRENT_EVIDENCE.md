# Manager Bootstrap Query Guard Current Evidence

updated_at: 2026-07-30T20:18:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `0352b8cab188c8c0745eaadb7f75799319e440dc`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/server.go` | `5140860695cdb49ec5402e4ecc0ffda91c90632ad9987c10e9a2454d882ca3e0` |
| `services/manager-api/internal/api/server_test.go` | `9caca4f763c71839056ccc6ad0097f0fae1f331d47eb5cf0cd024874e519f6dd` |

## Behavior

Manager bootstrap now rejects unsupported query parameters before requiring an
`Idempotency-Key`, counting existing users, decoding the JSON body, creating the
first platform-admin user or appending disabled-bootstrap audit evidence. Query
material receives `INVALID_QUERY_PARAMETER`, is not reflected in the response
and cannot bootstrap a user by pairing a valid body with an idempotency key.
Valid bootstrap requests still require the body-based first-user workflow and a
valid idempotency key.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler ordering change because no-idempotency query-bearing bootstrap
  requests returned `IDEMPOTENCY_KEY_REQUIRED`, idempotency-bearing requests
  created the first user and disabled bootstrap returned `BOOTSTRAP_DISABLED`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBootstrap(OnlyOnceAndLogin|RejectsUnsupportedQueryBeforeIdempotencyOrMutation|RejectsUnsupportedQueryBeforeDisabledAudit)' -count=1 -v`
- Adjacent Dockerized auth/security API subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Bootstrap|APIToken|Auth|ProtectedEndpoint|CurrentUser|Logout|Security)' -count=1 -v`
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
  material hashes changed for the two reviewed Manager API files listed above.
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
prove production bootstrap ceremony, production identity-provider bootstrap,
Agent-applied desired state, production DNS publication/convergence, production
PowerDNS/PostgreSQL/VIP or independent observer evidence, clean-target
`HDNS-T0398`, external acceptance, UAT, release, production or GA readiness.
