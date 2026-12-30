# Manager Auth Session Query Guard Current Evidence

updated_at: 2026-07-30T20:55:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `d09410bd743f8a3da119803d70c4d10a1e9a56b9`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/server.go` | `1a8b34fd5aab479158246b62b2d0b83d2006b333e55eb1152690adc0012e6fdf` |
| `services/manager-api/internal/api/server_test.go` | `3426a48fbc73ad8c85963ebd18bed6c0f5b874a8ca0234d0132e7f2a75af97dd` |

## Behavior

Manager auth session endpoints now reject unsupported query parameters before
login body handling creates a session, before `/auth/me` returns actor data and
before logout body handling revokes a session or appends `auth.logout` audit
evidence. Query material receives `INVALID_QUERY_PARAMETER`, is not reflected in
the response, cannot create a login session with valid credentials and cannot
revoke an authenticated session.

## Verification

- Expected-red focused Dockerized Manager API regression failed with the guard
  temporarily removed because query-bearing login returned `200` and issued a
  session token.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(AuthSessionEndpointsRejectUnsupportedQueryBeforeDisclosureOrMutation|AuthMeAndLogoutRejectRequestBodies|BootstrapOnlyOnceAndLogin)' -count=1 -v`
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
- Post-source-commit cleanup audit found no transient repo cache/test artifacts
  and no project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove production identity-provider/session operation, production bootstrap
ceremony, Agent-applied desired state, production DNS publication/convergence,
production PowerDNS/PostgreSQL/VIP or independent observer evidence,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production or GA
readiness.
