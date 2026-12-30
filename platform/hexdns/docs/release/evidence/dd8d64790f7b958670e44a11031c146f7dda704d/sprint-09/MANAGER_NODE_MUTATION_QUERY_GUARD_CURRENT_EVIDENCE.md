# Manager Node Mutation Query Guard Current Evidence

updated_at: 2026-07-30T15:10:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `6677eed563302a29fdf6127ae88c40ca3dff62dc`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `f465bfd3de510ff7fc4784cc995f8625c740ecdc5de83702e250749bf131e62b` |
| `services/manager-api/internal/api/node_human_principal_test.go` | `755bdcdeb653d3347c94e2252911c792df96888ab84e0a5e98d4416145a4da8a` |

## Behavior

The Manager node administration mutation routes now reject unsupported query
parameters before requiring an `Idempotency-Key` or decoding request bodies.
This covers enrollment-token creation, enrollment-token revocation, node
identity update, node disable, node desired-state set and desired-state delivery
disposition.

Query-supplied node, token, desired-state or delivery-disposition material now
receives `INVALID_QUERY_PARAMETER`, is not reflected in the response and does
not produce the corresponding mutation audit or state change. Valid requests on
these routes still require an idempotency key and the existing human-principal
authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because all six query-bearing mutations without
  `Idempotency-Key` returned `IDEMPOTENCY_KEY_REQUIRED` instead of
  `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestNodeAdministrationMutationsRejectQueryBeforeIdempotencyAndBody$' -count=1 -v`
- Adjacent Dockerized Manager node administration subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestNodeAdministrationMutationsRejectQueryBeforeIdempotencyAndBody|TestNodeAdministrationMutationsRejectMachinePrincipalBeforeStateChange|TestNodeDesiredStateDeadLetterOperationsRequireExactAuthorizationAndInput|TestUpdateNodeRejectsMalformed|TestNodeCertificateOverlapRevocation)' -count=1 -v`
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
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-B0013` / `HDNS-S005` Manager API source-test hardening
only. It does not prove live production Agent mTLS reconnect, revocation
distribution, signing-key custody or rotation, CA rollover ceremony,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior,
independent DNS observation, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production or GA readiness.
