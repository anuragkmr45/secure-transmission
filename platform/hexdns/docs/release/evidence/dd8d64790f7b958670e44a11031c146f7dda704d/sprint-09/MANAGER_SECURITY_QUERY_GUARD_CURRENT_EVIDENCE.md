# Manager Security Query Guard Current Evidence

updated_at: 2026-07-30T17:40:00+05:30

## Scope

- Tracker row: `HDNS-S005`
- Source commit: `4583458e6fb52e413d9eccaa2950d459b58e5fe1`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/identity_audit.go` | `b67fd58aa4d301570f57f8917139bbf19d605bf0e21f7c67798153735636631b` |
| `services/manager-api/internal/api/oidc_binding_api_test.go` | `fa4fb490892c2a65bc0ae96d3b98bac559d77fc5b4c54c0c0a343ec0b9269bfd` |
| `services/manager-api/internal/api/security.go` | `71f0004fabc3216eea233db27113361397aa63793a7d0c0e2198848279741d6f` |
| `services/manager-api/internal/api/security_test.go` | `05c64a7f6a0ae7dd43dd361098686ca49954869f68a8c9230d5a1812a95221e2` |
| `services/manager-api/internal/api/server.go` | `5f35d5a2aa07a36d01874c5b5ad15d07446f77a0a9c38b9f53eeaae957e0203a` |

## Behavior

The Manager security, identity and API-token administration mutation routes now
reject unsupported query parameters before requiring an `Idempotency-Key` or
decoding request bodies. This covers password policy updates, password changes,
user password resets, user unlocks, session revocation, API-token creation,
rotation and revocation, break-glass activation/deactivation, audit integrity
verification, compliance report creation, identity provider creation/testing,
OIDC binding creation/revocation, audit JSONL export creation and audit anchor
creation.

Query-supplied security, identity, credential, audit or compliance material now
receives `INVALID_QUERY_PARAMETER`, is not reflected in the response and does
not produce password/session/API-token/identity/audit/compliance mutations or
success audit entries. Valid mutation requests still require an idempotency key
and the existing human-principal administration authorization.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler changes because no-idempotency query-bearing security, identity and
  API-token mutations returned `IDEMPOTENCY_KEY_REQUIRED` instead of
  `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestSecurityControlPostEndpointsRejectUnsupportedQueryBeforeMutation|TestSecurityUserMutationsRejectUnsupportedQueryBeforeStateMutation|TestAPITokenCredentialMutationsRejectUnsupportedQueryBeforeMutation|TestIdentityProviderPostEndpointsRejectUnsupportedQueryBeforeMutation|TestOIDCBindingMutationsRejectUnsupportedQueryBeforeStateChange)$' -count=1 -v`
- Adjacent Dockerized Manager security, API-token, identity and OIDC binding subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestSecurity|TestAPIToken|TestHumanAPIToken|TestManagerAPIToken|TestManagerScopedAPIToken|TestOIDCBinding|TestIdentityProvider|TestAuditIntegrity|TestAuditCompliance|TestSessionList)' -count=1 -v`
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
  material hashes changed for the five reviewed Manager API files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-S005` Manager API source-test hardening only. It does not
prove production OIDC/browser authentication assurance, production audit-anchor
custody, production compliance acceptance, clean-target `HDNS-T0398`, external
acceptance, UAT, release, production or GA readiness.
