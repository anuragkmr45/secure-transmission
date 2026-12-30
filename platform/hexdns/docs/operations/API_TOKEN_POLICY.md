# API Token Policy

API tokens are stored hashed and shown by prefix only. Raw token values are returned only on create and rotate responses.

Slice 18 adds:

- default token TTL
- maximum token TTL validation
- rotation endpoint
- revocation endpoint
- last-used tracking from existing auth flow
- prefix-only token report

## APIs

- `POST /api/v1/auth/api-tokens`
- `GET /api/v1/auth/api-tokens`
- `POST /api/v1/auth/api-tokens/{id}/rotate`
- `POST /api/v1/auth/api-tokens/{id}/revoke`
- `DELETE /api/v1/auth/api-tokens/{id}`
- `GET /api/v1/security/api-token-report`

Known limitation: full idempotency replay response retention and token inactivity auto-revocation are future work.

## Human credential administration plan

Current code rejects API-token creation by an API-token actor, but a credential with `security:write` can still reach the rotate and revoke handlers. `HDNS-B0036` tracks the bounded correction: create, rotate, revoke, and delete of API-token credentials must require a freshly authenticated human user after normal authentication and RBAC. Denied machine-principal rotation must generate or expose no replacement raw token, and denied operations must leave the target credential unchanged.

The current B0036 implementation candidate composes this human-principal guard after authentication and RBAC but before every credential handler. Focused route and precedence tests plus the complete Manager suite pass. This is not acceptance evidence until exact aggregate, runtime QA, security, regression, governance, and cleanup gates pass. Read-only prefix-only inventory and unrelated explicitly scoped machine operations remain outside this bounded guard. Current audit/compliance evidence generation, ops acceptance run, generic DNS administration, DNSSEC/secure-DNS administration, backup/support artifact administration, restore, TSIG, break-glass, identity-provider create/test, password-policy/session administration, direct DNS apply, public workflow mutation, topology configuration/deployment mutation, and node administration guards are recorded separately. Topology observed-state recording and replication check ingestion now use the dedicated `topology:observe` scope. Agent node-auth uses separate node credentials and mTLS identity; enrolled node bearer credentials now receive a bounded Manager-enforced expiry via `HEXDNS_NODE_CREDENTIAL_TTL_HOURS`, can rotate through a bearer-authenticated route with bounded `HEXDNS_NODE_CREDENTIAL_ROTATION_OVERLAP_MINUTES`, and are automatically rotated by the Agent when state-owned expiry metadata enters the configured rotation window. Unrelated explicitly scoped automation remains outside this bounded guard unless separately accepted.

## Human credential administration acceptance

Commit `216babc7149f14c836a1a5eefd28969b0215ee47` is accepted for this bounded policy. API-token create, rotate, POST revoke, and DELETE revoke now require a freshly authenticated human after authentication and RBAC. An otherwise authorized API token receives generic non-cacheable `403`, one redacted denial audit, no replacement value, and no target mutation. Explicitly scoped prefix-only inventory remains available.

Fresh-PostgreSQL run `b0036-69107c81-1784350610-24006`, exact aggregate `t0395-69107c81-24255`, complete security, and scheduler regression `t0370-69107c81-1784351449-29615` pass with exact cleanup. Detailed evidence is in `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/API_TOKEN_CREDENTIAL_ADMINISTRATION_IMPLEMENTATION.md`. Topology observed-state recording and replication check ingestion are separately scoped to `topology:observe`, with `topology:write` alone denied before evidence/status storage. Agent node-auth bearer credentials are separately bounded by `HEXDNS_NODE_CREDENTIAL_TTL_HOURS` and bearer-authenticated rotation overlap; production mTLS/reconnect and broader unrelated scoped automation policy remain open. `HDNS-B0008` remains In Progress.
