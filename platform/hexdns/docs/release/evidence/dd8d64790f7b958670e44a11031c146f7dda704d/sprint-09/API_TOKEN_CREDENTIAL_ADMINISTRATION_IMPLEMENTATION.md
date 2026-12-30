# API-token credential administration implementation

## Accepted bounded outcome

`HDNS-B0036` closes the credential-administration portion of the high-risk machine-principal policy. After normal authentication and `security:write` authorization, API-token create, rotate, POST revoke, and DELETE revoke require a human user principal. Human callers remain subject to the existing action-freshness policy. An otherwise authorized API token receives generic non-cacheable `403 FORBIDDEN`, one redacted `authz.human_principal_required` audit event, and no credential-handler execution.

Read-only prefix inventory remains available to an explicitly `security:read`-scoped API token. This slice adds no migration, browser credential, OAuth-token exposure, Agent behavior, certificate lifecycle, desired-state mutation, provider write, or DNS serving change.

## Implementation evidence

- Commit `216babc7149f14c836a1a5eefd28969b0215ee47` composes `requireHumanPrincipal` after authentication/RBAC and before all four credential handlers in `services/manager-api/internal/api/server.go`.
- `services/manager-api/internal/api/security_test.go` covers create, rotate, POST revoke, DELETE revoke, authentication/RBAC precedence, unchanged credential state and usability, prefix-only inventory, and redacted denial audit.
- `services/manager-api/openapi/openapi.yaml` describes the human-principal and fresh-authentication requirement without claiming complete machine-route policy.
- Commits `3e0dbce` and `69107c8` add and pin the isolated `make lab-api-token-credential-policy-qa` fresh-PostgreSQL harness and sanitized evidence client.

## Fail-first and corrected tests

The expected-red focused matrix was 0/4. Create already returned `403` but produced no policy-denial audit; rotate and both revoke forms returned `200`; rotation returned a raw replacement field; and the target changed or became unusable. Corrected focused route and precedence coverage is 6/6, the complete Manager suite and Manager/Agent vet pass, strict OpenAPI/version/Compose contracts pass, and API fixtures are 18/18.

Fresh-PostgreSQL runtime run `b0036-69107c81-1784350610-24006` applied all 41 migrations and proved four machine denials, three unchanged usable target credentials, machine prefix-only inventory, deliberate human rotation and both human revocation forms, `4` retained tokens, `2` revoked tokens, `4` redacted machine-denial audits, `7` successful human-administration audits, zero sensitive output, and exact cleanup. Retained evidence SHA-256 is `085f287d0009c8055b1dce9850273a01f5e3e02df1d0862e4d57f7bca9ef1aed`.

Exact aggregate `t0395-69107c81-24255` at fingerprint `d0ba8bb4bd0c1f25d4711a4a5748da67413a197d7597a4ef1f0d54d92a7423da` passes all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, build, zero-error lint, scans, and browser/API/mock 144/144. Retained SHA-256 is `b0fb74471e4bb8e6b8d917feda647e9fb17944906a98e3f6b37632cb807663e1`.

Complete security passes. Stable regression passes Manager/Agent, 18 fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure Agent, service health, two-site HA, and scheduler `t0370-69107c81-1784351449-29615` at 61/61 across 41 migrations. Scheduler evidence SHA-256 is `6b21461d652fe0057136144b0dfe3c751b26337b73692a82cbfdda9b24236243`; exact cleanup passes.

## Scope and recovery

This does not accept machine use of identity-provider, break-glass, workflow decision/execution, restore, DNS apply, topology, TSIG, or deployment mutations. Provider MFA ceremony, trusted time, production OIDC secret and certificate lifecycle, database/proxy/identity HA and key rotation, independent broad UAT, clean-target `HDNS-T0398`, release, production, and GA remain open. `HDNS-B0008` therefore remains In Progress and the product remains **NO-GO / UNVERIFIED**.

If credential administration is interrupted, use a newly authenticated authorized human session or the documented local recovery procedure. Do not restore machine-to-machine credential administration, broaden scopes, disable RBAC or action freshness, expose raw values, restore browser bearer custody, or modify Agent, certificate, desired-state, database schema, provider, or DNS serving state.
