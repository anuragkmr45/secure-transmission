# Local password-reset principal-boundary plan

## Verified defect

At exact source `fea0f8a169a28445a1191176c3549d35cc933119`, `POST /api/v1/security/users/{id}/reset-password` is protected only by `security:write`. `requirePermission` deliberately permits a scoped API token to continue on its machine-principal path, and the reset route invokes `resetUserPassword` without the separate human-principal guard. The handler accepts a caller-selected password, replaces the target user's password hash, and the public login path can then issue a fresh user session for that target.

Authentication, owner-role RBAC, and API-token scope prove that the machine credential is authorized for `security:write`; they do not prove a human password-reset ceremony. The current route therefore lets a machine credential cross the human-only boundary by resetting a local account and authenticating as that account. This also provides a path around the bounded human-only credential and OIDC-binding administration controls.

## Bounded correction

`HDNS-B0038` will:

- retain authentication and `security:write` denial precedence;
- retain the existing human action-freshness check;
- require a user principal after authentication, RBAC, and freshness but before target lookup, body decoding, password hashing, or store mutation;
- return generic non-cacheable `403 FORBIDDEN` and one redacted `authz.human_principal_required` audit event for an otherwise authorized API token;
- leave the target password hash, password-change time, login behavior, and audit history unchanged apart from the denial event; and
- preserve deliberate reset by a fresh authorized human session.

The slice does not change password-policy administration, user unlock, session revocation, identity-provider configuration, break-glass, API-token scope semantics, BFF cookie/server-token custody, OAuth tokens, Agent behavior, certificate lifecycle, desired state, database schema, provider state, or DNS serving state. Existing-session invalidation after a human password reset is not claimed by this correction and remains a separate policy decision.

## Fail-first and acceptance plan

Focused expected-red coverage will create a `security:write` API token owned by a Platform Admin, reset another local user's password, and prove the chosen replacement password currently obtains a fresh `user` session as the target. Corrected coverage will require machine denial before reset effects, prove the original password still authenticates and the attempted replacement does not, inspect the generic response and redacted audit, and retain authentication/RBAC precedence plus stale-human `428` behavior. A fresh authorized human must still reset deliberately, after which the new password must authenticate only as the exact target.

Independent Dockerized QA will repeat the machine-deny/human-reset/login lifecycle against fresh PostgreSQL after all migrations. Acceptance also requires the complete Manager suite and vet, strict OpenAPI/fixture checks, exact frontend/BFF aggregate, complete security, stable DNS/workflow regression, sanitized retained evidence, unchanged-source binding, exact cleanup, documentation/tracker/traceability validation, and senior review. Until those pass, `HDNS-B0038` is In Progress, `HDNS-B0008` remains In Progress, and product, release, production, and GA remain **NO-GO / UNVERIFIED**.

## Recovery boundary

If password administration is interrupted, use a newly authenticated authorized human session or the documented audited local recovery procedure. If an unauthorized reset is suspected, deliberately set a new password through that human path and separately revoke affected sessions and credentials under review. Do not restore machine password reset, broaden scopes, disable RBAC or action freshness, classify an API token as a human, expose password values or hashes, restore browser bearer custody, or modify Agent, certificate, desired-state, database-schema, provider, or DNS serving state.
