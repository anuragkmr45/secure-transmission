# OIDC identity-binding administration implementation

## Accepted bounded outcome

`HDNS-B0037` closes the OIDC identity-binding administration portion of the high-risk machine-principal policy. After normal authentication and `security:write` authorization, binding create and revoke require a fresh human user principal. An otherwise authorized API token receives generic non-cacheable `403 FORBIDDEN`, one redacted `authz.human_principal_required` audit event, and no binding-handler execution.

Metadata-only binding inventory remains available to an explicitly `security:read`-scoped API token. This slice adds no migration, browser credential, OAuth-token exposure, Agent behavior, certificate lifecycle, desired-state mutation, provider-token change, or DNS serving change. It does not accept the separate provider-subject verification, linking, or recovery ceremony.

## Implementation evidence

- Commit `4f6ddd1df8bdedf80086b7313307e745d18333fc` composes `requireHumanPrincipal` after authentication, RBAC, and human action freshness and before create/revoke handlers in `services/manager-api/internal/api/server.go`.
- `services/manager-api/internal/api/oidc_binding_api_test.go` covers machine create/revoke, authentication/RBAC precedence, stale-human denial, unchanged binding state and provider-authentication effect, metadata-only machine inventory, and redacted denial audit.
- `services/manager-api/openapi/openapi.yaml` records human-principal, freshness, and `428` behavior without claiming an accepted subject-verification ceremony.
- Commit `247e0acd66e0baad8df5332c11dfff643ca58e0a` adds and pins the isolated `make lab-oidc-binding-administration-qa` fresh-PostgreSQL harness and sanitized client.

## Fail-first and corrected tests

The expected-red route matrix was 0/2. Machine create returned `201`, persisted a binding, and changed provider authentication from denied to authorized as the selected local user. Machine revoke returned `200`, revoked the active binding, and changed provider authentication from authorized to denied. Authentication/RBAC precedence remained 2/2. Corrected focused coverage includes machine, precedence, stale-human, and authorized-human lifecycle/validation cases; the complete Manager suite and Manager vet pass.

Fresh-PostgreSQL run `b0037-247e0acd-1784354817-50273` applied all 41 migrations and proved machine create `403` with zero bindings, fresh-human create `201`, metadata-only machine reads, machine revoke `403` with the binding still active, fresh-human revoke `200`, final state `1|1|2|2`, zero sensitive output, unchanged source, and exact cleanup. Retained evidence SHA-256 is `eb82f93b1c0633753d14e93a1e17dff2c17944d95b928dcfc7e9dc36e3e32ca1`.

Exact aggregate `t0395-247e0acd-50516` at fingerprint `0a6be5817bd89103c56d120eebbf960583dc81f9a90071d448f9ee78bbe51c39` passes all 41 migrations, PostgreSQL BFF 16/16, BFF/session/OIDC 101/101, client/error 16/16, CSP/SSR 6/6, build, zero-error lint, scans, and browser/API/mock 144/144 with zero skipped, flaky, or unexpected outcomes. Retained SHA-256 is `bfe631f1a3434824fbb74e7ee3fa4a6d1149158fda1df2de2d50ba7e400ce146`.

Pinned Keycloak run `b0008-live-oidc-247e0acd-51389` proves a human-created durable binding authorizes the exact Manager actor over validated mTLS, authentication assurance and action step-up remain enforced, provider refresh/logout completes, the encrypted PostgreSQL session row is removed, and the browser has zero bearer headers or Web Storage entries while holding only a short-lived `__Host-hexdns_session` Secure/HttpOnly/SameSite=Strict cookie. Retained SHA-256 is `35132f5d7b93ecc4d74b0b09a15393fede71a2d220609bcb3d65a537ca87740b`.

Complete security passes. Stable regression passes Manager/Agent, 18 fixtures, PowerDNS/Unbound/dnsdist, governed workflow, secure Agent, service health, two-site HA, and scheduler `t0370-247e0acd-1784356479-58004` at 61/61 across 41 migrations. Scheduler evidence SHA-256 is `5939461925a2f439ec138d05698645a5f10031cb27af36c42e4cd640afd912dd`; exact cleanup passes.

The first complete regression run passed through HA and then stopped because Docker had evicted the source-bound frontend Manager and quality fixture image IDs. The supported exact-source rebuild correctly failed closed until the separately pinned Bun and Playwright digests were explicitly restored. Rebuilding the same fingerprint and rerunning the unchanged suite passed. No source, assertion, approval, or security policy was weakened.

## Scope and recovery

This does not accept machine use of identity-provider configuration, break-glass, workflow decision/execution, restore, DNS apply, topology, TSIG, or deployment mutations. Provider-subject verification/linking/recovery, provider MFA ceremony, trusted time, production OIDC secret and certificate lifecycle, database/proxy/identity HA and key rotation, independent broad UAT, clean-target `HDNS-T0398`, release, production, and GA remain open. `HDNS-B0008` therefore remains In Progress and the product remains **NO-GO / UNVERIFIED**.

If binding administration is interrupted, keep OIDC disabled where necessary and use a newly authenticated authorized local human session or the documented audited local recovery and reviewed offline binding-repair procedure. Do not restore machine identity-link administration, fall back to username matching, reassign immutable history, broaden scopes, disable RBAC or action freshness, expose provider tokens, restore browser bearer custody, or modify Agent, certificate, desired-state, database schema, provider, or DNS serving state.
