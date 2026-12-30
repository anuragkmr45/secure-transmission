---
title: Actor Authorization Field Contract
status: bounded-documentation-contract
scope: HexDNS Version 1 actor responses at baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Security Engineer and Technical Writer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-SAFE-003, FRD-AUTH-002, TRD-API-002, GA-CONTRACT-001]
related_adrs: [ADR-0029]
---

# Actor Authorization Field Contract

## Scope and classification

At its baseline review, this T0389 documentation contract recorded the executable contradiction and froze the target semantics for T0385. T0389 changed no authentication decision, session, API token, frontend gate, database row or DNS state. The later T0385 implementation candidate is recorded separately in `ACTOR_AUTHORIZATION_FIELD_IMPLEMENTATION.md`; this historical contract does not grant it acceptance. Product, release and GA remain **NO-GO / UNVERIFIED**.

## Baseline executable contradiction

Verified from the baseline code and contract identified in the front matter:

- Manager `auth.Actor` serializes `type`, `roles` and `scopes`. Human-session actors receive empty scopes; API-token actors receive the token's stored scopes.
- Manager authorization calls `rbac.HasAnyRolePermission(roles, scopes, permission)`. Roles grant capabilities and non-empty scopes narrow them; an empty scope list adds no restriction.
- OpenAPI describes required `type`/`roles`/`scopes` and does not claim an effective-permission projection.
- The frontend `Actor` expects `actorType`/`permissions`, and `can()` reads `permissions`. Release auth fixtures repeat that frontend-only shape. Therefore current frontend permission data is not a truthful projection of Manager runtime.

Evidence:

- `services/manager-api/internal/auth/auth.go`: `Actor`
- `services/manager-api/internal/api/server.go`: `authenticateRequest`, `actorFromUser`, `me`
- `services/manager-api/internal/rbac/rbac.go`: `HasAnyRolePermission`, `scopesAllow`
- `services/manager-api/openapi/openapi.yaml`: `Actor`
- `hexdns-console/src/lib/api/auth.tsx`: `Actor`, `AuthProvider`, `can`
- `docs/release/api-fixtures/auth-login.json`, `auth-me.json`

## Target actor response

The T0385 implementation target is one exact response with these meanings:

| Field | Meaning |
|---|---|
| `id` | Credential-specific actor identifier. |
| `type` | Canonical actor kind: `user`, `api_token`, `node`, or `system`. |
| `principalId` | Owning human/system principal where different from `id`. |
| `displayName` | Non-secret display label. |
| `roles` | Assigned Manager role names; authorization inputs, not browser-generated grants. |
| `scopes` | Credential restriction metadata. Empty for an unrestricted human session; non-empty API-token scopes may only reduce role grants. |
| `permissions` | Target effective grants computed by Manager as the intersection of role grants and token scopes. |

The frontend must use only `permissions` for fine-grained convenience visibility. Missing, null, non-array, non-string or otherwise malformed permission data fails closed; it must not be replaced with `*`, role guesses, mock data or unrestricted defaults in API mode. `type` replaces the unsupported `actorType` alias. Fixtures must change only with the runtime/frontend implementation so they never lead executable behavior.

Manager RBAC remains authoritative. Protected handlers continue evaluating authenticated roles and credential scopes and must never trust a client-returned or browser-modified `permissions` value. The projection prevents misleading UI, not authorization bypass.

## Required implementation and evidence

- T0385: Manager effective-permission projection, exact OpenAPI/runtime/login/me/frontend/fixture parity and fail-closed frontend parsing.
- T0388: missing/malformed/overbroad projection, role/scope intersection, session versus API-token and backend-forbidden security cases.
- T0386: independent API/browser QA, including exact response schemas and non-admin roles.
- T0387: stable regression promotion.
- T0473 remains separate for server-rendered/hydration and missing/unknown-role fail-closed behavior.

This historical T0389 artifact claims no T0385, T0386, T0387, T0388, UAT, production or GA pass.

## Recovery and rollback

T0389 changed documentation and static validation only. Reverting it cannot recover an activated system. A later code rollback must preserve Manager-authoritative denial and fail-closed frontend parsing; it must not restore `actorType`, infer unrestricted permissions from absent fields or treat token scopes as independent grants.
