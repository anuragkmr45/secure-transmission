# ADR 0032: Human Identity Provisioning and HexShield IAM

Date: 2026-08-08

Status: Accepted for HexDNS V1 additive implementation; Keycloak provisioning remains explicitly gated pending live provider qualification.

## Context

HexDNS already stores human users, roles, local sessions, API tokens, identity providers, and durable OIDC issuer/subject bindings. Before this ADR the public user API exposed only reset-password and unlock operations under `/api/v1/security/users/{id}`. The console Users tab therefore showed only the authenticated actor, and the Roles tab was not backed by a Manager role catalog.

Local authentication remains the default. LDAP and OIDC authentication map an external identity to an existing active HexDNS user. HexDNS database roles remain authoritative; upstream provider groups, roles, and scopes are not grants.

HexShield human IAM integration needs an explicit contract boundary for issuer, subject, audience, claim shape, role lifecycle, and mapping ownership. Final HexShield human role names are not yet approved in this repository.

## Decision

Add a V1 IAM provisioning slice under the existing security namespace:

- `GET/POST /api/v1/security/users`
- `GET/PATCH /api/v1/security/users/{id}`
- `PUT /api/v1/security/users/{id}/roles`
- `POST /api/v1/security/users/{id}/enable`
- `POST /api/v1/security/users/{id}/disable`
- `GET /api/v1/security/roles`

Reads require `security:read`. Mutations require `security:write`, a human principal, and an `Idempotency-Key`. The API accepts only canonical HexDNS role names: `Platform Admin`, `DNS Admin`, `DNS Operator`, `Auditor`, and `App Owner`.

User responses are redacted. They never include password hashes, temporary passwords, provider administrative credentials, raw upstream errors, or tokens. Local create accepts a temporary password only as write-only input.

The database receives additive provisioning metadata: a user `version`, provisioning state/provider metadata, and a durable `iam_provisioning_operations` table for future provider consistency. Existing `oidc_identity_bindings` remain the issuer/subject linkage table.

## Guards

The Manager rejects:

- unknown roles and duplicate role values;
- role injection through non-canonical role strings;
- assigning `Platform Admin` unless the actor already has `Platform Admin`;
- self-escalation by granting oneself a new role;
- self-disable;
- disabling or de-admining the final active `Platform Admin`;
- machine-principal mutations.

Role replacement is a full-set operation. `expectedVersion` provides optimistic concurrency for profile and role updates.

## Consequences

The console can render a real user directory and role catalog in API mode. Existing local auth, LDAP/OIDC login, durable OIDC bindings, reset-password, unlock, API-token, workflow, Agent, and Docker lab behavior remain backward compatible.

Keycloak admin provisioning is not enabled by default. A future qualified adapter must require explicit provider configuration, service-account secret-file custody, realm/base URL, TLS CA, timeouts, and a logical-role mapping that does not make upstream roles authoritative.

