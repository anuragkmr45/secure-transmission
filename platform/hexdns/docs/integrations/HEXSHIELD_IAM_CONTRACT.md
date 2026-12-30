# HexShield IAM Contract

Status: Proposed until HexShield approval.

HexDNS owns human user records, local role assignments, audit evidence, and DNS authorization decisions. HexShield may participate as an upstream identity or request system, but provider groups and roles are not HexDNS grants in V1.

## Identity Claims

Required identity linkage:

- `issuer`: exact configured OIDC issuer URL or approved HexShield issuer identifier.
- `subject`: immutable upstream subject for the human identity.
- `audience`: HexDNS Manager audience, currently `hexdns-manager` for OIDC access tokens.
- `authorized party`: console or approved calling client where applicable.

Optional claims are informational unless a later ADR promotes them:

- username or preferred username;
- email;
- display name;
- group, team, or organization metadata.

HexDNS binds OIDC users through `oidc_identity_bindings` using exact issuer and subject. Username or email matching must not create, select, or reassign a HexDNS user.

## Role Mapping

Accepted HexDNS roles:

- `Platform Admin`
- `DNS Admin`
- `DNS Operator`
- `Auditor`
- `App Owner`

Proposed HexShield mapping ownership:

- HexShield may request a lifecycle change for an existing human identity.
- HexDNS Manager validates the target HexDNS role names and remains the authorization source of truth.
- A HexShield role name is proposed metadata only until jointly approved and mapped to one of the canonical HexDNS roles.

## Lifecycle

Supported HexDNS V1 lifecycle operations:

- create local HexDNS user;
- list and inspect users;
- patch profile metadata;
- replace complete HexDNS role set;
- enable or disable users;
- reset local password and unlock local account through existing endpoints;
- bind or revoke OIDC issuer/subject through existing binding endpoints.

Disable revokes active Manager sessions where supported. Disabling or removing the final active `Platform Admin` is rejected.

## Redaction Boundary

HexDNS responses and evidence must not expose temporary passwords after input handling, password hashes, upstream admin credentials, raw provider errors, browser-held OAuth tokens, refresh tokens, access tokens, API-token secrets, or service-account secrets.

## Open Items

- Final HexShield human role names and mapping owners.
- Accepted HexShield issuer/audience values.
- Provider-side deprovisioning and session revocation evidence.
- Keycloak admin provisioning qualification and retry semantics.

