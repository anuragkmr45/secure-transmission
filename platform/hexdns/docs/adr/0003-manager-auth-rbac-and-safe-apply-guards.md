# ADR 0003: Manager Auth, RBAC, API Tokens, and Safe DNS Apply Guard

## Status

Accepted for Slice 5.

## Context

Slice 4 proved that Manager can mutate PowerDNS through an explicit provider apply path. Before approval workflow and rollback exist, the control plane must authenticate actors, authorize actions, and block direct DNS apply by default.

## Decision

- Implement local Manager authentication for the MVP foundation.
- Allow `POST /api/v1/auth/bootstrap` to create the first `Platform Admin` exactly once.
- Store local passwords as bcrypt hashes. Raw passwords are never stored.
- Implement bearer session tokens for login and hashed API tokens for automation. Raw API tokens are returned only once at creation.
- API tokens inherit the owner user's roles and may be restricted with permission scopes.
- Protect existing zone, record, DNS provider, and API token routes with RBAC middleware.
- Keep `/healthz`, `/readyz`, `/api/v1/version`, `/api/v1/auth/bootstrap`, and `/api/v1/auth/login` public.
- Add actor, request, source, user-agent, idempotency, result, and safe error metadata to audit events.
- Default `HEXDNS_ALLOW_DIRECT_DNS_APPLY=false`; direct provider apply returns conflict unless explicitly enabled.
- The lab Manager profile sets `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true` only for repeatable smoke proof.

## Role Matrix

- `Platform Admin`: wildcard access.
- `DNS Admin`: zones/records management, DNS plan/apply/export, requests, approvals, nodes, audit read, settings read.
- `DNS Operator`: zones read, records write, DNS plan/export, requests, nodes read. No direct DNS apply.
- `Auditor`: read-only DNS, audit, provider export, backups, security/settings read.
- `App Owner`: zones/records read and request read/write only.

## Consequences

- Existing control-plane APIs now require bearer auth unless explicitly public.
- Lab smoke must bootstrap/login/create a scoped API token before exercising Manager provider apply.
- Direct DNS apply remains available only for lab/dev proof and still requires `dns:apply`.
- Full approval workflow, risk scoring, rollback execution, and idempotency replay remain future work.

## Deferred

- LDAP/AD/OIDC integration.
- Final password/KDF policy.
- Session/token lifetime policy and failed-login lockout policy.
- Fine-grained ownership constraints for App Owner record changes.
- Complete change request and approval workflow.
