# HexShield Control Plane API Contracts

Status: AS_BUILT_QA_REFERENCE
Last reconciled: 2026-12-23 (DNS, dashboard and evidence scope)
Primary implementation: `services/api/server.js`
Machine-readable contract: `schemas/hexshield-control-plane.openapi.json`

This document is the current human-QA API contract reference for HexShield. The OpenAPI file is the machine-readable public boundary; use this document for request/response walkthroughs, side effects, failure handling, and operator evidence.

## Contract Source Map

| Domain | Main implementation files | Contract evidence |
| --- | --- | --- |
| API routing, security headers, JSON limits, dashboard | `services/api/server.js` | `test/control-plane.test.js`, `test/api-probe-security.test.js`, `test/cp4-auth.test.js`, `test/cp4-runtime-policy.test.js` |
| Applications | `internal/control-plane/application-registry.js`, `internal/control-plane/api-contract.js` | `test/control-plane.test.js`, `test/worker-control-plane.test.js` |
| Manual application DNS | `internal/control-plane/application-dns.js`, `internal/control-plane/api-contract.js` | `test/control-plane.test.js`, `scripts/cp3/manual-dns-smoke.mjs` |
| Certificates | `internal/control-plane/certificates.js`, `internal/control-plane/pki-issuer.js`, `internal/control-plane/api-contract.js` | `test/control-plane.test.js`, `test/cp2-pki.test.js`, `test/cp5-certificate-lifecycle.test.js` |
| Activation and probe evidence | `internal/control-plane/activation.js`, `services/probe/auth.js`, `services/probe/server.js` | `test/api-probe-security.test.js`, `test/control-plane.test.js` |
| BFF sessions and OIDC | `internal/identity/bff-session.js`, `internal/identity/oidc-flow.js`, `internal/identity/oidc-config.js` | `test/cp4-auth.test.js`, `test/oidc-flow.test.js` |
| Policy runtime and audit | `internal/policy/opa-bundle.js`, `internal/policy/persistence.js` | `test/cp4-policy.test.js`, `test/cp4-runtime-policy.test.js` |
| Operations and metrics | `services/api/server.js`, `internal/control-plane/worker.js` | `test/control-plane.test.js`, `test/cp6-observability.test.js` |
| HexDNS adapter contracts | `internal/integrations/hexdns/`, `internal/dns/hexdns/` | `docs/integrations/hexdns/`, `test/hexdns.test.js`, `test/hexdns-live-gate.test.js` |

## Managed application DNS

The [API handler](../../services/api/server.js) also implements
`POST /api/v1/applications/{id}/dns/hexdns-application-records`.
It is outside the current [OpenAPI operation list](../../schemas/hexshield-control-plane.openapi.json).
Clients generated from that schema cannot assume this method is available.

The [application DNS service](../../internal/control-plane/application-dns.js)
requires an idempotency key, checks authorization and applicable approvals,
and rejects stale supplied generations. An unavailable integration returns
`503`. For an accepted request, `202` means pending work. Check observation
and activation separately. See the [Manager contract](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
for ownership and removal semantics. Do not replace this operation with a
generic DNS management call.

## Global Behavior

Base URL in Docker development profile:

```text
http://127.0.0.1:18080
```

All JSON request bodies must use:

```text
Content-Type: application/json
```

JSON media type failures return:

```json
{ "error": "content-type must be application/json" }
```

Route body limits:

| Route group | Limit |
| --- | ---: |
| Auth | 16 KiB |
| Application registration | 32 KiB |
| Certificate request | 16 KiB |
| Manual DNS | 16 KiB |
| Probe ingestion | 128 KiB |

Every response includes security headers from `services/api/server.js`, including `cache-control: no-store`, `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, and HSTS.

When `HEXSHIELD_AUTH_REQUIRED=true`, all non-public routes require a valid BFF session. Unsafe methods also require `x-csrf-token` matching the CSRF cookie. Default Docker development compose currently disables API auth with explicit lab opt-out.

Mutating application, certificate, and manual DNS requests require an
`Idempotency-Key`. Reusing the key with the same normalized request returns the
original response without another state transition. Reusing it with a changed
request returns `409` with `code: "idempotency_key_conflict"`.

Authenticated sessions may carry an authorization context with application IDs,
application domains, environments, sites, and allowed approver subjects. Public
session responses expose this only as `access_scope`. Application, certificate,
activation, and manual-DNS reads are filtered or denied outside the session
scope. Production-like mutations require a distinct approval context bound to
the requested action, resource, generation, content digest, and expiry.

Known request errors include a stable `code` alongside the backward-compatible
human-readable `error` string. Frontend code should branch on `code`, not on
message text.

## Public Health And Configuration

### `GET /healthz`

Purpose: process liveness.

Success:

```json
{ "ok": true }
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | API process is alive |

### `GET /readyz`

Purpose: process and PostgreSQL readiness.

Success:

```json
{ "ok": true }
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Database query succeeded |
| 500 | Readiness query failed |

### `GET /api/v1/auth/config`

Purpose: expose safe auth/probe configuration state.

Success:

```json
{
  "auth": {
    "mode": "disabled",
    "auth_required": false,
    "csrf_required": false,
    "cookie_secure": true,
    "oidc_configured": false,
    "lab_opt_out": true
  },
  "probe_ingestion_configured": true
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Config returned |

## Auth And Session API

### `GET /api/v1/auth/oidc/login`

Mode: only available when `HEXSHIELD_AUTH_MODE=oidc`.

Purpose: start Authorization Code with PKCE.

Success:

```json
{
  "ok": true,
  "authorization_url": "https://sso.example.test/realms/hexshield/protocol/openid-connect/auth?...",
  "state_ref": "memory:<sha256-reference>",
  "code_challenge_method": "S256"
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Login request created |
| 404 | Auth mode is not `oidc` |

### `GET /api/v1/auth/callback?code={code}&state={state}`

Mode: only available when `HEXSHIELD_AUTH_MODE=oidc`.

Purpose: complete OIDC callback, verify ID token, and create BFF session cookies.

Success:

```json
{
  "session": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "user_id": "operator@example.test",
    "oidc_subject": "keycloak:operator",
    "roles": ["operator"],
    "mfa_level": "mfa",
    "device_id": "device-001",
    "device_managed": true,
    "device_revoked": false,
    "access_scope": {
      "applications": [],
      "application_domains": ["app.hexshield.test"],
      "environments": ["prod"],
      "sites": ["dc1"],
      "approval_subjects": ["security-approver@example.test"]
    },
    "state": "ACTIVE",
    "created_at": "2026-07-24T00:00:00.000Z",
    "expires_at": "2026-07-24T01:00:00.000Z",
    "step_up_expires_at": null
  },
  "csrf_token": "uuid-value",
  "oidc": {
    "issuer": "https://sso.example.test/realms/hexshield",
    "subject": "keycloak:operator",
    "audience": ["hexshield"],
    "key_id": "realm-key-v1",
    "expires_at": "2026-07-24T01:00:00.000Z"
  },
  "contains_local_keycloak_runtime_evidence": false,
  "contains_live_keycloak_evidence": false,
  "contains_production_keycloak_evidence": false
}
```

Response headers set `__Host-hexshield-bff` and `__Host-hexshield-csrf` cookies. The API does not return ID tokens, access tokens, refresh tokens, client secrets, Authorization headers, or private keys.

Status codes:

| Status | Meaning |
| --- | --- |
| 201 | Session created |
| 400 | Missing code/state, invalid or replayed state |
| 401 | Token exchange, JWKS, signature, issuer, audience, nonce, or expiry validation failed |
| 403 | OIDC claims cannot create an allowed session input |
| 404 | Auth mode is not `oidc` |

### `POST /api/v1/auth/oidc/backchannel-logout`

Mode: only available when `HEXSHIELD_AUTH_MODE=oidc`.

Purpose: receive a signed OIDC back-channel logout token from the configured identity provider and revoke matching BFF sessions by OIDC session or subject.

Request:

```json
{
  "logout_token": "signed-logout-token"
}
```

Success:

```json
{
  "ok": true,
  "revoked_sessions": 2
}
```

The API verifies issuer, audience, signature, expiry, event claim, subject or session identifier, and replay/idempotency behavior before revoking sessions. Audit and error responses do not expose raw logout tokens, cookies, Authorization headers, or matching identity values.

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Logout token accepted or exact replay returned |
| 400 | Missing, malformed, replay-conflicting, or unverifiable logout token |
| 401 | Token signature, issuer, audience, expiry, or event validation failed |
| 404 | Auth mode is not `oidc` |
| 503 | Required audit persistence failed closed |

### `POST /api/v1/auth/fixture-login`

Mode: only available when `HEXSHIELD_AUTH_MODE=fixture`,
`HEXSHIELD_AUTH_FIXTURE_LAB=true`,
`HEXSHIELD_DEPLOYMENT_PROFILE` is an explicit local lab profile, and
`HEXSHIELD_API_BIND_HOST` is loopback.

Purpose: create a local test BFF session for automated QA and local manual QA.

Request:

```json
{
  "user_id": "operator@example.test",
  "oidc_subject": "keycloak:operator",
  "roles": ["operator"],
  "mfa_level": "mfa",
  "ttl_seconds": 3600,
  "step_up_expires_at": null,
  "device_id": "device-001",
  "device_managed": true,
  "device_revoked": false,
  "authorization_context": {
    "applications": [],
    "application_domains": ["app.hexshield.test"],
    "environments": ["prod"],
    "sites": ["dc1"],
    "approval_subjects": ["security-approver@example.test"]
  }
}
```

Required fields: `user_id`, `oidc_subject`.

Defaults: `roles=["operator"]`, `mfa_level="none"`, `ttl_seconds=3600`, `device_managed=false`, `device_revoked=false`.

Success:

```json
{
  "session": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "user_id": "operator@example.test",
    "oidc_subject": "keycloak:operator",
    "roles": ["operator"],
    "mfa_level": "mfa",
    "device_id": "device-001",
    "device_managed": true,
    "device_revoked": false,
    "access_scope": {
      "applications": [],
      "application_domains": ["app.hexshield.test"],
      "environments": ["prod"],
      "sites": ["dc1"],
      "approval_subjects": ["security-approver@example.test"]
    },
    "state": "ACTIVE",
    "created_at": "2026-07-24T00:00:00.000Z",
    "expires_at": "2026-07-24T01:00:00.000Z",
    "step_up_expires_at": null
  },
  "csrf_token": "uuid-value"
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 201 | Session created |
| 400 | Missing identity fields or unsupported MFA level |
| 404 | Auth mode is not `fixture` |

### `POST /api/v1/auth/local-login`

Mode: only available when `HEXSHIELD_AUTH_MODE=local` and a local admin user has been bootstrapped from `HEXSHIELD_LOCAL_ADMIN_EMAIL` plus `HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE`.

Purpose: authenticate a local admin/operator credential and create a server-side BFF session.

Request:

```json
{
  "username": "admin@example.test",
  "password": "operator-supplied-password"
}
```

Success:

```json
{
  "session": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "user_id": "admin@example.test",
    "roles": ["admin"],
    "state": "ACTIVE"
  },
  "csrf_token": "uuid-value",
  "user": {
    "id": "11111111-1111-4111-8111-111111111111",
    "username": "admin@example.test",
    "email": "admin@example.test",
    "display_name": "HexShield Admin",
    "roles": ["admin"]
  }
}
```

The response, audit records, and error paths must not expose the submitted password or stored password hash.

Status codes:

| Status | Meaning |
| --- | --- |
| 201 | Session created |
| 400 | Missing or malformed credentials |
| 401 | Credentials rejected |
| 403 | Session creation denied by account/device/workload state |
| 404 | Auth mode is not `local` |
| 503 | Required session or audit persistence failed closed |

### `GET /api/v1/auth/session`

Purpose: return current public BFF session.

Success:

```json
{
  "session": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "user_id": "operator@example.test",
    "oidc_subject": "keycloak:operator",
    "roles": ["operator"],
    "mfa_level": "mfa",
    "device_id": "device-001",
    "device_managed": true,
    "device_revoked": false,
    "access_scope": {
      "applications": [],
      "application_domains": ["app.hexshield.test"],
      "environments": ["prod"],
      "sites": ["dc1"],
      "approval_subjects": ["security-approver@example.test"]
    },
    "state": "ACTIVE",
    "created_at": "2026-07-24T00:00:00.000Z",
    "expires_at": "2026-07-24T01:00:00.000Z",
    "step_up_expires_at": null
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Session active |
| 401 | Session missing, not found, expired, or revoked |

### `POST /api/v1/auth/logout`

Auth: requires BFF session and CSRF token.

Purpose: revoke current session and clear cookies.

Success:

```json
{ "ok": true }
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Logout completed |
| 401 | Session missing or inactive |
| 403 | CSRF validation failed |

## Applications API

### `GET /api/v1/applications?limit={limit}&cursor={cursor}`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`.

Purpose: list registered applications in newest-first order.

Query:

| Name | Type | Default | Rules |
| --- | --- | --- | --- |
| `limit` | integer | 100 | 1 through 200 |
| `cursor` | string | null | Opaque base64url cursor from previous page |

Success:

```json
{
  "applications": [
    {
      "id": "01234567-89ab-4def-8123-456789abcdef",
      "domain": "app.hexshield.test",
      "environment": "dev",
      "site": "lab",
      "gateway_cluster": "gateway-a",
      "backend_identity": "backend.hexshield.test",
      "backend_url": "https://backend.hexshield.test:9443",
      "status": "VALIDATED",
      "current_generation": 1,
      "last_probe_at": null,
      "last_probe_status": null,
      "last_probe_summary": null,
      "created_at": "2026-07-24T00:00:00.000Z",
      "updated_at": "2026-07-24T00:00:00.000Z"
    }
  ],
  "pagination": {
    "limit": 100,
    "has_more": false,
    "next_cursor": null
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | List returned |
| 400 | Invalid `limit` or malformed cursor |
| 401 | Auth required and session missing |
| 403 | Runtime policy denied |

### `POST /api/v1/applications`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Headers:

| Name | Required | Purpose |
| --- | --- | --- |
| `Idempotency-Key` | yes | Required duplicate-submission guard |
| `X-Correlation-Id` | no | Optional caller correlation id |

Request:

```json
{
  "domain": "app.hexshield.test",
  "environment": "dev",
  "site": "lab",
  "gateway_cluster": "gateway-a",
  "backend_identity": "backend.hexshield.test",
  "backend_url": "https://backend.hexshield.test:9443",
  "approval": {
    "approved_by": "security-approver@example.test",
    "approved_at": "2026-07-24T00:00:00.000Z",
    "expires_at": "2026-07-24T01:00:00.000Z",
    "action": "applications.register",
    "resource": "application:app.hexshield.test:generation:1",
    "generation": 1,
    "content_digest": "64-hex-character-digest"
  }
}
```

Validation:

| Field | Rule |
| --- | --- |
| `domain` | Required DNS name |
| `environment` | Required non-empty string |
| `site` | Required non-empty string |
| `gateway_cluster` | Required non-empty string |
| `backend_identity` | Required DNS name for HTTPS/mTLS backends; optional for `HTTP_LEGACY`, where the backend host/IP is used when omitted |
| `backend_url` | Required absolute HTTP or HTTPS URL; HTTP requires explicit `backend_transport_mode: "HTTP_LEGACY"`; HTTPS/mTLS backends must use an approved TLS port and match `backend_identity`; no credentials, query string, fragment, or non-root path |
| `backend_transport_mode` | `HTTP_LEGACY`, `HTTPS`, or `MTLS`; HTTP legacy must be explicit |
| `approval` | Required for production-like environments; approver must be distinct from requester and scoped for the application/site |

Success:

```json
{
  "application": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "domain": "app.hexshield.test",
    "environment": "dev",
    "site": "lab",
    "gateway_cluster": "gateway-a",
    "backend_identity": "backend.hexshield.test",
    "backend_url": "https://backend.hexshield.test:9443",
    "status": "VALIDATED",
    "current_generation": 1,
    "last_probe_at": null,
    "last_probe_status": null,
    "last_probe_summary": null,
    "created_at": "2026-07-24T00:00:00.000Z",
    "updated_at": "2026-07-24T00:00:00.000Z"
  },
  "correlation_id": "uuid-or-caller-value"
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 201 | Application registered |
| 400 | Validation failed or missing `Idempotency-Key` |
| 409 | Duplicate domain or idempotency key used with different request |

### `GET /api/v1/applications/{id}`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`.

Success:

```json
{
  "application": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "domain": "app.hexshield.test",
    "environment": "dev",
    "site": "lab",
    "gateway_cluster": "gateway-a",
    "backend_identity": "backend.hexshield.test",
    "backend_url": "https://backend.hexshield.test:9443",
    "status": "VALIDATED",
    "current_generation": 1,
    "last_probe_at": null,
    "last_probe_status": null,
    "last_probe_summary": null,
    "created_at": "2026-07-24T00:00:00.000Z",
    "updated_at": "2026-07-24T00:00:00.000Z"
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Application found |
| 404 | Application not found |

### `PATCH /api/v1/applications/{id}`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Purpose: update application backend/routing fields and queue gateway reconciliation. The application hostname is immutable; create a new application for a different public hostname.

Request:

```json
{
  "name": "HexDNS",
  "environment": "lab",
  "site": "lab",
  "gateway_cluster": "gateway-a",
  "backend_url": "http://172.22.128.114:5174",
  "backend_transport_mode": "HTTP_LEGACY",
  "health_check_path": "/"
}
```

Response: `200` with the updated `application`, queued reconciliation topic, generation, and correlation id. Validation still requires explicit `HTTP_LEGACY` for HTTP backends; HTTPS/mTLS backends keep TLS identity validation.

### `DELETE /api/v1/applications/{id}`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Purpose: mark an application deleted and queue reconciliation so gateway state can remove the route without affecting unrelated applications.

Response: `202` with the deleted `application`, queued reconciliation topic, generation, and correlation id.

### `POST /api/v1/applications/{id}/enable`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Purpose: re-enable a disabled application and queue the normal application reconciliation workflow.

Response: `202` with the enabled `application`, queued reconciliation topic, generation, and correlation id.

### `POST /api/v1/applications/{id}/disable`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Purpose: disable an application and queue gateway reconciliation.

Response: `202` with the disabled `application`, queued reconciliation topic, generation, and correlation id.

### `POST /api/v1/applications/{id}/reconcile`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Purpose: enqueue a retry/reconciliation event for the current application generation without changing application configuration.

Response: `202` with the current `application`, queued reconciliation topic, generation, and correlation id.

## Certificate API

### `POST /api/v1/applications/{id}/certificates`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Headers:

| Name | Required | Purpose |
| --- | --- | --- |
| `Idempotency-Key` | yes | Required duplicate-submission guard |
| `X-Correlation-Id` | no | Optional caller correlation id |

Request:

```json
{
  "profile_id": "gateway-server",
  "identity_id": "app.hexshield.test",
  "approval": {
    "approved_by": "security-approver@example.test",
    "approved_at": "2026-07-24T00:00:00.000Z",
    "expires_at": "2026-07-24T01:00:00.000Z",
    "action": "certificates.request",
    "resource": "application:01234567-89ab-4def-8123-456789abcdef:generation:1",
    "generation": 1,
    "content_digest": "64-hex-character-digest"
  }
}
```

Defaults: `profile_id="gateway-server"`, `identity_id=<application.domain>`.

Validation:

| Field | Rule |
| --- | --- |
| `profile_id` | Must be `gateway-server` |
| `identity_id` | Must be a DNS name equal to application domain |
| `approval` | Required for production-like application environments; approver must be distinct from requester and scoped for the application/site |

Success:

```json
{
  "certificate_request": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "application_id": "01234567-89ab-4def-8123-456789abcdef",
    "application_generation": 1,
    "profile_id": "gateway-server",
    "identity_type": "dns",
    "identity_id": "app.hexshield.test",
    "subject": "app.hexshield.test",
    "sans": ["app.hexshield.test"],
    "status": "REQUESTED",
    "failure_code": null,
    "failure_reason": null,
    "correlation_id": "uuid-or-caller-value",
    "created_at": "2026-07-24T00:00:00.000Z",
    "updated_at": "2026-07-24T00:00:00.000Z"
  },
  "correlation_id": "uuid-or-caller-value"
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 202 | Certificate request accepted |
| 400 | Missing idempotency key, unsupported profile, invalid DNS identity, identity mismatch |
| 404 | Application not found |
| 409 | Idempotency key used with different request |

### `GET /api/v1/certificates`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`.

Purpose: list certificate request and issued-version center state.

Success:

```json
{
  "certificates": [
    {
      "request_id": "01234567-89ab-4def-8123-456789abcdef",
      "certificate_id": "01234567-89ab-4def-8123-456789abcdef",
      "application_id": "01234567-89ab-4def-8123-456789abcdef",
      "application_domain": "app.hexshield.test",
      "profile": "gateway-server",
      "subject": "app.hexshield.test",
      "approved_domain": "app.hexshield.test",
      "issuer": "step-ca",
      "serial_number": "01",
      "fingerprint": "sha256:...",
      "valid_from": "2026-07-24T00:00:00.000Z",
      "expiry_date": "2026-10-24T00:00:00.000Z",
      "days_remaining": 89,
      "lifecycle_status": "ISSUED",
      "last_issuance_attempt": "2026-07-24T00:00:00.000Z",
      "current_failure": null,
      "next_safe_action": "Wait for gateway deployment in a later SDS phase"
    }
  ]
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Certificate center returned |

## Application DNS API

HexShield supports two separate application DNS paths. The manual DNS API generates exact operator instructions and accepts independent authoritative observation evidence. The dedicated HexDNS application-record path can request and reconcile owned application records through the HexDNS Manager integration contract when explicitly configured; request acceptance is not live authoritative DNS proof. Deletion records a clear `BLOCKED_EXTERNAL` cleanup status when the current HexDNS contract lacks a scoped owned-record release operation, and HexShield must not fall back to broad generic DNS CRUD.

### `POST /api/v1/applications/{id}/dns/manual-request`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Headers:

| Name | Required | Purpose |
| --- | --- | --- |
| `Idempotency-Key` | yes | Prevent duplicate DNS-request activation events during retry. |
| `X-Correlation-Id` | no | Optional workflow correlation identifier. |

Request:

```json
{
  "record_type": "CNAME",
  "target": "gateway-a.hexshield.test",
  "ttl": 60,
  "zone": "hexshield.test",
  "approval": {
    "approved_by": "security-approver@example.test",
    "approved_at": "2026-07-24T00:00:00.000Z",
    "expires_at": "2026-07-24T01:00:00.000Z",
    "action": "manual_dns.request",
    "resource": "application:01234567-89ab-4def-8123-456789abcdef:generation:1",
    "generation": 1,
    "content_digest": "64-hex-character-digest"
  }
}
```

Defaults are derived from the application gateway cluster. For `gateway-a`, the approved target is `gateway-a.hexshield.test` with TTL `60`.

Validation:

| Field | Rule |
| --- | --- |
| `record_type` | Must match approved gateway plan; currently `CNAME` |
| `target` | Must match approved Envoy gateway target and must not point to backend identity or backend URL host |
| `ttl` | Integer from 30 through 300 seconds |
| `approval` | Required for production-like application environments; approver must be distinct from requester and scoped for the application/site |

Success:

```json
{
  "dns_request": {
    "mode": "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION",
    "status": "DNS_MANUAL_ACTION_REQUIRED",
    "provider": "HexDNS",
    "zone": "hexshield.test",
    "fqdn": "app.hexshield.test",
    "record_type": "CNAME",
    "ttl": 60,
    "target": "gateway-a.hexshield.test",
    "rrset": [
      {
        "type": "CNAME",
        "name": "app.hexshield.test",
        "value": "gateway-a.hexshield.test",
        "ttl": 60
      }
    ],
    "operator_instruction": "Create or update app.hexshield.test CNAME gateway-a.hexshield.test with TTL 60 in HexDNS, then run independent DNS verification.",
    "limitations": [
      "HexShield did not deploy this application DNS record through the HexDNS API",
      "HexDNS application-record automation remains BLOCKED_EXTERNAL pending a dedicated contract"
    ],
    "application_id": "01234567-89ab-4def-8123-456789abcdef",
    "generation": 1,
    "correlation_id": "uuid-or-caller-value"
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 202 | Manual DNS request recorded |
| 400 | Invalid record type, target, or TTL |
| 404 | Application not found |
| 409 | Idempotency key was reused with a different request |
| 422 | No approved gateway DNS target exists |

### `POST /api/v1/applications/{id}/dns/manual-observations`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`; CSRF required when auth is enabled.

Headers:

| Name | Required | Purpose |
| --- | --- | --- |
| `Idempotency-Key` | yes | Prevent duplicate observation events during retry. |
| `X-Correlation-Id` | no | Optional workflow correlation identifier. |

Request:

```json
{
  "fqdn": "app.hexshield.test",
  "record_type": "CNAME",
  "values": ["gateway-a.hexshield.test"],
  "authoritative": true,
  "approval": {
    "approved_by": "security-approver@example.test",
    "approved_at": "2026-07-24T00:00:00.000Z",
    "expires_at": "2026-07-24T01:00:00.000Z",
    "action": "manual_dns.observe",
    "resource": "application:01234567-89ab-4def-8123-456789abcdef:generation:1",
    "generation": 1,
    "content_digest": "64-hex-character-digest"
  }
}
```

Success:

```json
{
  "dns_observation": {
    "application_id": "01234567-89ab-4def-8123-456789abcdef",
    "generation": 1,
    "status": "DNS_OBSERVED",
    "result": "PASS",
    "failures": [],
    "correlation_id": "uuid-or-caller-value"
  }
}
```

Failure example:

```json
{
  "dns_observation": {
    "application_id": "01234567-89ab-4def-8123-456789abcdef",
    "generation": 1,
    "status": "FAILED",
    "result": "FAIL",
    "failures": ["target_not_observed"],
    "correlation_id": "uuid-or-caller-value"
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 202 | Authoritative expected RRset observed |
| 409 | Manual DNS request has not been recorded |
| 422 | Observation failed exact RRset or authoritative verification |

Failure codes: `fqdn_mismatch`, `record_type_mismatch`, `target_not_observed`, `backend_target_observed`, `authoritative_evidence_missing`.

## Activation API

### `GET /api/v1/applications/{id}/activation`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`.

Purpose: show lifecycle and activation evidence for one application.

Success:

```json
{
  "activation": {
    "application_id": "01234567-89ab-4def-8123-456789abcdef",
    "domain": "app.hexshield.test",
    "status": "DNS_OBSERVED",
    "current_generation": 1,
    "last_probe_at": null,
    "last_probe_status": null,
    "last_probe_summary": null,
    "last_backend_health_at": null,
    "last_backend_health_status": null,
    "last_backend_health_summary": null,
    "timeline": [
      {
        "id": "01234567-89ab-4def-8123-456789abcdef",
        "application_id": "01234567-89ab-4def-8123-456789abcdef",
        "generation": 1,
        "event_type": "manual_dns_request",
        "status": "DNS_MANUAL_ACTION_REQUIRED",
        "evidence": {},
        "correlation_id": "uuid-or-caller-value",
        "created_at": "2026-07-24T00:00:00.000Z"
      }
    ],
    "components": {
      "dns": {
        "component": "dns",
        "status": "DNS_MANUAL_ACTION_REQUIRED",
        "generation": 1,
        "event_type": "manual_dns_request",
        "correlation_id": "uuid-or-caller-value",
        "observed_at": "2026-07-24T00:00:00.000Z",
        "next_safe_action": "Apply the generated DNS record and record trusted authoritative observation"
      },
      "certificate": {
        "component": "certificate",
        "status": "PENDING",
        "generation": null,
        "event_type": null,
        "correlation_id": null,
        "observed_at": null,
        "next_safe_action": "Wait for automatic certificate issuance and SDS delivery"
      },
      "gateway": {
        "component": "gateway",
        "status": "PENDING",
        "generation": null,
        "event_type": null,
        "correlation_id": null,
        "observed_at": null,
        "next_safe_action": "Plan and deliver gateway runtime state"
      },
      "backend_health": {
        "component": "backend_health",
        "status": "PENDING",
        "generation": null,
        "event_type": null,
        "correlation_id": null,
        "observed_at": null,
        "next_safe_action": "Run backend health verification"
      },
      "probe": {
        "component": "probe",
        "status": "PENDING",
        "generation": null,
        "event_type": null,
        "correlation_id": null,
        "observed_at": null,
        "next_safe_action": "Run independent probe after DNS, certificate, and gateway prerequisites pass"
      }
    },
    "next_safe_action": "Continue certificate and gateway activation; run the independent probe before marking active"
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Activation found |
| 404 | Application not found |

### `GET /api/v1/activations?limit={limit}&cursor={cursor}`

Auth: required when `HEXSHIELD_AUTH_REQUIRED=true`.

Purpose: list activation summaries for applications.

Success:

```json
{
  "activations": [
    {
      "application_id": "01234567-89ab-4def-8123-456789abcdef",
      "domain": "app.hexshield.test",
      "status": "DNS_OBSERVED",
      "current_generation": 1,
      "last_probe_at": null,
      "last_probe_status": null,
      "last_probe_summary": null,
      "last_backend_health_at": null,
      "last_backend_health_status": null,
      "last_backend_health_summary": null,
      "timeline": [],
      "components": {
        "dns": {
          "component": "dns",
          "status": "DNS_OBSERVED",
          "generation": null,
          "event_type": null,
          "correlation_id": null,
          "observed_at": null,
          "next_safe_action": "DNS is observed; continue certificate, gateway, and probe verification"
        },
        "certificate": {
          "component": "certificate",
          "status": "PENDING",
          "generation": null,
          "event_type": null,
          "correlation_id": null,
          "observed_at": null,
          "next_safe_action": "Wait for automatic certificate issuance and SDS delivery"
        },
        "gateway": {
          "component": "gateway",
          "status": "PENDING",
          "generation": null,
          "event_type": null,
          "correlation_id": null,
          "observed_at": null,
          "next_safe_action": "Plan and deliver gateway runtime state"
        },
        "backend_health": {
          "component": "backend_health",
          "status": "PENDING",
          "generation": null,
          "event_type": null,
          "correlation_id": null,
          "observed_at": null,
          "next_safe_action": "Run backend health verification"
        },
        "probe": {
          "component": "probe",
          "status": "PENDING",
          "generation": null,
          "event_type": null,
          "correlation_id": null,
          "observed_at": null,
          "next_safe_action": "Run independent probe after DNS, certificate, and gateway prerequisites pass"
        }
      },
      "next_safe_action": "Continue certificate and gateway activation; run the independent probe before marking active"
    }
  ],
  "pagination": {
    "limit": 100,
    "has_more": false,
    "next_cursor": null
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Activation list returned |
| 400 | Invalid pagination |

## Independent Probe API

Probe APIs are public from the BFF perspective but require HMAC probe authentication headers. They fail with `503` when probe auth is not configured.

Required headers:

| Name | Required | Rule |
| --- | --- | --- |
| `x-hexshield-probe-id` | yes | Must match configured `HEXSHIELD_PROBE_ID` |
| `x-hexshield-probe-timestamp` | yes | ISO timestamp within configured skew |
| `x-hexshield-probe-signature` | yes | HMAC SHA-256 over canonical request |
| `x-correlation-id` | yes | 8-128 safe characters |

### `GET /api/v1/probe-target?domain={domain}`

Purpose: return application id and generation for a probe-scoped domain.

Success:

```json
{
  "probe_target": {
    "id": "01234567-89ab-4def-8123-456789abcdef",
    "domain": "app.hexshield.test",
    "current_generation": 1
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Probe target found |
| 400 | Domain is invalid |
| 401 | Probe authentication failed |
| 404 | Domain not registered |
| 503 | Probe ingestion not configured |

### `POST /api/v1/applications/{id}/probe-results`

Purpose: record independent probe evidence and activate only when all gates pass.

Request:

```json
{
  "result": "PASS",
  "application_domain": "app.hexshield.test",
  "generation": 1,
  "status_code": 200,
  "backend_service": "hexshield-test-backend",
  "backend_client_subject": "gateway-a.hexshield.test",
  "gateway_certificate": {
    "serial_number": "01",
    "fingerprint256": "sha256:...",
    "subject_alt_name": "DNS:app.hexshield.test",
    "valid_to": "Jul 24 00:00:00 2027 GMT"
  },
  "xds": {
    "version": "gateway-a-v1",
    "listener_ack_version": "gateway-a-v1",
    "route_ack_version": "gateway-a-v1",
    "cluster_ack_version": "gateway-a-v1",
    "endpoint_ack_version": "gateway-a-v1"
  },
  "sds": {
    "gateway_secret_version": "gateway-a-sds-v1",
    "trust_bundle_version": "trust-v1"
  },
  "checks": {
    "tls_ok": true,
    "certificate_chain_ok": true,
    "certificate_san_ok": true,
    "certificate_not_expired": true,
    "exact_sni_authority_ok": true,
    "backend_mtls_authorized": true,
    "identity_headers_sanitized": true,
    "xds_generation_ok": true,
    "sds_secret_version_ok": true
  },
  "correlation_id": "probe-correlation-0001"
}
```

Success:

```json
{
  "activation": {
    "application_id": "01234567-89ab-4def-8123-456789abcdef",
    "generation": 1,
    "status": "ACTIVE",
    "probe_result": "PASS",
    "failures": [],
    "correlation_id": "probe-correlation-0001"
  }
}
```

Status codes:

| Status | Meaning |
| --- | --- |
| 202 | Probe accepted and application activated |
| 401 | Probe authentication failed |
| 404 | Application not found |
| 409 | Binding or lifecycle prerequisite failed, or duplicate evidence replay |
| 422 | Probe ran but runtime checks failed |
| 503 | Probe ingestion not configured |

Activation failure codes include `probe_result_not_pass`, `application_domain_mismatch`, `application_generation_mismatch`, `unexpected_status_code`, `backend_service_mismatch`, `backend_client_subject_mismatch`, `tls_ok_missing`, `certificate_chain_ok_missing`, `certificate_san_ok_missing`, `certificate_not_expired_missing`, `exact_sni_authority_ok_missing`, `backend_mtls_authorized_missing`, `identity_headers_sanitized_missing`, `xds_generation_ok_missing`, `sds_secret_version_ok_missing`, `correlation_id_mismatch`, `application_lifecycle_not_ready`, `application_generation_not_ready`, `issued_certificate_missing`, and `served_certificate_serial_mismatch`.

## Policy And Identity API

These routes are protected by auth when `HEXSHIELD_AUTH_REQUIRED=true` and by policy when `HEXSHIELD_POLICY_REQUIRED=true`.

### `GET /api/v1/policies/runtime`

Purpose: expose safe runtime policy state.

Success:

```json
{
  "policy": {
    "mode": "fixture",
    "required": true,
    "active": {
      "version": "fixture-policy-v1",
      "generation": 1,
      "key_id": "fixture-policy-key-v1",
      "digest": "64-hex-character-digest",
      "issued_at": "2026-07-24T00:00:00.000Z",
      "expires_at": "2026-07-24T01:00:00.000Z",
      "accepted_at": "2026-07-24T00:05:00.000Z"
    },
    "contains_live_opa_evidence": false
  }
}
```

Status codes: `200`, `401`, `403`.

### `GET /api/v1/policies/audit`

Purpose: expose persisted safe policy bundle and decision audit summary.

Success:

```json
{
  "policy_audit": {
    "active_bundle": {
      "bundle_version": "fixture-policy-v1",
      "key_id": "fixture-policy-key-v1",
      "digest": "64-hex-character-digest",
      "status": "ACCEPTED",
      "reason": "ACCEPTED",
      "issued_at": "2026-07-24T00:00:00.000Z",
      "expires_at": "2026-07-24T01:00:00.000Z",
      "source": "fixture",
      "contains_live_opa_evidence": false,
      "accepted_at": "2026-07-24T00:05:00.000Z",
      "created_at": "2026-07-24T00:05:00.000Z"
    },
    "decision_summary": {
      "total_decisions": 1,
      "allowed_decisions": 1,
      "denied_decisions": 0
    },
    "recent_decisions": [],
    "contains_live_opa_evidence": false
  }
}
```

Status codes: `200`, `401`, `403`.

### `GET /api/v1/audit/events/export`

Purpose: export bounded, redacted audit and BFF-session event rows for security review.

Authorization: requires a valid BFF session with `operator`, `security_reviewer`, or `auditor`; `viewer` is denied for audit export.

Query parameters:

| Name | Required | Meaning |
| --- | --- | --- |
| `since` | No | Inclusive ISO timestamp lower bound; must be inside the configured retention window. |
| `until` | No | Inclusive ISO timestamp upper bound; must not be in the future. |
| `limit` | No | Maximum returned events, bounded by `HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS`. |

Success:

```json
{
  "audit_export": {
    "schema_version": 1,
    "export_type": "hexshield.audit_events.export.v1",
    "generated_at": "2026-08-05T02:00:00.000Z",
    "filters": {
      "since": "2026-08-05T00:00:00.000Z",
      "until": "2026-08-05T02:00:00.000Z",
      "limit": 1000,
      "retention_days": 90
    },
    "event_count": 2,
    "source_counts": {
      "audit_events": 1,
      "bff_session_events": 1
    },
    "raw_event_details_included": false,
    "redacted": true,
    "audit_events": [],
    "bff_session_events": []
  }
}
```

Status codes: `200`, `400`, `401`, `403`, `413`.

### `GET /api/v1/identity/summary`

Purpose: expose safe auth, policy, local-user, and session counters.

Success:

```json
{
  "identity": {
    "auth": {
      "mode": "fixture",
      "required": true,
      "csrf_required": true
    },
    "policy": {
      "mode": "fixture",
      "required": true,
      "active": {},
      "contains_live_opa_evidence": false,
      "persistence": {}
    },
    "sessions": {
      "total_sessions": 1,
      "active_sessions": 1,
      "revoked_sessions": 0,
      "expired_sessions": 0,
      "managed_device_sessions": 1,
      "revoked_device_sessions": 0
    },
    "local_users": {
      "available": true,
      "total_users": 1,
      "enabled_users": 1,
      "disabled_users": 0,
      "users": [
        {
          "username": "admin@example.test",
          "display_name": "HexShield Admin",
          "roles": ["admin"],
          "mfa_level": "step_up",
          "disabled": false,
          "last_login_at": null,
          "created_at": "2026-08-09T00:00:00.000Z"
        }
      ]
    }
  }
}
```

`local_users` never includes password hashes, submitted passwords, session cookies, CSRF tokens, bearer tokens, or private-key material. If the local-user registry is unavailable for the current auth mode or database state, `available` is `false` and the counters are zero.

Status codes: `200`, `401`, `403`.

### `POST /api/v1/identity/sessions/revoke`

Purpose: allow an authorized operator to revoke every active BFF session for one identity target.

Headers:

```text
Idempotency-Key: admin-revoke-target-0001
x-csrf-token: <csrf-token-from-BFF-session>
```

Request:

```json
{
  "oidc_subject": "keycloak:subject",
  "reason": "incident response session cleanup"
}
```

Alternative request:

```json
{
  "user_id": "user@example.test",
  "reason": "incident response session cleanup"
}
```

Exactly one of `oidc_subject` or `user_id` is allowed. A bounded printable
ASCII `reason` is required and must not contain secret-like material. The
response does not echo the target value, reason, or session IDs.

Success:

```json
{
  "ok": true,
  "revoked_sessions": 2,
  "target_type": "oidc_subject",
  "current_session_revoked": false
}
```

Side effects:

- Matching non-revoked BFF sessions are marked revoked.
- One `SESSION_REVOKED` audit event is persisted per changed session with the validated operator reason.
- If the operator revokes their own identity target, the response clears the caller's BFF and CSRF cookies.

Status codes:

| Status | Meaning |
| --- | --- |
| 200 | Matching active sessions were revoked, or the target already had no active sessions |
| 400 | Missing `Idempotency-Key`, missing target, ambiguous target, missing reason, invalid reason, sensitive-looking reason, or unknown request field |
| 401 | Session missing, not found, expired, idle-expired, or revoked |
| 403 | CSRF failed, viewer/security-reviewer role denied, missing MFA, missing fresh step-up, or policy denied |
| 415 | Request content type is not JSON |

Policy denial response shape:

```json
{
  "error": "access policy denied",
  "reason": "ROLE_MISSING",
  "policy_digest": "64-hex-character-digest",
  "bundle_version": "fixture-policy-v1"
}
```

Policy denial reasons include `ROLE_MISSING`, `MFA_REQUIRED`, `MANAGED_DEVICE_REQUIRED`, and `DEVICE_REVOKED`.

## Operations And Dashboard API

### `GET /api/v1/operations/summary`

Purpose: return persisted counts for operational QA.

Success:

```json
{
  "operations": {
    "applications": 1,
    "certificate_requests": 1,
    "certificate_versions": 1,
    "activation_events": 2,
    "outbox_pending": 0,
    "outbox_processed": 2,
    "outbox_dead_letter": 0,
    "oldest_pending_seconds": 0,
    "audit_events": 5
  }
}
```

Status codes: `200`, `401`, `403`.

### `GET /api/v1/gateways`

Purpose: return gateway runtime inventory summarized from persisted xDS/SDS node state, resource ACK/NACK state, and registered applications.

Success:

```json
{
  "gateways": [
    {
      "gateway_cluster": "gateway-a",
      "status": "READY",
      "application_count": 2,
      "active_application_count": 2,
      "unhealthy_backend_count": 0,
      "failed_probe_count": 0,
      "xds": {
        "node_id": "gateway-a",
        "connected": true,
        "current_generation": 3,
        "desired_version": "gateway-a-xds-v3",
        "resources": []
      },
      "sds": {
        "node_id": "gateway-a",
        "connected": true,
        "current_generation": 3,
        "desired_version": "gateway-a-sds-v3",
        "resources": []
      },
      "applications": [],
      "next_safe_action": "Gateway is serving acknowledged application state."
    }
  ]
}
```

Status values include `READY`, `CONNECTED_IDLE`, `CONTROL_PLANE_PENDING`, `GATEWAY_NACKED`, `GATEWAY_ACK_PENDING`, and `APPLICATION_HEALTH_DEGRADED`.

Status codes: `200`, `401`, `403`.

### `GET /metrics`

Purpose: Prometheus metrics in text exposition format.

Success: `text/plain; version=0.0.4; charset=utf-8`.

Required metric families include:

```text
hexshield_metrics_info
hexshield_applications_total
hexshield_certificate_requests_total
hexshield_certificate_versions_total
hexshield_activation_events_total
hexshield_outbox_pending_total
hexshield_outbox_processed_total
hexshield_outbox_dead_letter_total
hexshield_outbox_oldest_pending_seconds
hexshield_audit_events_total
hexshield_database_pool_total
hexshield_database_pool_idle
hexshield_database_pool_waiting
hexshield_api_request_duration_seconds
hexshield_api_requests_total
```

Status codes: `200`, `401`, `403`.

### `GET /dashboard`

The API serves the operator dashboard. See
[dashboard form routes](FRONTEND_API_HANDOFF.md#current-frontend-shape)
for application, certificate, access and HexDNS operations. These HTML
handlers are separate from the public JSON operation list.

Success: HTML with sections:

```text
Overview
Applications
Certificates
Gateways
Access Policies
Users and Devices
Operations
Audit
Settings
```

Status codes: `200`, `401`, `403`.

## Standard Error Shapes

Most API errors use:

```json
{ "error": "human-readable message" }
```

Unexpected server errors use:

```json
{
  "error": "internal server error",
  "code": "unexpected"
}
```

Known request errors use the compatible shape:

```json
{
  "error": "human-readable message",
  "code": "stable_machine_code"
}
```

Important codes include `idempotency_key_required`,
`idempotency_key_conflict`, `application_domain_conflict`,
`pagination_limit_invalid`, `pagination_cursor_invalid`,
`unknown_request_field`, `request_body_too_large`, `content_type_invalid`,
`json_invalid`, and `application_not_found`.
No API contract may expose raw private keys, bearer tokens, Authorization headers, client secret values, DNS-01 TXT values, or raw key material.

## QA Verification Commands

Focused route and contract tests:

```bash
npm run cp4:auth-smoke
npm run cp4:runtime-policy-smoke
node --test test/control-plane.test.js test/api-probe-security.test.js
```

Manual DNS and dashboard public workflow:

```bash
npm run cp3:manual-dns-smoke
npm run cp3:dashboard-workflow-smoke
```

Probe public interface:

```bash
npm run cp3:probe-smoke
```

Full API regression:

```bash
npm test
```

Contract coverage loop used for this reconciliation:

```bash
rg -n "request\\.method|request\\.url|pathname|match\\(" services/api/server.js
rg -n '^### `|^## ' docs/api/CONTROL_PLANE_API_CONTRACTS.md
node -e "JSON.parse(require('node:fs').readFileSync('schemas/hexshield-control-plane.openapi.json','utf8')); console.log('openapi json ok')"
node --test test/control-plane.test.js test/api-probe-security.test.js test/cp4-auth.test.js test/cp4-runtime-policy.test.js
node scripts/qa/api-contract-check.mjs
git diff --check
```

## Current External Gates

Review these dependencies alongside API test results. The
[local HexDNS observations](../runbooks/LIVE_HEXDNS_QA.md#current-bounded-local-lab-evidence)
and [candidate contract](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
cover different parts of this workflow.

| Gate | Status |
| --- | --- |
| Production HexDNS DNS-01 | BLOCKED_EXTERNAL until scoped credentials, trust, safe domains and authoritative site evidence are available |
| Production application-record lifecycle | Request, reconciliation, exact removal and tombstone checks exist in HexShield. Production acceptance requires a released contract covering removal, an approved gateway target and publication and removal evidence. |
| Production hardware key custody | BLOCKED_EXTERNAL for hardware validation where unavailable |
| Independent human QA/UAT | QA_PENDING/UAT_PENDING until completed by humans |
