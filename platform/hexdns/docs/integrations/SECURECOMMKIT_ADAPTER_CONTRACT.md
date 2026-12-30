# SecureCommKit Adapter Contract for HexDNS

Status: adapter contract for HexDNS `v0.22.0-rc3+`.

## 1. Overview

HexDNS remains the authoritative DNS control plane for the on-premises and air-gapped network. SecureCommKit remains a separate product and repository.

The integration contract is:

```text
SecureCommKit or cert-manager DNS01 webhook
  -> HexDNS Manager API
  -> HexDNS DNS provider boundary
  -> Authoritative DNS
```

SecureCommKit must not integrate directly with PowerDNS, PostgreSQL, zone files, or any lower-level HexDNS implementation detail. The Manager API is the only supported integration point because it owns authentication, RBAC, validation, idempotency, audit, and DNS provider synchronization.

## 2. Authentication

### Supported Auth Methods

Current supported adapter authentication:

- Bearer service account/API token issued by HexDNS Manager API.

Required HTTP header:

```http
Authorization: Bearer <redacted>
```

All mutation calls must also send an idempotency key:

```http
Idempotency-Key: <unique-request-id>
```

### Required Service Account Profile

Recommended service account/API token display name:

`securecomm_acme_dns01_writer`

Required scopes:

- `dns01:read`
- `dns01:present`
- `dns01:cleanup`
- `dns01:check`
- `dns01:zone:<zone-name>`

Example zone scopes:

- `dns01:zone:prod.infra.local.`
- `dns01:zone:signage.prod.infra.local.`

The token must not receive:

- `records:write`
- `zones:write`
- `dns:apply`
- `topology:*`
- `security:*`
- `*`

### Token Rotation Recommendation

SecureCommKit should treat the HexDNS service account token as a high-value secret:

- Store it in a local secret store, Kubernetes Secret, or equivalent on-prem secret manager.
- Never log the token.
- Rotate on a fixed schedule, recommended every 90 days or sooner if site policy requires.
- Prefer short-lived tokens where operationally possible.
- Maintain overlapping old/new token rollout during webhook rotation.

### Future mTLS Recommendation

Production deployments should use HTTPS at minimum. mTLS from SecureCommKit or the cert-manager webhook to HexDNS Manager API is recommended for production and may become required by site policy.

Lab-local HTTP may be used only for local development and lab smoke tests. It is not production posture.

Network handoff rules:

- `http://127.0.0.1:18080` is same-host developer smoke only.
- A non-local lab handoff may use a non-loopback lab URL and must be labeled `lab-http-nonlocal`.
- L3 lab proof may use `https://hexdns-manager.lab.internal:8443` with lab-only certificates stored outside git. The adapter must validate the lab CA and the server certificate SAN; if mTLS is enabled, it must present the configured client certificate.
- Production adapter configuration must use an internal DNS FQDN such as `https://hexdns-manager.ops.prod.infra.local`.
- Plain HTTP over a production or shared on-prem network is forbidden; use HTTPS or mTLS.
- Do not use `insecureSkipVerify`, `curl -k`, or equivalent as readiness proof.
- HexDNS network readiness proof levels are defined in `docs/operations/NETWORK_READINESS.md`; adapters must not treat L0/L1/L2 lab HTTP as L3 production-secure proof.

## 3. Endpoints

Base path:

`/api/v1/integrations/acme-dns01`

All JSON responses use the standard HexDNS envelope shape:

```json
{
  "data": {},
  "meta": {
    "requestId": "request-id",
    "timestamp": "2026-06-18T00:00:00Z"
  },
  "errors": []
}
```

Raw ACME DNS-01 TXT values are write-only. They must not be returned in response payloads, audit payloads, logs, support bundles, or metrics.

HexDNS Manager API accepts raw logical TXT values from adapters. PowerDNS-specific TXT quoting and escaping is performed inside the HexDNS DNS provider boundary. SecureCommKit must not pre-format values for PowerDNS and must not call the PowerDNS API directly.

ACME DNS-01 audit events include redacted-safe metadata only:

```json
{
  "integration": "acme-dns01",
  "zone": "prod.infra.local.",
  "zoneId": "zone-id",
  "recordName": "_acme-challenge.api.signage",
  "challenge_fqdn": "_acme-challenge.api.signage.prod.infra.local.",
  "operation": "present",
  "result": "success",
  "idempotencyKey": "securecomm-present-20260618-0001",
  "actorType": "api_token",
  "automationOwned": true,
  "value": "[redacted:dns01-challenge]"
}
```

The raw TXT challenge value, bearer token, Authorization header, API token hash, and private key material must not appear in audit events.

### Capabilities

```http
GET /api/v1/integrations/acme-dns01/capabilities
Authorization: Bearer <redacted>
```

Required permission:

- `dns01:read`

Example ready response when an independent authoritative query is configured and
usable:

```json
{
  "data": {
    "integration": "acme-dns01",
    "status": "ready_with_adapter",
    "provider": "powerdns",
    "permissions": ["dns01:read", "dns01:present", "dns01:cleanup", "dns01:check"],
    "zoneScopePattern": "dns01:zone:<zone-name>",
    "allowedZoneScopes": ["dns01:zone:prod.infra.local."],
    "allowedRecordType": "TXT",
    "allowedNamePrefix": "_acme-challenge",
    "ttl": {
      "min": 30,
      "max": 300,
      "default": 60
    },
    "propagationVerification": {
      "providerExport": "required",
      "authoritativeDNSQuery": true,
      "authoritativeDNSQueryConfigured": true,
      "authoritativeDNSQueryValid": true,
      "authoritativeDNSQueryRequired": true,
      "configuration": "HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER (use an authoritative server, not a recursive resolver)"
    },
    "transportRequirement": "Production SecureCommKit/cert-manager webhook integrations must use HTTPS or mTLS to the Manager API; lab HTTP is not production posture.",
    "mutationPath": "manager-provider-compatibility",
    "mutationModes": ["manager-provider-compatibility"],
    "blockingRequirements": [],
    "agentPublication": {
      "required": false,
      "status": "not_required",
      "zoneRecordSetsEnabled": false,
      "desiredStateSigningEnabled": false,
      "desiredStateExpiryEnforced": false,
      "encryptedValueCustodyEnabled": false,
      "publicationLaneImplemented": true,
      "hexDNSCertificateRole": "acme-dns01-txt-proof-only",
      "certificateLifecycleOwner": "securecommkit-or-site-pki",
      "remainingImplementationWork": "",
      "remainingValidationWork": "broader QA/UAT, production acceptance, and clean-target T0398 evidence",
      "blockingRequirements": []
    },
    "evidence": {
      "source": "manager-runtime-configuration-and-store",
      "status": "ready_with_adapter",
      "mode": "manager-provider-compatibility",
      "mutationModes": ["manager-provider-compatibility"],
      "blockingRequirements": [],
      "freshness": "request-time",
      "hexDNSCertificateRole": "acme-dns01-txt-proof-only",
      "certificateLifecycleOwner": "securecommkit-or-site-pki"
    }
  }
}
```

If `authoritativeDNSQueryConfigured=false` or `authoritativeDNSQueryValid=false`,
SecureCommKit must treat `status=configuration_required` and
`blockingRequirements` containing `authoritative_dns_query_configuration` as a
readiness blocker. Provider export read-back alone is not DNS-01 propagation
readiness.

### Present

Presents one ACME DNS-01 TXT value. The operation is idempotent when the same automation-owned value already exists.

```http
POST /api/v1/integrations/acme-dns01/present
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-present-20260618-0001

{
  "zone": "prod.infra.local.",
  "fqdn": "api.signage.prod.infra.local.",
  "challenge_fqdn": "_acme-challenge.api.signage.prod.infra.local.",
  "value": "<redacted-acme-dns01-value>",
  "ttl": 60,
  "request_id": "optional-idempotency-key"
}
```

`ttl`, when provided, must be between 30 and 300. If the field is omitted, the Manager uses its default.

Required permission:

- `dns01:present`
- matching `dns01:zone:<zone-name>`

Response status:

- `201`: value created.
- `200`: value already existed and is automation-owned.
- `202`: fenced Agent publication intent durably recorded; TXT publication is pending.

Example response:

```json
{
  "data": {
    "zone": "prod.infra.local",
    "challengeFqdn": "_acme-challenge.api.signage.prod.infra.local.",
    "recordName": "_acme-challenge.api.signage",
    "recordId": "record-value-id",
    "ttl": 60,
    "valuePresent": true,
    "automationOwned": true,
    "provider": "powerdns",
    "providerStatus": "synced",
    "propagationState": "pending_check",
    "retryable": false
  }
}
```

When the response is `202` with `providerStatus: "intent_recorded"`, SecureCommKit must store the returned `intentId` and poll status before running the authoritative check. The returned `intentStatus` can be `requested`, `desired`, `queued`, `delivered`, or `agent_acknowledged` when a retained pending Agent-publication intent is replayed. `202` does not mean the TXT value is live.

A same-key `present` retry with a changed payload fails closed with `409 ACME_DNS01_INTENT_CONFLICT`; adapters must surface it as a caller/idempotency error instead of polling the retained intent.

### Status

Returns the durable Manager/Agent lifecycle state for one ACME DNS-01 intent. It does not return the raw TXT value and does not turn Agent ACK into DNS convergence.

```http
GET /api/v1/integrations/acme-dns01/status/adci-1
Authorization: Bearer <redacted>
```

Required permission:

- `dns01:read`
- matching `dns01:zone:<zone-name>` retained on the intent

Key response fields:

- `intentStatus`: `requested`, `desired`, `queued`, `delivered`, `agent_acknowledged`, `observation_pending`, `observed`, `cleanup_requested`, `cleanup_desired`, `cleanup_delivered`, `cleaned`, or a terminal failure state.
- `providerStatus`: `intent_recorded`, `agent_applied`, `authoritative_observed`, `cleanup_intent_recorded`, `cleanup_agent_applied`, `cleanup_observed`, or terminal state.
- `propagationState`: `awaiting_agent_publication`, `awaiting_authoritative_observation`, `observed`, `awaiting_agent_cleanup`, `awaiting_cleanup_observation`, `cleaned`, or terminal state.
- `agentAcknowledged`: Agent lifecycle evidence only; not DNS convergence.
- `authoritativeObservationPending`: present-TXT authoritative observation is still pending; not used for cleanup absence polling.
- `authoritativeObserved`: DNS-01 success evidence only after `/check` records the required authoritative observation.
- `cleanupObservationPending`: Agent-delivered cleanup is awaiting authoritative absence proof.
- `cleanupObserved`: cleanup absence proof only after Agent-delivered cleanup is verified.

### Check

Checks propagation through HexDNS provider state plus an independent authoritative query. The check must not use public DNS. Deployments must configure `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER` (plus the matching `_PORT`, `_PROTOCOL`, and `_TIMEOUT_MS` settings) before a check can return `propagated=true`. Both provider-export read-back and the independent query must pass; otherwise the response remains `propagated=false`.

```http
POST /api/v1/integrations/acme-dns01/check
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-check-20260618-0001

{
  "zone": "prod.infra.local.",
  "challenge_fqdn": "_acme-challenge.api.signage.prod.infra.local.",
  "expected_value": "<redacted-acme-dns01-value>",
  "timeout_seconds": 120,
  "request_id": "optional-idempotency-key"
}
```

`timeout_seconds`, when provided, must be between 1 and 300. If the field is omitted, the Manager uses its default.

All `Idempotency-Key` header values and `request_id` fallbacks must contain 8 to 512 characters with no surrounding whitespace or control characters.

Required permission:

- `dns01:check`
- matching `dns01:zone:<zone-name>`

Example success response:

```json
{
  "data": {
    "zone": "prod.infra.local",
    "challengeFqdn": "_acme-challenge.api.signage.prod.infra.local.",
    "recordName": "_acme-challenge.api.signage",
    "provider": "powerdns",
    "propagated": true,
    "authoritativeObserved": true,
    "attempts": 1,
    "retryable": false,
    "diagnostics": []
  }
}
```

Example timeout response:

```json
{
  "data": {
    "zone": "prod.infra.local",
    "challengeFqdn": "_acme-challenge.api.signage.prod.infra.local.",
    "recordName": "_acme-challenge.api.signage",
    "provider": "powerdns",
    "propagated": false,
    "authoritativeObserved": false,
    "attempts": 60,
    "retryable": true,
    "failureCode": "ACME_DNS01_PROPAGATION_NOT_VERIFIED",
    "diagnostics": ["expected TXT value was not observed from authoritative provider export"]
  }
}
```

SecureCommKit should treat `propagated=false` as propagation timeout/failure even if the HTTP status is `200`.

HexDNS reports `propagated=true` only for exact decoded TXT RDATA equality at the requested challenge owner observed by the configured independent authoritative query. Substring matches are rejected. Without the authoritative probe, the check examines only the configured provider export and returns `propagated=false`, `retryable=true`, and `failureCode=ACME_DNS01_PROPAGATION_NOT_VERIFIED`; provider export read-back is not evidence of dnsdist routing, resolver caches, or DNS-01 success. When configured, the independent query is sent directly to the named authoritative server; raw challenge values are not returned in diagnostics.

HexDNS bounds provider polling to the requested timeout, with a maximum of 300 seconds. Adapters should still apply their own request deadline and treat `propagated=false` as failure.

### Cleanup

Cleans up exactly one automation-owned ACME DNS-01 TXT value. Other TXT values at the same owner name must remain active.

```http
POST /api/v1/integrations/acme-dns01/cleanup
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-cleanup-20260618-0001

{
  "zone": "prod.infra.local.",
  "challenge_fqdn": "_acme-challenge.api.signage.prod.infra.local.",
  "value": "<redacted-acme-dns01-value>",
  "request_id": "optional-idempotency-key"
}
```

Required permission:

- `dns01:cleanup`
- matching `dns01:zone:<zone-name>`

Response status:

- `200`: cleanup completed or matching value was already absent.
- `409`: matching value exists but is not automation-owned.

Example response:

```json
{
  "data": {
    "zone": "prod.infra.local",
    "challengeFqdn": "_acme-challenge.api.signage.prod.infra.local.",
    "recordName": "_acme-challenge.api.signage",
    "recordId": "record-value-id",
    "valuePresent": false,
    "automationOwned": true,
    "provider": "powerdns",
    "providerStatus": "synced",
    "propagationState": "pending_check",
    "retryable": false
  }
}
```

### Cleanup Stale

Administrative cleanup for stale automation-owned ACME DNS-01 TXT values.

```http
POST /api/v1/integrations/acme-dns01/cleanup-stale
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-stale-cleanup-20260618-0001

{
  "zone": "prod.infra.local.",
  "older_than_seconds": 3600,
  "request_id": "optional-idempotency-key"
}
```

Required permission:

- `dns01:cleanup`
- matching `dns01:zone:<zone-name>`

Rules:

- Only automation-owned records are eligible.
- Only TXT records under `_acme-challenge.*` are eligible.
- `older_than_seconds` must be at least `300`.
- If `older_than_seconds` is omitted, Manager uses the default `3600`.
- Manual records are not removed.
- Fresh automation-owned values newer than the threshold are preserved.
- Normal TXT records outside `_acme-challenge.*` and non-TXT records are not removed.
- When fenced Agent publication prerequisites are configured, this route returns `202` with `providerStatus: "cleanup_intent_recorded"` and `intentIds` for stale observed intents. The response means HexDNS Manager durably recorded cleanup intent work for the Agent; it is not provider cleanup, authoritative DNS absence, or certificate lifecycle proof.
- Cleanup-stale intent responses include non-secret evidence with `source=manager-durable-cleanup-intent` and pending provider absence proof; adapters must continue polling/verification instead of treating this as cleanup proof.
- When no stale automation-owned cleanup intents are present, the route returns terminal `providerStatus: "no_stale_intents"` with `retryable=false`. This is a no-op result, not provider cleanup proof or authoritative DNS absence proof.
- Cleanup-stale no-op responses include non-secret evidence with `source=manager-store`; adapters must treat this only as retained Manager no-op state.
- When fenced Agent publication is required but prerequisites are incomplete, the route fails closed with `409 ACME_DNS01_AGENT_REQUIRED` and does not use the direct Manager/provider mutation lane.
- Each removed value writes an ACME DNS-01 audit event with `challenge_fqdn` metadata and a redacted value marker.

Example response:

```json
{
  "data": {
    "zone": "prod.infra.local",
    "cleanedRecords": 2,
    "recordIds": ["record-value-id-1", "record-value-id-2"],
    "provider": "powerdns"
  }
}
```

## 4. Error Codes

| Condition | HTTP status | HexDNS code | Adapter handling |
|---|---:|---|---|
| Missing/invalid bearer token | 401 | `UNAUTHENTICATED` | Refresh/reload token; do not retry indefinitely. |
| Missing base DNS-01 permission | 403 | `FORBIDDEN` | Operator must issue correct service account scopes. |
| Unauthorized zone | 403 | `ACME_DNS01_ZONE_FORBIDDEN` | Zone is not in token allow-list. |
| Invalid record type | 403 or 400 | `FORBIDDEN` or validation error | DNS-01 adapter must never request non-TXT writes. |
| Invalid name pattern | 400 | `ACME_DNS01_CHALLENGE_INVALID` | Generate `_acme-challenge.<fqdn>` only. |
| Challenge/FQDN mismatch | 400 | `ACME_DNS01_CHALLENGE_MISMATCH` | Adapter computed the wrong challenge owner. |
| Invalid certificate FQDN | 400 | `ACME_DNS01_FQDN_INVALID` | Adapter supplied an invalid or out-of-zone FQDN. |
| Invalid TXT value | 400 | `ACME_DNS01_VALUE_INVALID` | Adapter supplied invalid TXT content. |
| Invalid TTL | 400 | `ACME_DNS01_TTL_INVALID` | Use TTL between 30 and 300 seconds. |
| Invalid propagation timeout | 400 | `ACME_DNS01_TIMEOUT_INVALID` | Use a timeout between 1 and 300 seconds. |
| Missing or invalid idempotency key | 400 | `IDEMPOTENCY_KEY_REQUIRED` | Send `Idempotency-Key` or `request_id` with 8 to 512 safe text characters. |
| TXT value not found during cleanup | 200 | none | Cleanup is idempotent; treat as success. |
| Matching value is manual/not automation-owned | 409 | `ACME_DNS01_VALUE_NOT_AUTOMATION_OWNED` | Stop; do not overwrite or delete manual data. |
| Propagation timeout | 200 with `propagated=false` | none | Treat as failed propagation and retry or fail challenge. |
| Stale cleanup denied by scope | 403 | `ACME_DNS01_ZONE_FORBIDDEN` or `FORBIDDEN` | Do not retry without corrected scopes. |
| Stale cleanup threshold too low | 400 | `ACME_DNS01_STALE_THRESHOLD_INVALID` | Use threshold at least 300 seconds. |
| Provider sync failed | provider-specific status | `ACME_DNS01_PROVIDER_SYNC_FAILED` | Retry idempotently after provider health is restored. |

Provider sync errors returned to adapters are redacted. Error payloads may include request ID, operation, zone, record name, and provider status, but must not include raw TXT challenge values, Authorization headers, bearer tokens, provider API keys, or private key material.

## 5. SecureCommKit Config Example

```yaml
secure_comm:
  dns:
    provider: hexdns
    manager_api_url: https://hexdns-manager.ops.prod.infra.local
    auth:
      type: service_account_token
      token_file: /etc/securecomm/secrets/hexdns-token
    zones:
      - prod.infra.local
      - signage.prod.infra.local
    acme_dns01:
      ttl_seconds: 60
      propagation_timeout_seconds: 120
      cleanup_after_issue: true
```

Adapter rules:

- Read the token from `token_file`.
- Never print the token.
- Normalize configured zones to HexDNS zone names before calling the API.
- Use unique idempotency keys per ACME order/action.
- Treat `check.propagated=false` as a failed self-check.

## 6. cert-manager Webhook Mapping

cert-manager DNS01 webhook implementations typically expose `Present()` and `CleanUp()` calls.

Mapping:

| cert-manager method | HexDNS call |
|---|---|
| `Present(ch, fqdn, value)` | `POST /api/v1/integrations/acme-dns01/present` |
| Agent publication poll | `GET /api/v1/integrations/acme-dns01/status/{intentId}` |
| self-check | `POST /api/v1/integrations/acme-dns01/check` |
| `CleanUp(ch, fqdn, value)` | `POST /api/v1/integrations/acme-dns01/cleanup` |
| Agent cleanup poll | `GET /api/v1/integrations/acme-dns01/status/{intentId}` |

`Present()` should:

1. Find the matching configured HexDNS zone.
2. Compute `challenge_fqdn`.
3. Call the present endpoint.
4. If present returns `202`, poll status until `observation_pending`, terminal success (`observed`), or terminal failure.
5. Call the check endpoint until `propagated=true` or timeout.

`CleanUp()` should:

1. Call cleanup for the exact TXT value.
2. If cleanup returns `202`, poll status until `cleanup_delivered`, terminal cleanup success (`cleaned`), or terminal failure.
3. Do not treat `cleanup_delivered` as authoritative absence proof; it only means the Agent-applied cleanup is ready for absence verification.
4. Call cleanup again for the same exact TXT value to record authoritative cleanup absence proof when the deployment requires cleanup proof.
5. Treat cleanup proof as complete only after the cleanup response reports `providerStatus: "cleanup_observed"` or a status poll reports `cleanupObserved: true` / terminal `cleaned`.
6. Use `cleanupObserved`, not `authoritativeObserved`, for cleanup absence proof. `authoritativeObserved` is challenge TXT present-observation evidence for DNS-01 propagation.
7. Treat already-absent values as success.
8. Never clean up a value that HexDNS reports as not automation-owned.

## 7. step-ca Flow

Private step-ca ACME with HexDNS DNS-01:

1. ACME client requests a certificate from internal step-ca.
2. step-ca returns DNS-01 authorization data.
3. SecureCommKit or cert-manager webhook calls HexDNS present endpoint.
4. HexDNS creates/syncs the `_acme-challenge.*` TXT value.
5. SecureCommKit or webhook calls HexDNS check endpoint.
6. step-ca validates the internal TXT value through the internal DNS path.
7. step-ca issues the certificate.
8. SecureCommKit or webhook calls HexDNS cleanup endpoint.

Bootstrap requirements:

- `ca.<internal-domain>` must resolve through HexDNS.
- ACME clients must trust the private CA.
- step-ca must resolve internal zones through HexDNS resolver/authoritative path.
- No public DNS dependency is required.
- HexDNS does not bundle step-ca in its lab. SecureCommKit or a separate CA lab must provide step-ca, its ACME directory URL, and trust bundle.

## 8. Security Invariants

SecureCommKit adapters must preserve these invariants:

- No direct PowerDNS access.
- No direct PostgreSQL access.
- No zone-file writes.
- No broad DNS admin token.
- No `records:write` required for ACME DNS-01.
- No non-ACME record edits.
- TXT only.
- `_acme-challenge.*` only.
- Allowed zones only.
- All actions audited by HexDNS.
- Audit events include `challenge_fqdn` but never raw TXT challenge values or tokens.
- Raw TXT challenge values are treated as sensitive.
- HTTPS or mTLS is required in production.
- Lab HTTP is not production posture.
- Lab HTTP on a non-loopback address is allowed only for isolated integration proof and must be called out in handoff evidence.

## 9. Versioning

Current API version:

`/api/v1/integrations/acme-dns01/...`

HexShield application-record automation uses a separate dedicated contract:

`/api/v1/integrations/hexshield/...`

The HexShield application-record contract is documented in `docs/integrations/HEXSHIELD_APPLICATION_RECORD_CONTRACT.md`. It is a bounded Manager API contract over complete RRset desired-state changes and independent observed-state readback; it is not yet the stable integration-candidate artifact required for production handoff.

Compatibility expectations:

- HexDNS should maintain backward-compatible request/response fields for `v1`.
- New optional fields may be added.
- Existing required fields should not be removed or renamed within `v1`.
- Error codes should remain stable enough for adapter branching.
- Write-only challenge value behavior must not be weakened.

Deprecation policy recommendation:

- Announce deprecated fields/endpoints in documentation before removal.
- Keep deprecated fields functional for at least one minor release cycle after replacement.
- Prefer additive changes over breaking changes.
- Introduce `/api/v2/integrations/acme-dns01/...` only for incompatible changes.

## 10. Final Machine-Readable Summary

```json
{
  "provider": "hexdns",
  "integration_point": "manager_api",
  "supports_acme_dns01": true,
  "requires_direct_powerdns_access": false,
  "requires_full_dns_admin": false,
  "required_permissions": [
    "dns01:read",
    "dns01:present",
    "dns01:cleanup",
    "dns01:check",
    "dns01:zone:<zone-name>"
  ],
  "required_endpoints": [
    "GET /api/v1/integrations/acme-dns01/capabilities",
    "POST /api/v1/integrations/acme-dns01/present",
    "GET /api/v1/integrations/acme-dns01/status/{intentId}",
    "POST /api/v1/integrations/acme-dns01/check",
    "POST /api/v1/integrations/acme-dns01/cleanup",
    "POST /api/v1/integrations/acme-dns01/cleanup-stale"
  ],
  "security_invariants": [
    "manager_api_only",
    "no_direct_powerdns_access",
    "no_direct_database_access",
    "no_zone_file_writes",
    "no_full_dns_admin_required",
    "txt_only",
    "acme_challenge_names_only",
    "zone_scoped",
    "idempotency_required_for_mutations",
    "audited",
    "challenge_values_write_only",
    "https_or_mtls_required_in_production"
  ]
}
```
