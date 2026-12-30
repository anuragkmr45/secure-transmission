# SecureCommKit ACME DNS-01 Integration

Status: implemented Manager API integration surface for `v0.22.0-rc3+`; SecureCommKit remains a separate product/repository.

## Purpose

HexDNS Airgap remains the authoritative DNS control plane for the on-prem/air-gapped network. SecureCommKit can use HexDNS for private ACME DNS-01 automation by calling a narrow Manager API integration surface that can only manage `_acme-challenge.*` TXT values.

This integration supports:

- Private ACME DNS-01 challenge presentation and cleanup.
- cert-manager DNS01 webhook implementation.
- step-ca private ACME deployments where `ca.<internal-domain>` and `_acme-challenge.*` names resolve through HexDNS.
- Audited and RBAC-controlled automation without giving SecureCommKit full DNS administrator access.

## Non-Goals

- SecureCommKit must not replace HexDNS.
- SecureCommKit must not call PowerDNS directly.
- SecureCommKit must not write directly to PostgreSQL or zone files.
- DNS-01 automation must not manage A, AAAA, CNAME, MX, NS, SOA, PTR, SRV, CAA, wildcard service records, or normal TXT records.
- Public DNS, public ACME, and Internet dependency are not required.

## Why Manager API Is Required

The Manager API owns the safety controls:

- Authentication and API token lifecycle.
- RBAC and zone-scoped DNS-01 permissions.
- DNS name, TXT value, and TTL validation.
- Idempotency keys.
- Audit events.
- Provider synchronization through the configured DNS provider boundary.

Direct PowerDNS API use would bypass these controls and is not allowed for SecureCommKit.

## Required Service Account Permissions

Create a service account/API token profile named:

`securecomm_acme_dns01_writer`

Required scopes:

- `dns01:read`
- `dns01:present`
- `dns01:cleanup`
- `dns01:check`
- `dns01:zone:<zone-name>`

Example zone scope:

`dns01:zone:corp.internal.`

The token must not receive `records:write`, `dns:apply`, `zones:write`, `topology:*`, `security:*`, or wildcard permissions.

## DNS-01 Policy

HexDNS enforces these constraints:

- Record type is always TXT.
- Record owner name must be `_acme-challenge` or below `_acme-challenge.*`.
- API-token callers must have a matching `dns01:zone:<zone-name>` scope.
- TTL must be between 30 and 300 seconds.
- If `ttl` is omitted during present, Manager uses the default 60-second TTL.
- Present is idempotent when the same automation-owned value already exists.
- Cleanup disables only the exact matching automation-owned TXT value.
- Other TXT values at the same owner name are preserved.
- Manually created TXT records are not removed by cleanup.
- ACME DNS-01 audit metadata includes safe identifiers such as `challenge_fqdn`, zone, record name, operation, result, actor type, and idempotency key.
- Raw DNS-01 challenge values are not returned in responses and are redacted from ACME DNS-01 audit events.
- Manager API accepts raw logical TXT values from SecureCommKit. HexDNS encodes TXT RDATA at the DNS provider boundary before syncing to PowerDNS, including quote and backslash escaping required by the provider path.
- Provider errors are redacted before they are returned, audited, or logged. Raw challenge values, bearer tokens, Authorization headers, and provider API keys must not appear in error output.

## API Endpoints

Base path:

`/api/v1/integrations/acme-dns01`

Endpoints:

- `GET /capabilities`
- `POST /present`
- `GET /status/{intentId}`
- `POST /cleanup`
- `POST /check`
- `POST /cleanup-stale`

All POST endpoints require an `Idempotency-Key` header or a `request_id` field containing 8 to 512 characters with no surrounding whitespace or control characters.

## Present Example

```http
POST /api/v1/integrations/acme-dns01/present
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-present-20260618-0001

{
  "zone": "corp.internal.",
  "fqdn": "api.corp.internal.",
  "challenge_fqdn": "_acme-challenge.api.corp.internal.",
  "value": "<redacted-acme-dns01-value>",
  "ttl": 60
}
```

Expected response contains metadata only, not the raw challenge value:

```json
{
  "data": {
    "zone": "corp.internal",
    "challengeFqdn": "_acme-challenge.api.corp.internal.",
    "recordName": "_acme-challenge.api",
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

When fenced Agent publication is enabled, `POST /present` can return `202` with `providerStatus: "intent_recorded"` and an `intentId`. This means only that HexDNS Manager durably recorded or replayed an encrypted Agent publication intent that is still pending Agent publication. The returned `intentStatus` can be `requested`, `desired`, `queued`, `delivered`, or `agent_acknowledged`; none of these states mean the TXT value is live in DNS.

A repeated `present` request with the same idempotency key but a changed payload fails closed with `409 ACME_DNS01_INTENT_CONFLICT`; adapters must not treat that as a pending publication replay.

## Status Example

```http
GET /api/v1/integrations/acme-dns01/status/adci-1
Authorization: Bearer <redacted>
```

The status endpoint requires `dns01:read` and the same zone scope as the retained intent. It is safe for bounded polling and never returns the raw challenge value.

```json
{
  "data": {
    "zone": "corp.internal",
    "challengeFqdn": "_acme-challenge.api.corp.internal.",
    "recordName": "_acme-challenge.api",
    "intentId": "adci-1",
    "intentStatus": "observation_pending",
    "providerStatus": "agent_applied",
    "propagationState": "awaiting_authoritative_observation",
    "agentAcknowledged": true,
    "authoritativeObservationPending": true,
    "authoritativeObserved": false,
    "cleanupObservationPending": false,
    "cleanupObserved": false
  }
}
```

Adapters must treat `agentAcknowledged=true` as Agent lifecycle evidence only. DNS-01 validation may proceed only after `POST /check` records authoritative observation and returns `propagated=true`.
When a cleanup status reaches `cleanup_delivered`, poll with `cleanupObservationPending=true`; do not use `authoritativeObservationPending` as cleanup absence proof.

## Check Example

```http
POST /api/v1/integrations/acme-dns01/check
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-check-20260618-0001

{
  "zone": "corp.internal.",
  "challenge_fqdn": "_acme-challenge.api.corp.internal.",
  "expected_value": "<redacted-acme-dns01-value>",
  "timeout_seconds": 120
}
```

The check always verifies the configured DNS provider export through the Manager boundary. For an independent serving-state check, configure the Manager with an authoritative DNS endpoint:

```dotenv
HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true
HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS=true
HEXDNS_SECRETS_ENCRYPTION_MODE=file-key
HEXDNS_SECRETS_KEY_FILE=/manager-secrets/secrets.key
HEXDNS_SECRETS_KEY_ID=manager-primary
HEXDNS_SECRETS_DEV_AUTO_CREATE=false
HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER=authoritative.corp.internal.
HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT=53
HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL=udp
HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS=2000
# Fail-closed policy: when true, Manager refuses to accept provider export
# alone and requires the authoritative server above.
HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true
```

`propagated=true` requires both the provider export and an independent TXT query to the configured authoritative endpoint. Use an authoritative server, not a recursive resolver or the Manager's provider API address. When the authoritative server is unset, the response explicitly reports provider-export evidence only and returns `propagated=false`, `retryable=true`, and `failureCode=ACME_DNS01_PROPAGATION_NOT_VERIFIED`; that is not DNS-01 success evidence. The probe does not use public DNS and never returns the raw challenge value in diagnostics.

When `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true`, DNS-01 present/cleanup
uses the fenced Agent publication lane only when `HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS=true`,
signed/expiring desired-state is enabled, and encrypted challenge-value custody
is available through the Manager secrets key. Missing any of these prerequisites
causes capabilities to report blocking requirements and present/cleanup to fail
closed rather than falling back to direct Manager/provider mutation.

When `HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true`, Manager startup fails unless an authoritative server is configured. If the policy is enabled on an in-process test server without a server address, the check fails closed and never reports propagation. The on-prem production profile defaults this policy on and points the probe at the configured VM DNS address unless overridden. Lab defaults leave this policy disabled until the deployment has an approved authoritative observation endpoint.

## Cleanup Example

```http
POST /api/v1/integrations/acme-dns01/cleanup
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-cleanup-20260618-0001

{
  "zone": "corp.internal.",
  "challenge_fqdn": "_acme-challenge.api.corp.internal.",
  "value": "<redacted-acme-dns01-value>"
}
```

Cleanup disables only the matching automation-owned TXT value and then resyncs the TXT RRset to the provider. If another TXT value exists at the same owner name, it remains active.

## Stale Cleanup

Manual stale cleanup is available:

```http
POST /api/v1/integrations/acme-dns01/cleanup-stale
Authorization: Bearer <redacted>
Content-Type: application/json
Idempotency-Key: securecomm-stale-cleanup-20260618-0001

{
  "zone": "corp.internal.",
  "older_than_seconds": 3600
}
```

Rules:

- Only automation-owned `_acme-challenge.*` TXT values are eligible.
- Threshold must be at least 300 seconds.
- If `older_than_seconds` is omitted, Manager uses the default 3600-second threshold.
- Fresh automation-owned values newer than the threshold are preserved.
- Manual/non-automation records are not deleted.
- Normal TXT records outside `_acme-challenge.*` and non-TXT records are not deleted.
- Every cleanup is audited.
- When fenced Agent publication is enabled and configured, stale cleanup returns `202` with `providerStatus: "cleanup_intent_recorded"` plus `intentIds`. This is durable cleanup intent recording only; it does not prove that the TXT values have been removed from authoritative DNS.
- Cleanup-stale intent responses carry non-secret evidence with `source=manager-durable-cleanup-intent` and pending provider absence proof; clients must not treat this as observed cleanup.
- When no stale automation-owned cleanup intents are present, stale cleanup returns terminal `providerStatus: "no_stale_intents"` with `retryable=false`. This is a no-op result, not provider cleanup proof or authoritative absence proof.
- Cleanup-stale no-op responses carry non-secret evidence with `source=manager-store`; this proves only retained Manager no-op state.
- When fenced Agent publication is required but its prerequisites are incomplete, stale cleanup fails closed with `409 ACME_DNS01_AGENT_REQUIRED` instead of falling back to direct Manager/provider mutation.

## cert-manager DNS01 Webhook Flow

`Present()` should:

1. Determine the matching HexDNS zone.
2. Call `POST /api/v1/integrations/acme-dns01/present`.
3. If present returns `202`, poll `GET /api/v1/integrations/acme-dns01/status/{intentId}` until Agent publication reaches `observation_pending`, terminal success (`observed`), or terminal failure.
4. Call `POST /api/v1/integrations/acme-dns01/check`.
5. Return success only after `propagated=true`.

`CleanUp()` should:

1. Call `POST /api/v1/integrations/acme-dns01/cleanup`.
2. If cleanup returns `202`, poll `GET /api/v1/integrations/acme-dns01/status/{intentId}` until Agent cleanup reaches `cleanup_delivered`, terminal cleanup success (`cleaned`), or terminal failure.
3. Do not treat Agent cleanup delivery as authoritative absence proof; it only means the cleanup can now be verified.
4. Call `POST /api/v1/integrations/acme-dns01/cleanup` again with the same exact TXT value to record cleanup absence proof after Agent delivery.
5. Treat cleanup proof as complete only after the cleanup response reports `providerStatus: "cleanup_observed"` or a status poll reports `cleanupObserved: true` / terminal `cleaned`.
6. Use `cleanupObserved`, not `authoritativeObserved`, for cleanup absence proof. `authoritativeObserved` is challenge TXT present-observation evidence for DNS-01 propagation.

## step-ca Private ACME Flow

1. Create/verify `ca.corp.internal.` A/AAAA records in HexDNS.
2. Configure ACME clients to trust the private CA.
3. Configure the step-ca ACME provisioner to use DNS-01.
4. Use SecureCommKit or a cert-manager webhook to present `_acme-challenge.*` TXT records through Manager API.
5. Ensure the CA resolver path points to HexDNS authoritative/resolver services.

The HexDNS lab does not bundle step-ca. SecureCommKit or a separate certificate-authority lab must provide step-ca, its ACME directory URL, and trust bundle for end-to-end certificate issuance proof.

## Production Transport Requirement

Lab HTTP endpoints are not production posture.

Production SecureCommKit/cert-manager webhook integrations must use:

- HTTPS to Manager API, or
- mTLS to Manager API where enabled by deployment policy.

For L3 lab proof, HexDNS can run the Manager API at `https://hexdns-manager.lab.internal:8443` with lab-only certificates stored outside git under `/tmp/securecommkit-s17d/hexdns-l3-tls/`. The client must validate the server certificate against the lab CA and the certificate SAN must match `hexdns-manager.lab.internal`. If mTLS is enabled, the client must also present a client certificate signed by the configured client CA.

Do not use `insecureSkipVerify`, `curl -k`, or equivalent as proof. Those options are acceptable only for negative diagnostics, never for readiness evidence.

Service account tokens must be stored in the integrating system's secret store and rotated according to the API token policy. Tokens must never be logged, embedded in manifests, or placed in support bundles.

Network handoff requirements:

- Localhost Manager API URLs such as `http://127.0.0.1:18080` are valid only for same-machine developer smoke tests.
- Isolated lab proofs may expose Manager API on a non-loopback lab address using HTTP, but those handoffs must be marked `lab-http-nonlocal`.
- Production SecureCommKit configuration must use an internal DNS name such as `https://hexdns-manager.ops.prod.infra.local`.
- Plain HTTP over a production or shared on-prem network is forbidden.
- See `docs/operations/NETWORK_READINESS.md` for L0 through L4 proof levels, including the Docker network alias profile and production HTTPS/mTLS prerequisites.

## Audit Events

HexDNS writes audit events for:

- DNS-01 present.
- DNS-01 idempotent present.
- DNS-01 cleanup.
- DNS-01 check.
- DNS-01 stale cleanup.
- Provider sync failures.
- Zone-scope authorization denials.

Raw challenge values are redacted from DNS-01 audit event payloads.

Each ACME DNS-01 audit event includes redacted-safe metadata:

- `integration: "acme-dns01"`
- `zone`
- `zoneId`
- `recordName`
- `challenge_fqdn`
- `operation`
- `result`
- `idempotencyKey`
- `actorType`
- `automationOwned`
- `value: "[redacted:dns01-challenge]"`

The raw TXT challenge value, bearer token, Authorization header, and private key material must not appear in audit events, logs, metrics, support bundles, or adapter output.

## Failure Modes

| Failure | Meaning | Operator action |
|---|---|---|
| `ACME_DNS01_ZONE_FORBIDDEN` | Token lacks matching `dns01:zone:<zone>` scope. | Issue a correctly scoped token. |
| `ACME_DNS01_CHALLENGE_INVALID` | Challenge FQDN is not under `_acme-challenge`. | Fix adapter challenge name generation. |
| `ACME_DNS01_TTL_INVALID` | TTL outside 30-300 seconds. | Use a safe ACME TTL such as 60. |
| `ACME_DNS01_TIMEOUT_INVALID` | Propagation timeout outside 1-300 seconds. | Use a bounded timeout such as 120 seconds. |
| `ACME_DNS01_VALUE_NOT_AUTOMATION_OWNED` | Cleanup would touch a manual TXT value. | Investigate manually; do not force-delete through automation. |
| `ACME_DNS01_PROVIDER_SYNC_FAILED` | Manager state changed but provider sync failed. | Check DNS provider health and retry/idempotent cleanup. |

Provider sync failures are redacted. Operators may see the failing operation, zone, record name, provider status, and request ID, but they must not see the raw TXT challenge value.

Propagation succeeds only when the decoded TXT RDATA at the exact challenge owner equals the expected logical value and the configured independent authoritative query observes that value. A prefix, suffix, different owner, non-TXT line, malformed quoted value, or provider-export-only read-back does not count as propagated.

Provider polling is bounded by the requested timeout (capped at 300 seconds by the API). The final polling wait is shortened to the remaining deadline instead of always sleeping the normal two-second interval.

## Troubleshooting

Useful checks:

```sh
curl -sS https://manager.example.internal/readyz
curl -sS https://manager.example.internal/api/v1/integrations/acme-dns01/capabilities
```

Lab-only examples may use HTTP on localhost. Production examples must use HTTPS or mTLS.

To inspect records without exposing challenge values, query by name and avoid logging response bodies in CI:

```sh
curl -sS https://manager.example.internal/api/v1/records/search?q=_acme-challenge&type=TXT
```

## Final Compatibility Statement

HexDNS SecureCommKit compatibility after this integration:

`COMPATIBLE WITH ADAPTER`

This means:

- HexDNS remains the DNS authority and control plane.
- SecureCommKit integrates through Manager API.
- ACME DNS-01 TXT automation is possible without full DNS admin access.
- cert-manager custom DNS01 webhook can be built against this API.
- step-ca private ACME can use DNS-01 with HexDNS records.
- All DNS-01 automation is RBAC-controlled and audited.
