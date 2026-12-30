# HexShield Frontend API Handoff

Status: AS_BUILT_QA_REFERENCE
Last reconciled: 2026-12-23

## Current frontend shape

The [API service](../../services/api/server.js) hosts the server-rendered
dashboard at `GET /dashboard`. Its pages display persisted state. Browsers
submit HTML forms to the same service. A separate REST client can use the
[public API](CONTROL_PLANE_API_CONTRACTS.md) for automation. The mapping below
describes the data behind each page without implying browser-side JSON requests.

| Dashboard task | Server route |
| --- | --- |
| Register an application | `POST /dashboard/applications` |
| Update, enable, disable, delete or reconcile | `POST /dashboard/applications/{id}/{action}` using the corresponding action name |
| Request a certificate | `POST /dashboard/applications/{id}/certificates` |
| Manage local users or revoke sessions | `POST /dashboard/identity/local-users` and `POST /dashboard/identity/sessions/revoke` |
| Configure and check HexDNS access | `POST /dashboard/integrations/hexdns/credentials` and `POST /dashboard/integrations/hexdns/validate` |

Forms are subject to the configured access controls. The integration page
separates the DNS-01 credential from the application-record credential.
Validation checks the configured Manager capabilities. It does not publish a
record or verify end-to-end activation. Keep credential values out of browser
storage, screenshots, logs and QA evidence.

## Page-to-endpoint mapping

| Page/section | API data source | Expected display |
| --- | --- | --- |
| Overview | Applications, certificates, activations, operations, identity | Counts, DNS mode, certificate risk, gateway/policy health, blockers. |
| Applications | `GET /api/v1/applications`, `GET /api/v1/applications/{id}` | Domain, status, DNS, gateway, backend identity, probe, next action. |
| Onboarding | Application, certificate, manual DNS, activation state | Eight-step lifecycle with persisted state. |
| DNS actions | Manual DNS request and observation events | Exact RRset, gateway target, TTL, generation, correlation ID, manual-mode limitation. |
| Certificates | `GET /api/v1/certificates` | Lifecycle status, issuer, serial, expiry, next safe action. |
| Access Policies | Policy runtime, policy audit, identity summary | Mode, bundle, digest, decision counts, live-OPA evidence state. |
| Users and Devices | Identity summary, identity session revoke | Session and managed/revoked-device counts; protected operator revoke-all action by user ID or OIDC subject. |
| Operations | Activations, operations summary, metrics | Activation timeline, outbox state, audit counts, runtime metrics. |
| Audit | Activation and policy evidence currently exposed by API | Safe event counts and technical evidence references. |
| Settings | Auth configuration and documented external blockers | Auth mode, DNS mode, fixture/manual/live limitations. |

## Recommended onboarding request sequence

The following REST workflow uses manual DNS and an authenticated test profile.
Check the [API contracts](CONTROL_PLANE_API_CONTRACTS.md) for request fields,
permissions and required approvals.

1. `GET /healthz`
2. `GET /readyz`
3. `GET /api/v1/auth/config`
4. Authenticate using the configured local or OIDC login. Use fixture login only in its isolated test profile.
5. Read `GET /api/v1/auth/session` and `GET /api/v1/applications`.
6. Register with `POST /api/v1/applications` using a new `Idempotency-Key`. Read `GET /api/v1/applications/{id}` and track the current generation.
7. Request the application record with `POST /api/v1/applications/{id}/dns/manual-request`. The operator applies the specified record to point the hostname at the approved gateway.
8. Submit `POST /api/v1/applications/{id}/dns/manual-observations`. The server checks the configured trusted observer. A caller's assertion alone cannot advance the workflow.
9. Inspect `GET /api/v1/certificates`. DNS observation can requeue pending automatic certificate work. If an explicit request is needed, submit `POST /api/v1/applications/{id}/certificates` with a fresh `Idempotency-Key`. Monitor the existing request instead of repeatedly creating new ones.
10. Poll `GET /api/v1/applications/{id}/activation` with a bounded timeout. The authenticated probe verifies the deployed route and submits its own result.
11. Re-read the application, activation, certificate and dashboard state. On failure, report the failing step and correlation ID without collecting credentials.

For managed application DNS, see the
[implementation and contract limits](CONTROL_PLANE_API_CONTRACTS.md#managed-application-dns).
The current OpenAPI document covers the manual DNS operations. A pending record,
issued certificate or gateway acknowledgement alone is insufficient.
Display `ACTIVE` only after the control plane persists the successful activation
for that generation, including the independent probe result.

For incident response, an authorized operator can use
`POST /api/v1/identity/sessions/revoke` with a new idempotency key and the
required CSRF protection, then recheck the identity summary.

## Request rules

- Use `application/json` for JSON bodies.
- Use canonical `snake_case` fields.
- Preserve the same `Idempotency-Key` when retrying the same mutation.
- Never reuse an idempotency key for a changed request body.
- Send `X-Correlation-Id` when the UI has a workflow correlation ID.
- Send `x-csrf-token` for unsafe requests when CSRF is enabled.
- Keep session and CSRF cookies in the browser cookie jar.
- Do not display revoked session IDs or echo OIDC subjects from the revoke response; show only the returned count and target type.
- Never store bearer tokens, private keys, DNS-01 values, or client secrets in browser storage.
- Treat `202` as accepted/asynchronous, not completed.
- Poll state endpoints with bounded backoff and stop on terminal success or failure.

## State and next-action rendering

The UI must render these states as distinct:

`VALIDATED`, `DNS_MANUAL_ACTION_REQUIRED`, `DNS_OBSERVED`, `REQUESTED`,
`ISSUING`, `ISSUED`, `FAILED`, `EXTERNAL_PROBE_PASSED`, and `ACTIVE`.

The UI must display a human-readable next action and preserve the technical
status for expansion. Fixture-only and manual DNS limitations must be visible.

## Error handling

| Status | Frontend behavior |
| --- | --- |
| `400` | Show validation detail; do not retry unchanged. |
| `401` | Refresh session state or redirect to login. |
| `403` | Show authorization, MFA, device, policy, or CSRF action. |
| `404` | Show missing resource or stale navigation state. |
| `408` | Retry once with the same idempotency key where safe. |
| `409` | Show conflict and reload current resource; never silently overwrite. |
| `413` | Show body-size guidance. |
| `415` | Correct content type. |
| `422` | Show failed domain, DNS, certificate, or probe validation. |
| `500` | Show a correlation ID and operational failure state. |
| `503` | Show dependency unavailable and preserve retry state. |

All displayed error messages must remain free of private keys, credentials,
raw DNS-01 values, bearer tokens, and Authorization headers.

## Frontend QA questions answered

- Which endpoint initializes a page? The mapping table above.
- Which actions change state? Examples include application lifecycle actions, certificate requests, DNS requests and observations, credential setup, authentication, session revocation and probe ingestion. Probe ingestion belongs to the authenticated probe service.
- Which calls require polling? Certificate inventory and activation state after asynchronous operations.
- Which interfaces stay private? The browser must never access xDS, SDS, probe control, the HexDNS fixture, Envoy admin or the database directly.
- How is manual DNS represented? `MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION`, with explicit operator instructions and limitations.
- How is fixture mode represented? Fixture evidence and `fixture` markers; it must never be labeled live.
- How is live HexDNS represented? Label published lab observations separately from production status. Require evidence for the selected site and application generation.
- How should sessions be handled? Server-side BFF cookies plus CSRF cookie; no token storage in JavaScript.
- How should duplicates be handled? Reuse the same idempotency key for the same request and reload on `409`.
- What is the completion signal? A persisted independent probe result with `ACTIVE` status.

## Browser acceptance

Browser QA must verify:

- Desktop and mobile layout.
- Keyboard navigation and visible focus.
- Accessible section and table labels.
- Status text that is not color-only.
- No duplicate IDs or content overlap.
- Safe rendering of evidence and error states.
- Manual DNS disclosure.
- Server-posted application and certificate forms, validation errors, denied actions and safe retry behavior.
- Session expiry and logout behavior.
- No browser access to internal control endpoints.
