# HexShield Client And UI QA Reflection

Status: AS_BUILT_UI_QA_REFERENCE
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Checked form handlers, route names and test coverage against the API service, REST handoff and HexDNS evidence.

This document defines the current UI/client QA scope for HexShield. It separates implemented server-rendered operator workflows from future browser-side frontend code.

## Current Dashboard Shape

The current HexShield dashboard is served by:

```text
GET /dashboard
```

It is server-rendered from persisted API state. Operator mutations use normal server-posted HTML forms back to the API service:

- No browser-side `fetch` calls.
- No XHR mutation workflow.
- Browser forms cover onboarding, application lifecycle actions, certificate requests, access and session operations, and HexDNS credential setup and validation.
- DNS observation and probe evidence remain public API/runtime workflows rather than browser-side JavaScript calls.
- No direct browser calls to xDS, SDS, PostgreSQL, HexDNS fixture, Envoy admin, worker-control endpoints, Keycloak admin APIs, OPA admin APIs, or Docker services.

The public REST API and server-rendered dashboard routes remain the frontend boundary for any future richer console.

## Browser-Testable Surface

Human QA can test the dashboard for:

- Overview navigation.
- Applications view.
- Add Application form.
- Application detail action forms.
- Certificates view.
- Gateways view.
- Access Policies view.
- Users and Devices view.
- Operations view.
- Audit view.
- Settings view.
- HexDNS Integration view at `/dashboard/integrations/hexdns`. Test setup only with authorized lab credentials and protected file storage. Verify that the result reports status without returning the credential.
- Manual DNS instruction rendering.
- Activation timeline rendering.
- Technical evidence drawer labels.
- External blocker visibility.
- Safe status text.
- Responsive layout.
- Keyboard navigation.
- Visible focus.
- No status conveyed only by color.
- No visible secret markers.

Fixture browser checks:

```bash
HEXSHIELD_DASHBOARD_FIXTURE=true npm run cp3:dashboard-accessibility-smoke
HEXSHIELD_DASHBOARD_FIXTURE=true npm run cp3:dashboard-workflow-smoke
```

Runtime browser checks require the Docker runtime state described in `docs/runbooks/CONTROL_PLANE_CORE.md`.

## API-Only Workflows

Use API or service-level tests for manual DNS request and observation
submission, authenticated probe target and result processing, and the
structured policy, session and metrics responses. The dashboard can show
related state without exposing the internal service interfaces.

Exercise the creation and certificate forms separately in a browser.
Check validation feedback, access denials, duplicate domain handling and
the persisted status after a successful submission. Test JSON request
format, idempotency conflicts and response codes via the REST contract.
See the [frontend handoff](../api/FRONTEND_API_HANDOFF.md) and
[contract cards](../api/CONTROL_PLANE_API_CONTRACTS.md).

## Frontend Questions

Frontend teams should treat these answers as the current contract:

- Use the server-rendered dashboard for the current UI. A separate frontend client should obtain its data from the public REST API.
- Retain `Idempotency-Key` per user retry for mutating requests.
- Send `x-csrf-token` for protected mutations after fixture or OIDC session establishment.
- Render `202` responses as pending workflows and poll the documented follow-up endpoint.
- Render manual DNS as operator-applied and independently verified, not automated by HexShield.
- Render fixture evidence as `TEST_FIXTURE_ONLY`.
- Render live HexDNS blockers as external gates.
- Do not display backend addresses as user-facing DNS targets.
- Do not display private key references, raw key bytes, bearer tokens, session cookies, ACME account keys, DNS-01 TXT values, client secrets, or production credential paths.

## Redaction Requirements

Dashboard, frontend, logs, screenshots, and QA notes must not expose:

- Raw DNS-01 TXT values.
- Private keys.
- Bearer tokens.
- Authorization headers.
- Session cookies.
- Passwords.
- Client secrets.
- ACME account keys.
- Production credential paths.
- Sensitive infrastructure details.

Allowed technical display fields include:

- Application ID.
- Application generation.
- Domain.
- DNS mode.
- DNS state.
- Gateway ID.
- Certificate version.
- Certificate serial.
- xDS version.
- SDS version.
- OPA bundle version.
- Policy digest.
- Correlation ID.
- Safe blocker code.

## HexDNS UI Impact

HexShield does not require the HexDNS UI for current local QA.

For manual DNS, the operator applies the exact record in the authorized DNS
system. Check public API state and independent authoritative observation.
For managed DNS, validate the separate Manager capabilities and reconcile
the specific record. Capability validation alone confirms no DNS change.

HexShield must not depend on:

- HexDNS generic record CRUD as an application-record substitute.
- Direct PowerDNS access.
- Direct HexDNS PostgreSQL access.
- Zone-file writes.
- Broad DNS admin permission.

## QA Matrix

| Area | Current QA method | Status |
| --- | --- | --- |
| Dashboard rendering | Browser smoke and visual/manual review | Ready for human QA |
| Dashboard mutations | Submit the [documented forms](../api/FRONTEND_API_HANDOFF.md#current-frontend-shape) and verify resulting state | Ready for human QA |
| Application onboarding | Add Application form and separate REST sequence | Ready for human QA |
| Certificate request | Browser form, public REST and worker evidence | Ready for human QA |
| Manual DNS | Operator instructions and independent observation | Ready for human QA |
| HexDNS credentials | Protected storage and separate Manager capability checks | Requires authorized lab setup |
| Live HexDNS DNS-01 | Review [bounded local evidence](../runbooks/LIVE_HEXDNS_QA.md#current-bounded-local-lab-evidence) | Production BLOCKED_EXTERNAL |
| Managed application DNS | Scoped requests and observation, exact removal and tombstone checks | Released contract and site acceptance pending |
| xDS/SDS | Internal runtime contracts and Docker smokes | Ready for human QA |
| Backend mTLS | Docker smokes and probe evidence | Ready for human QA |
| Keycloak/OPA | Local runtime/fixture smokes | Ready for local human QA; production approval pending |
| UAT | Human product/user signoff | QA_PENDING |

## Acceptance Notes

A UI pass requires accessible and responsive pages, working server-posted forms, redacted results and consistency with persisted state. Record the tested profile and browser. Independent QA and UAT need separate signoff.
