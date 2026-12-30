# Playwright E2E Test Plan

Date: 2026-06-12

## Purpose

This E2E layer certifies the HexDNS Admin Console before human UAT by driving the React/Vite UI in a real browser against the Manager API and lab services. Playwright is used because it is TypeScript-native, has reliable auto-waiting for React state, captures traces/screenshots/videos on failure, and can run API-mode and mock-mode tests from the same test runner.

## Install

From the repository root:

```sh
make e2e-install
```

This installs the Chromium browser used by the default test project. The frontend project declares `@playwright/test` in `hexdns-console/package.json`.

## Environment

Default values:

```sh
E2E_BASE_URL=http://127.0.0.1:6173
E2E_MOCK_BASE_URL=http://127.0.0.1:6174
E2E_API_BASE_URL=http://127.0.0.1:18080
E2E_ADMIN_USERNAME=lab-admin
E2E_ADMIN_PASSWORD=<lab bootstrap password>
```

The Playwright config starts Vite servers automatically:

- API mode: `VITE_HEXDNS_API_MODE=api`
- Mock mode: `VITE_HEXDNS_API_MODE=mock`

`E2E_REUSE_SERVER=true` can be used when intentionally reusing already-running frontend servers. It is off by default to avoid stale-server false positives.

## Make Targets

| Target | Scope |
|---|---|
| `make e2e-smoke` | Minimal mock-mode browser smoke; does not require Manager API. |
| `make e2e-api` | Full API-mode browser suite against a running Manager API. |
| `make e2e-mock` | Mock-mode route/role/source badge smoke. |
| `make e2e-roles` | Role visibility and high-risk action gating tests. |
| `make e2e-critical` | API-mode login, DNS, workflow, fleet, backup, and no-secret journeys. |
| `make e2e-all` | Full API and mock Playwright suite. |
| `make e2e-report-clean` | Removes ignored Playwright reports/results. |
| `make lab-e2e-smoke` | Starts a clean lab, runs critical/role/mock E2E checks, then tears down lab. |
| `make e2e-api-contract` | Strict browser network assertions for every API-backed page. |
| `make e2e-mutation-contract` | Strict browser network/idempotency assertions for exposed high-priority mutations. |
| `make e2e-role-matrix` | Role visibility and high-risk action matrix. |
| `make e2e-mock-contract` | Mock-mode contract proving no Manager API traffic. |
| `make e2e-route-crawler` | Authenticated route crawler for all certified routes. |
| `make e2e-no-secrets` | Rendered-page no-secret scan. |
| `make e2e-full-contract` | Aggregate strict API/mock/role/route/no-secret contract suite. |
| `make lab-e2e-full-contract` | Clean lab wrapper for the aggregate strict contract suite. |

## Coverage

API-mode tests cover:

- Manager login, `/auth/me` session refresh, logout, and protected-route redirect.
- Route smoke coverage for overview, DNS, records, workflows, requests, fleet, nodes, topology, security/compliance, audit, backup/DR, ops, release/UAT, DNSSEC, secure DNS, and settings.
- DNS operations form submission and seeded-zone search.
- Workflow request creation and dangerous lifecycle guards.
- Node/fleet status, enrollment visibility, and node detail rendering.
- Topology HA concepts, replication/TSIG status, and TSIG redaction.
- Security/compliance, audit anchoring/export, backup/DR/support, observability/acceptance, DNSSEC, secure DNS, and integrations foundation surfaces.
- Rendered-page secret exposure checks.
- Browser network proof for every API-backed main route.
- Browser network proof and `Idempotency-Key` checks for exposed high-priority mutations.

Mock-mode tests cover:

- Login without Manager API.
- Demo role selector behavior.
- Sidebar and restricted-route behavior for Platform Admin, DNS Admin, DNS Operator, Auditor, and App Owner.
- Source badges that do not claim live API data in mock mode.

## Test Data

Tests use lab bootstrap credentials and unique timestamped input where creating records or change requests. Destructive production behavior is not exercised. Where the lab/backend intentionally blocks execution or advanced features by default, tests assert guarded or foundation states instead of faking success.

## Artifacts

Playwright output is intentionally ignored:

- `hexdns-console/playwright-report/`
- `hexdns-console/test-results/`
- `hexdns-console/.playwright/`
- generated screenshots/videos/traces

## Limitations

- Chromium is the only browser enabled by default for local/UAT speed. Firefox/WebKit can be added later.
- The create-zone browser test validates form submission and seeded zone search, but does not rely on newly created arbitrary zones becoming visible in the current lab list.
- Advanced foundation areas such as DNSSEC enablement, DoT/DoH activation, TSIG lifecycle mutation, and production deployment execution are asserted as planned/disabled/guarded where that is the intended product state.
- Real multi-role backend login is not available through a safe test-user provisioning API, so multi-role visibility is certified through mock-mode role selection while API traffic is certified with the lab Platform Admin account.
