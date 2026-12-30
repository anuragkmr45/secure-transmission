---
title: Console Fail-Closed SSR and Unknown-Role Implementation Evidence
status: implementation-review
scope: HDNS-T0473 at commit ad51785
owner_role: Frontend Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-17
related_requirements: [PRD-ROLE-003, PRD-SAFE-003, FRD-UI-002, TRD-SEC-003]
related_adrs: [ADR-0029]
---

# Console Fail-Closed SSR and Unknown-Role Implementation Evidence

## Outcome

Commit `ad51785` removes the API-mode Platform Admin fallback before Manager session and actor resolution. Raw server rendering now emits only a neutral session boundary. A missing, malformed, or unknown Manager role cannot mount the application shell, navigation, search, route children, or the ordinary forbidden panel. A recognized authenticated role still receives its permission-scoped console after actor resolution. Mock mode retains its explicitly isolated Platform Admin walkthrough default.

Manager RBAC is unchanged and remains authoritative. This is a presentation and pre-hydration content-exposure correction; it does not grant, revoke, or replace a Manager permission.

## Expected-red evidence

Before the implementation, source-bound run `t0395-32db81ad-75313` reached the dedicated SSR security test and failed because `/security` did not render the required `data-testid="session-boundary"`. The pre-change actor test also expected an unknown role to reach the ordinary route forbidden panel. Failed runs do not retain accepted JSON evidence.

## Implemented boundary

- `hexdns-console/src/lib/role.tsx` uses `unmapped` as the API-mode pre-resolution and missing-actor role. Only mock mode reads `hexdns.demoRole` or defaults to Platform Admin.
- `hexdns-console/src/components/app/AppShell.tsx` renders a neutral boundary for loading and unauthenticated states. An authenticated but unmapped role receives a dedicated safe panel and may only sign out.
- `hexdns-console/server/csp-security.test.mjs` inspects raw production SSR HTML and rejects the application shell, search, and privileged Identity content before session resolution.
- `hexdns-console/e2e/specs/actor-contract.spec.ts` proves delayed actor resolution remains neutral, malformed actor data never transiently mounts the application shell, and an unknown role receives no shell, navigation, search, or route child.

## Accepted implementation and regression evidence

`make frontend-quality-all` run `t0395-32db81ad-77049` passed:

- all 40 Manager migrations;
- PostgreSQL BFF integration 11/11;
- focused BFF/OIDC tests 47/47;
- client and SSR builds;
- dedicated catastrophic-error tests 2/2 and CSP/SSR tests 6/6;
- lint over 188 files with zero errors and 16 warnings;
- exact API/mock browser contracts 143/143 with zero skipped, flaky, or unexpected results;
- artifact and browser-secret scans, source verification, version parity, and exact-project cleanup.

Retained evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-32db81ad-77049.json`

- evidence SHA-256: `0ac5ba49a15a92daf95f54ef3bf368c5327bccb3b2596f99e1c2eda0939fd299`
- source fingerprint: `050cee5a616263145dd4e26ff77cfc9a30ff76496b7edd7258d69f2695ef2fad`
- quality image: `sha256:cf060d50b59a18359313f4e769d178cb9cf6e6bdb2037d89e438dfa151708b08`
- Manager image: `sha256:bebd327f67ea45e077415621e48cdd3506e188250d2748158ed73f387c777146`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- platform: `linux/arm64`

The complete `make test-unit`, `make test-security`, strict route/version/Compose contracts, and `make test-regression` gates also passed. The regression lane covered live PowerDNS, Unbound, dnsdist, workflow publication, signed leased Agent delivery, service health/restart, two-site HA, and 61/61 scheduler scenarios. Scheduler evidence `t0370-32db81ad-1784266275-84159` has SHA-256 `abd4b38c5ff9abb776ea2daf098f879331982e5931df59c6ad987eb2324b9ca1` and zero run-owned resources.

## Review boundary and remaining work

This evidence is same-developer, same-daemon implementation/regression evidence. It is not independent QA/UAT, a live Keycloak role-lifecycle test, or T0398 clean-target offline qualification. Independent QA must still exercise every supported real role, a disabled/failed client bundle, session expiry/logout transitions, custom/live-object roles, and direct Manager 403 behavior. T0388 security acceptance and broad role UAT remain open. Product, release, and GA status remains `NO-GO / UNVERIFIED`.

## Rollback

If the presentation boundary regresses, revert `ad51785`, disable affected privileged console routes, retain authoritative Manager RBAC, and roll forward with corrected SSR tests. No Manager database, PowerDNS, Agent, certificate, or DNS serving state is changed by this implementation.
