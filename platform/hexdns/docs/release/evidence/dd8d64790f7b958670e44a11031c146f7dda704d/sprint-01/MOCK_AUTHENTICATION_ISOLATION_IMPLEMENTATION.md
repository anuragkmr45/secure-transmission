---
title: Mock Authentication Isolation Implementation Candidate
status: in-progress-candidate
scope: HexDNS Version 1 T0443 source and local frontend verification
owner_role: QA Lead
last_reviewed_sha: 4d25d551108767f7bee0febd46833d6c2cb20358
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [PRD-FUNC-002, FRD-AUTH-004, TRD-ARCH-006, TRD-COMP-001, GA-UX-001]
related_adrs: [ADR-0029]
---

# Mock Authentication Isolation Implementation Candidate

## Outcome

T0443 has a bounded current-worktree candidate, not completed QA or release acceptance. Development servers retain an explicit walkthrough mode. Production builds default to API mode and fail before bundling if mock authentication/data is enabled, if `VITE_HEXDNS_API_MODE` conflicts with `VITE_HEXDNS_USE_MOCKS`, or if either variable is invalid. Error messages identify the variable/contract but do not echo rejected values.

Runtime resolution applies the same strict values. API mode has no role selector or demo-auth fallback. Mock login, deep-link navigation and refresh create no `hexdns.sessionToken` and issue no `/api/v1/` requests. The existing top-bar source indicator remains persistent after mock login.

## Test-first evidence

Before the production edit, this command incorrectly exited zero and produced a production bundle:

```text
VITE_HEXDNS_API_MODE=mock VITE_HEXDNS_USE_MOCKS=true npm run build
```

That expected-red run established the build defect. After the correction, the same case fails with `production console builds cannot enable mock authentication or data`. Consistent API mode and the no-variable production default build successfully. The default build was served locally and inspected with Chromium: `Manager API auth` was visible, the mock role-selector count was zero, and merely opening login made zero Manager requests.

The final build-negative matrix also proves:

- API mode plus `USE_MOCKS=true` fails as conflicting configuration;
- an invalid mode fails as neither `api` nor `mock`;
- an invalid boolean fails as not explicit;
- neither deliberately distinctive rejected value appears in command output.

The first API/mock browser run passed the mock case. Its API case failed only because the test initially prohibited the then-existing unauthenticated read issued by a `/zones` deep link. Review bounded that candidate to an unauthenticated `GET` with no authorization header or mutation. A later B0009 intercepted aggregate showed that the current auth guard now redirects the same deep link without contacting Manager at all, making the permissive assertion obsolete. The test now requires zero Manager requests; the focused suite passes 2/2 across API and mock projects. No production authentication code changed during this assertion correction.

## Final bounded local checks

- `npx playwright test e2e/specs/mock-isolation.spec.ts`: 2/2 passed across API and mock projects;
- impacted actor/Audit/DNSSEC/Backup/Secure DNS/Resolver/Integrations/token/compliance/Fleet/Topology/Security/Ops/record/request/workflow API regression: 69/69 applicable cases passed with the mock-only Resolver case skipped;
- complete configured mock project: 21/21 applicable cases passed with two opposite-project cases skipped; the stale legacy source assertion now targets `data-source=mock` on the explicit source badge rather than the unrelated evidence-status label;
- `npx tsc --noEmit`: passed;
- `npm run lint`: exited zero with 21 existing warning-class findings and no errors;
- default production build: client and SSR passed;
- explicit consistent API production build: client and SSR passed;
- default production Chromium inspection: Manager auth visible, zero mock role selectors, zero login-page Manager requests;
- four unsafe configuration builds: all exited nonzero with expected value-redacted errors.

Canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 77 Done and zero Ready, 386/386 traceability mappings, 116/116 validator tests, 179/179 fixed routes, 13/13 version projections, 11/11 Compose renders, secret scan and diff hygiene. The 362 strict runtime-hardening findings remain open. The reviewed frontend-quality input fingerprint is `c817b7a00f01f46ca78089398b2ad3eae92665f653908be3bd17128bba1c1cc7`.

## Reviewed code boundary

- `hexdns-console/src/lib/api/config.ts`: strict runtime boolean/mode parsing, conflict detection, development mock default and production API default.
- `hexdns-console/vite.config.ts`: pre-build mode validation and production mock rejection using the supported Lovable object/plugin form.
- `hexdns-console/e2e/specs/mock-isolation.spec.ts`: both-project login/deep-link/refresh/token/traffic assertions.
- `hexdns-console/playwright.config.ts`: stable registration in API and mock projects.
- `hexdns-console/package.json`: focused command and maintained full-contract registration.
- `hexdns-console/.env.example`: explicit development/training-only warning.

## Exact-gate result

After acquiring and approving the exact `linux/arm64` fixture IDs, the user-authorized `make frontend-quality-image` and `make frontend-quality-all` commands passed against committed source `34f28e317969f03b3b96edd863028674b7647ed3`. The aggregate discovered, expected, and executed 136/136 browser contracts with zero skipped, flaky, or unexpected results, including API/mock isolation and the production build guards. Build, lint, scans, source verification, and exact cleanup also passed. The retained record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-34f28e31-88130.json` with SHA-256 `48f80eae741f063301a8cfb69dffb489ffea6aaac79e7c9d90a90b7ec1c3229e`.

Independent QA, Product UAT, production attestation and release acceptance remain open. T0443 stays **In Progress**. Product, release and GA remain **NO-GO / UNVERIFIED**.

## Committed-source refresh

Commit `4d25d55` makes the mock boundary explicit in the runtime code: role
persistence, synchronization and capability selection now use `isMockMode()`
directly, and the login route no longer writes the demo-role key itself. API
mode derives the role from the Manager actor and has no browser role-storage
path; `hexdns.demoRole` remains a non-sensitive, mock-only walkthrough
convenience.

The authorized Docker-first `make frontend-quality-image && make
frontend-quality-all` run at committed source
`4d25d551108767f7bee0febd46833d6c2cb20358` (`t0395-4d25d551-8685`) passed
fresh-PostgreSQL BFF custody `16/16`, BFF/OIDC/TLS `108/108`, client/SSR
builds, lint across 196 files with zero errors and 16 warnings,
artifact/browser-secret scans, exact cleanup, and all `144/144` API/mock
browser contracts with zero skipped, flaky or unexpected results. Retained
evidence is
`.hexdns-airgap-work/frontend-quality-evidence/t0395-4d25d551-8685.json` with
SHA-256 `1f4e74ce2b2a29823e732c77419286b9c7bfd2f242de4330e150ae212cd46cca`.
Its source fingerprint is
`4edfbeec3d3782a41db325b731200755302dabf9edda664d331e9141e38c7088`; the
quality image is
`sha256:a8426964c38fcd170a2b567cf4d05bad6838a1bc0b196b197457955f5790366a`.

This is current-source same-daemon ARM64 evidence. Independent QA/UAT,
production attestation, clean-target `HDNS-T0398`, and release acceptance
remain open; product, release and GA remain **NO-GO / UNVERIFIED**.

## Recovery

The candidate changes frontend build/runtime mode selection and tests only. It changes no Manager endpoint, database row, provider call, Agent state or DNS serving generation. To recover from a compatibility defect, roll forward with a corrected API-mode bundle or development-only mock configuration. Do not restore production mock bundles, permissive invalid-flag parsing, conflicting mode precedence or implicit demo authentication in API mode.
