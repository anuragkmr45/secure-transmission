---
title: Source And Evidence Freshness Badge Implementation Candidate
status: in-progress-candidate
scope: HexDNS Version 1 T0445 source and local frontend verification
owner_role: Frontend Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-18
supersedes: []
related_requirements: [PRD-UX-001, FRD-UI-001, TRD-ARCH-006, GA-UX-001]
related_adrs: [ADR-0025, ADR-0029]
---

# Source And Evidence Freshness Badge Implementation Candidate

## Outcome

T0445 has a bounded current-worktree candidate, not completed QA or release acceptance. The console now separates source origin (`api`, `mock`, `static`) from evidence state (`observed`, `stale`, `historical`, `unverified`, `foundation`). Every registered route resolves through an explicit metadata map; an unknown route fails closed to Static / Unverified instead of silently becoming mock or live.

The candidate removes the prior claims that pages were `Live`, `PowerDNS authoritative`, `indexed live`, `change engine live`, `agent heartbeats live`, or backed by a `hash-chained audit log`. The current Manager envelope records when the HTTP response was created, but it does not report when the underlying control-plane or DNS serving state was observed or the freshness window. API-backed operational pages therefore remain Unverified. Audit is Historical. DNSSEC, Secure DNS, identity/integration and security capability pages are Foundation. Static settings are Static / Foundation. Mock API routes are Walkthrough / Unverified and issue no Manager requests.

## Test-first evidence

The new source/freshness contract was registered before the production edit. Its first run failed `0/2`: both API and mock badges lacked `data-evidence`; the API zones badge also exposed the title `Wired to backend API — PowerDNS authoritative`. This was expected-red evidence.

After correction, the focused contract passes `4/4` across API and mock projects. It verifies exact labels and attributes for API / Unverified zones, API / Foundation Secure DNS, Static / Foundation settings, API / Historical audit and Walkthrough / Unverified zones with zero Manager traffic. Pure boundary assertions prove missing or invalid observations are Unverified, the exact freshness boundary is Observed, one millisecond beyond it is Stale, excessive future clock skew is Unverified, and only explicit API / Observed metadata is eligible for a dependent dangerous action.

The mock route contract now crawls all 17 certified routes, requires source plus evidence on each, and passes with zero `/api/v1/` traffic. The Manager-backed page contract and route crawler require both attributes and now pass within the exact approved same-daemon Docker fixture.

## Final bounded local checks

- The current bounded correction adds an explicit runtime type guard for evidence
  metadata. An unknown response label such as `live-serving-state` now resolves
  to `Unverified` rather than being inferred as `Observed` from a timestamp.
- Focused source/freshness API and mock checks, including the unknown-label
  boundary, pass in the Docker aggregate; the aggregate remains 144/144 browser
  contracts with zero skipped, flaky, or unexpected tests.
- `npx tsc --noEmit`, the production client/SSR build, and ESLint pass; lint
  reports 16 existing warning-class findings and zero errors.

The reviewed frontend-quality input fingerprint before documentation-only synchronization is `59dee6f1f16eb1706241977a6d92ee5dcd1d4c6f5e0e135bd7832a3ecd17e6ae`.

Canonical synchronization passes 38 documents plus 12 ADRs, 526 tracker rows with 77 Done and zero Ready, 386/386 traceability mappings, 116/116 validator tests, 179/179 fixed routes, 13/13 version projections, 11/11 Compose renders, secret scan and diff hygiene. The 362 strict runtime-hardening findings remain open.

## Reviewed code boundary

- `hexdns-console/src/components/app/sourceMetadata.ts`: source/evidence schema, explicit route map, fail-closed unknown route, freshness classifier and dangerous-action eligibility.
- `hexdns-console/src/components/app/SourceBadge.tsx`: escaped React text rendering, visible origin/evidence labels and machine-readable attributes.
- `hexdns-console/e2e/specs/source-freshness.spec.ts`: API/mock route, freshness-boundary and fail-closed action assertions.
- `hexdns-console/e2e/fixtures/endpointMatrix.ts`: exact expected source and evidence for every certified API route.
- `hexdns-console/e2e/specs/page-api-contract.spec.ts` and `route-crawler.spec.ts`: Manager-backed badge enforcement.
- `hexdns-console/e2e/specs/mock-mode-contract.spec.ts`: all-route mock crawler with zero Manager traffic.

## Exact-gate result

After explicitly acquiring the repository-approved `postgres:16-alpine` fixture on
the current Docker Desktop linux/arm64 daemon, the user-authorized
`make frontend-quality-image` and `make frontend-quality-all` commands passed at
source `34612b0269889998fd25ab4eececddb895a019f8`. BFF/OIDC custody tests pass
101/101, build and artifact/secret scans pass, lint covers 194 files with zero
errors and 16 warnings, and the aggregate discovers and executes 144/144
browser/API/mock contracts with zero skipped, flaky, or unexpected results. The
quality image is `sha256:0e8b9262b2f19f8fade9ec6da48bbaaeaa15004143e6029c39a56dc4487295a2`.
The retained record is
`.hexdns-airgap-work/frontend-quality-evidence/t0395-34612b02-73662.json` with
SHA-256 `4fc20607b543f5280c8e0918a4b3aab9aaf2c04eea13598aa014e560c9770a42`.

The same current source then passed the full Docker-first lab regression,
including Manager/Agent suites, API fixtures, PowerDNS/Unbound/dnsdist,
workflow, secure Agent, service health, HA, and scheduler QA. Scheduler QA
passed 61/61 scenarios across 41 migrations. Retained scheduler evidence is
`.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-34612b02-1784390088-75407.json`
with SHA-256
`35ca4ada0e2763f8a352172555f7f139da41df0bd91989267d93b2914b7d690d`.
`make lab-down` removed the project containers and network.

Manager endpoints still do not expose canonical observation timestamps and freshness policies for each underlying value, so the UI cannot honestly promote current API data from Unverified to Observed or Stale. The route metadata also does not itself grant authorization: protected mutations remain subject to existing frontend convenience gates and authoritative Manager RBAC. `evidenceAllowsDangerousAction` is fail-closed but is not yet wired as a replacement authorization mechanism.

Canonical per-value observation metadata, independent QA, Product UAT, production attestation and release acceptance remain open. T0445 stays **In Progress**. Product, release and GA remain **NO-GO / UNVERIFIED**.

## Recovery

The candidate changes presentation metadata and frontend tests only. It changes no Manager endpoint, database row, provider call, Agent state or DNS serving generation. To recover from a compatibility defect, roll forward with corrected route metadata and tests. Do not restore invented `live` or `authoritative` claims, unknown-to-mock fallback, or treat a response-created timestamp as serving-state freshness.
