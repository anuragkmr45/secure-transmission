---
title: HexDNS durable workflow scheduler real-API UAT evidence
status: bounded-current-source-uat-accepted
scope: HDNS-T0372 at source commit eaabb6375944191db7272be02d55be41f9663db3
owner_role: Product Manager
last_reviewed_sha: eaabb6375944191db7272be02d55be41f9663db3
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [FRD-WF-006, GA-CONTRACT-001, NFR-MAINT-002, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, TRD-API-004]
related_adrs: [ADR-0023, ADR-0028]
---

# Durable workflow scheduler real-API UAT

## Acceptance and role boundary

HDNS-T0372 is accepted at bounded real-API UAT scope. A fresh Docker project used the real Manager API, Manager PostgreSQL and PowerDNS provider. The browser authenticated through the same-origin BFF opaque-cookie session and exercised schedule and unschedule through the maintained console. A separately restarted Manager worker automatically dispatched a second due request. The compatibility `run-due` scanner was exercised through its public API without a request body.

`Product Manager` is the tracker owner role, not a HexDNS runtime RBAC role. The supported lab journey used a generated bootstrap administrator principal. Its credentials were passed to Playwright through temporary mode-`0600` files and removed before evidence retention. Direct setup/inspection requests used a token only in the Playwright worker; browser workflow mutations carried no `Authorization` header and browser `localStorage` contained no token material.

The accepted result proves the supported lab role journey and a PowerDNS provider `applied` result. It does **not** prove an independently observed authoritative or recursive DNS answer, production scheduler operations, Agent-only writer cutover, multi-node HA, release, RC or GA.

## Accepted journey

Command: `make lab-workflow-scheduler-uat`

Fixed source: `eaabb6375944191db7272be02d55be41f9663db3`

Run: `t0372-eaabb637-1784133700-35849`

1. The harness starts an isolated Manager/PostgreSQL/PowerDNS lab with low-risk auto-approval and scheduling explicitly enabled but the automatic worker disabled.
2. The Playwright worker creates a Manager zone, then uses the guarded direct-apply endpoint to bootstrap the corresponding isolated PowerDNS zone. This is setup only; it is a separate write path from the scheduled record mutation.
3. The browser creates a low-risk request, observes `approved`, schedules it without inline execution, unschedules it and observes the request return to `approved`.
4. The Playwright worker reschedules the request as due and calls the bodyless compatibility `run-due` API. The browser then observes `executed`; the API result reports `provider: powerdns` and one applied item.
5. The harness restarts the Manager with the durable worker enabled.
6. A second browser-created request is scheduled for the next safe minute. The worker claims and executes it automatically, and the browser observes `executed` with the same provider-backed result.
7. The harness removes the credential files, containers, volumes and network, independently verifies zero project resources and writes a no-clobber mode-`0600` JSON record.

The manual phase passed 1/1 and the automatic-after-restart phase passed 1/1. The complete harness took 144 seconds. The worktree status hash was the empty SHA-256 value, and source was unchanged across the run.

## Expected-red findings incorporated

- The first candidate remained `pending_approval` because the base lab Compose file did not forward the low-risk auto-approval setting. The correction adds an explicit environment pass-through whose default remains `false`.
- The next candidate failed provider execution because Manager control-plane zone creation does not create the PowerDNS serving zone. The final harness makes that ownership boundary explicit with a guarded direct-apply setup step. The scheduled record write remains the operation under test.

These are lab-harness corrections. They do not change the scheduler's production defaults or establish one normal writer for production zones.

## Security, recovery and publication boundary

- The browser holds only the BFF session cookie; workflow POST requests have no bearer header, and a local-storage scan rejects token-like keys or bearer values.
- Authoritative Manager authentication, RBAC, idempotency, scheduling state checks and worker claim ownership remain enforced. The harness does not treat UI visibility as authorization.
- `HEXDNS_AUTO_APPROVE_LOW_RISK`, scheduler enablement and worker enablement are opt-in harness settings; their Compose defaults remain fail-closed.
- Cleanup is the UAT recovery mechanism because all changes target new disposable databases and a unique Compose project. No activated production state is rolled back to an older generation.
- The provider result is source-backed execution evidence, not an independent DNS-client observation. The retained JSON explicitly sets `dnsClientAnswerClaim` to `false`.

## Retained evidence

| Evidence | Accepted value |
|---|---|
| JSON path | `.hexdns-airgap-work/workflow-scheduler-uat-evidence/t0372-eaabb637-1784133700-35849.json` |
| JSON mode | `0600` |
| JSON SHA-256 | `9f3075827c3c399b6671efe274b23ac56758caba80f20dc9fe98e89fd824c579` |
| Source fingerprint | `94c965d619bd95fe6978c268dd1057b4eb777bbc1916fe110fd4173312d77bed` |
| Worktree status SHA-256 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| Cleanup | zero containers, volumes and networks |

## Exact frontend non-regression

The explicitly authorized `make frontend-quality-image` and `make frontend-quality-all` gates passed against the same source commit. The aggregate built client and SSR output, linted 180 files with zero errors and 16 warning-class findings, prepared pinned Bun 1.3.5/Playwright 1.60.0/Chromium 148, scanned artifacts and browser output for secrets, and passed 142/142 exact browser contracts with zero skipped, flaky or unexpected outcomes.

Run `t0395-eaabb637-43764` retained mode-`0600` JSON at `.hexdns-airgap-work/frontend-quality-evidence/t0395-eaabb637-43764.json`; its SHA-256 is `f57f9f7d574dc67f93d208f37cd5d8d2ccf5fdefd04024b35ec505be3a4b4bd7`. The source fingerprint is `22a1f63b3df56bf5fcb23d6814cba4c1be606205da8b167b064537feb27f5aec`; the quality image is `sha256:e43a1a5ba0c900cd2e8fcbbd0af599626b23deabc4244b5fe929cb0e8fbbe1a0`; the Manager fixture is `sha256:bf02e703cab6d4a249c4e98884cec75ff8b525df2a87fe2aec59f2b33100f701`; and the PostgreSQL fixture remains `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` on `linux/arm64`. Independent cleanup again found zero labeled containers, volumes or networks.

The aggregate intentionally runs the stable exact contract set; the phase-selected scheduler UAT remains the separate two-case real-API run documented above.

## Evidence

- `scripts/dev/lab-workflow-scheduler-uat.sh`: isolated two-phase runner, protected credentials, exact cleanup and retained record
- `hexdns-console/e2e/specs/workflow-scheduler-uat.spec.ts`: browser/API journey and security/publication assertions
- `deploy/lab/docker-compose.yml`: scheduler and low-risk fixture gates with fail-closed defaults
- `services/manager-api/internal/api/workflow_scheduler.go`: durable worker and compatibility dispatch
- `services/manager-api/migrations/022_durable_workflow_scheduler.sql`: durable jobs, attempts and claims
- `scripts/quality/tests/test_validators.py`: static UAT wiring/security/evidence guard

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIGURATION`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_UAT`.
