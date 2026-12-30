---
title: HexDNS bounded workflow authoritative DNS observation
status: bounded-current-source-uat-accepted
scope: HDNS-T0378 direct PowerDNS UDP and TCP observation at bf0555386460d362113aa3b58a0477cb27e2a370
owner_role: Product Manager
last_reviewed_sha: bf0555386460d362113aa3b58a0477cb27e2a370
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [BRD-STK-003, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, PRD-UX-002, PRD-UX-006, TRD-API-004]
related_adrs: [ADR-0020, ADR-0028]
---

# Bounded workflow authoritative DNS observation

## Result

Exact committed source `bf0555386460d362113aa3b58a0477cb27e2a370` passed the distinct-role T0378 workflow journey and then independently queried the disposable PowerDNS authoritative endpoint over UDP and TCP. Both queries returned the exact applied A value.

This closes only the earlier T0378 direct-authoritative observation gap. It does not prove the target Agent-only publication architecture, dnsdist or Unbound routing, cache propagation, fleet convergence, external reachability, per-zone fencing, forward recovery, production readiness, release readiness or GA.

## Observed path

1. A distinct DNS Admin API-token principal created and submitted two record change requests in a fresh Manager/PostgreSQL fixture.
2. A browser-authenticated Platform Admin approved, scheduled, unscheduled and separately executed the first request, then rejected the second request.
3. Manager persisted one succeeded PowerDNS workflow execution, one applied item, one rejected request and one unapplied item.
4. After the database assertions, the harness derived the exact applied zone, relative name and A value from the fresh Manager PostgreSQL state.
5. The harness queried the disposable PowerDNS endpoint directly:

   ```text
   dig +time=2 +tries=1 +short @127.0.0.1 -p 5300 api-approved.workflow-actions-1784176573704-z114i2.dev.internal. A
   dig +time=2 +tries=1 +short +tcp @127.0.0.1 -p 5300 api-approved.workflow-actions-1784176573704-z114i2.dev.internal. A
   ```

6. UDP and TCP each returned exactly `10.20.30.60`.
7. The browser remained bearer-free: workflow mutations had no `Authorization` header and browser `localStorage` contained no token-like material. The browser used only the opaque BFF session cookie; sensitive tokens remained server-side.
8. Manager logs passed the generated-secret scan, source remained unchanged, and independent cleanup found zero project containers, networks or volumes.

The provider zone was bootstrapped through guarded direct apply as disposable UAT setup. The record under observation was the distinct-role approved workflow mutation, not the setup mutation.

## Evidence boundary

| Classification | Status | Meaning |
|---|---|---|
| `VERIFIED_BROWSER_UAT` | Pass | Distinct requester and approver/operator journey through the real browser/BFF/Manager API |
| `VERIFIED_POSTGRESQL` | Pass | Terminal workflow, decision, item, execution and audit rows asserted in fresh PostgreSQL |
| `VERIFIED_POWERDNS_AUTHORITATIVE_UDP` | Pass | Direct UDP A query returned the exact applied value |
| `VERIFIED_POWERDNS_AUTHORITATIVE_TCP` | Pass | Direct TCP A query returned the exact applied value |
| `UNVERIFIED_DNSDIST_PATH` | Open | The query did not traverse dnsdist |
| `UNVERIFIED_UNBOUND_PATH` | Open | The query did not traverse Unbound |
| `UNVERIFIED_CACHE_PROPAGATION` | Open | No recursive cache or TTL propagation journey ran |
| `UNVERIFIED_FLEET_CONVERGENCE` | Open | No multi-node Agent convergence journey ran |
| `NO_GO_PRODUCT_RELEASE_GA` | Open | This bounded lab observation is not production or release acceptance |

The console continues to state that a Manager success response alone does not prove publication. The harness supplies the separate observation only after the browser and database journey succeeds.

## Expected-red and rejected candidates

- The source validator first failed because the v1 UAT contract had no DNS-client observation. The v2 contract now requires the direct UDP/TCP commands, their order after persisted-state assertion, the exact evidence fields and `dnsClientAnswerClaim: true`.
- The first runtime exposed a PostgreSQL JSON-operator precedence defect in the evidence query. Parenthesizing the JSON extraction corrected the query without weakening assertions.
- A later candidate was rejected by the unchanged-source guard after unrelated index drift appeared during the run. No evidence from that candidate was accepted. The committed-source rerun below is the retained result.

## Retained evidence

| Evidence | Accepted value |
|---|---|
| Workflow UAT run | `t0378-bf055538-1784176533-43861` |
| Workflow UAT JSON | `.hexdns-airgap-work/workflow-actions-uat-evidence/t0378-bf055538-1784176533-43861.json` |
| JSON mode / bytes / SHA-256 | `0600` / `2758` / `b7d9ef3d6cff39ded2b5f9f03f88c04d0eaade6716ce6cd384eee52ac7f290c2` |
| Source fingerprint | `2d3c633da855b354da5495303d456e3f56103c87c6e9c65b7183b9fc64493876` |
| Duration | `52` seconds |
| Browser | `1/1` passed |
| DNS answer | UDP `10.20.30.60`; TCP `10.20.30.60` |
| Cleanup | zero containers, networks and volumes |
| Frontend aggregate run | `t0395-bf055538-44459` |
| Frontend aggregate JSON | `.hexdns-airgap-work/frontend-quality-evidence/t0395-bf055538-44459.json` |
| Frontend JSON mode / bytes / SHA-256 | `0600` / `1777` / `dd12bfea0c45fec20f706cb8078ceea2968352951b8f67f0fd2e969fd0d9c4f1` |
| Frontend aggregate | all 30 migrations; client/SSR build; lint 181 files, 0 errors/16 warnings; 142/142 contracts; scans; exact cleanup |

## Evidence

- `scripts/dev/lab-workflow-actions-uat.sh`: derives the applied record from PostgreSQL and performs exact UDP/TCP PowerDNS queries after the workflow assertions
- `scripts/quality/tests/test_validators.py`: freezes the v2 source and retained-evidence contract
- `hexdns-console/e2e/specs/workflow-actions-uat.spec.ts`: distinct-role browser action separation and bearer-free BFF assertions
- `services/manager-api/internal/api/server.go`: authoritative workflow decision, scheduling and execution handlers
- `services/manager-api/internal/store/workflow_postgres.go`: persisted workflow transitions, items, decisions and audit ledger

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIGURATION`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_UAT`, `DIRECT_AUTHORITATIVE_OBSERVATION`.
