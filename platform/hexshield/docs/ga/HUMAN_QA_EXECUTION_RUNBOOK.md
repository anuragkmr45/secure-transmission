# HexShield Human QA Execution Runbook

Status: AS_BUILT_QA_EXECUTION_REFERENCE
Owner: HexShield engineering
Last verified date: 2026-08-05
Verification method: `npm run qa:human:readiness`, API contract validation, tracker validation, secret scan, and whitespace check.

This runbook is the QA entrypoint for the current HexShield application. It is written for a human QA operator who needs to test the complete local HexShield-owned surface without depending on live HexDNS.

## Scope

Human QA may execute and sign off:

- Control-plane API health, readiness, authentication, session, CSRF, application onboarding, certificate requests, manual DNS, activation, probe ingestion, policy, identity, operations, metrics, and dashboard rendering.
- Docker local runtime for PostgreSQL, API, worker, step-ca fixture path, HexDNS DNS-01 fixture, Envoy gateway, xDS, SDS, backend mTLS, probe, Keycloak fixture/runtime, OPA fixture/runtime, Prometheus, Grafana, Alertmanager, OpenTelemetry, backup/restore, HA, release integrity, failure regression, and browser checks.
- CLI workflows already marked `DONE_DEV_VERIFIED` in the tracker.
- Fixture and manual DNS workflows, provided evidence labels stay distinct from live HexDNS evidence.

Human QA must not sign off:

- Live HexDNS DNS-01 proof until the live endpoint, scoped credentials, trust material, and approved test domains exist.
- Automated HexDNS application-record deployment until approved live HexDNS endpoint, scoped credentials, trust material, safe domains, gateway target, and Agent-publication evidence are supplied. The dedicated contract is pinned locally, but that is not live evidence.
- Production hardware key custody until a site-approved provider and acceptance artifact exist.
- Production Keycloak, OPA, HA, DR, telemetry retention, paging, release signing, provenance, or performance targets without the corresponding production-owner evidence.
- UAT unless an authorized product/user owner performs and signs UAT separately.

## Prerequisites

Use a disposable local or lab environment only.

Required local inputs:

- Node.js version accepted by `package.json`.
- Docker and Docker Compose when running runtime smokes.
- No production credentials.
- No production DNS zones.
- No raw private keys, bearer tokens, session cookies, passwords, or raw DNS-01 TXT values copied into notes or evidence.

Recommended first checks:

```bash
git status --short --branch
npm run tracker:validate
npm run api:contract:check
npm run qa:human:readiness
npm run qa:production:preflight
npm run secret-scan
git diff --check
```

Record the starting branch, commit, dirty files, Node version, Docker version, Compose version, and all skipped or blocked tests.

## Execution Order

Run QA in this order. Stop only for a failed prerequisite, unsafe evidence handling, or a failure that prevents later steps from producing meaningful evidence.

1. Documentation and contract orientation

   Read `docs/README.md`, `docs/overview/HEXSHIELD_MASTER_CONTEXT.md`, `docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md`, `IMPLEMENTATION_STATUS.md`, `WORK_QUEUE.md`, and `docs/api/README.md`.

2. Public API contract QA

   Read `docs/api/CONTROL_PLANE_API_CONTRACTS.md`, `schemas/hexshield-control-plane.openapi.json`, and `schemas/hexshield-api-surface.manifest.json`.

   Execute:

   ```bash
   npm run api:contract:check
   npm run api:qa:sequence
   npm run api:negative
   npm run api:frontend-handoff
   ```

3. Control-plane backend QA

   Execute the documented sequence in `docs/api/CONTROL_PLANE_API_CONTRACTS.md`:

   - Bootstrap.
   - Fixture authentication.
   - Application onboarding.
   - Certificate lifecycle request and inventory.
   - Manual DNS request and independent observation.
   - Activation and probe result ingestion.
   - Dashboard and operations reads after every mutation.

4. Envoy, xDS, SDS, backend mTLS, and probe QA

   Use `docs/runbooks/CONTROL_PLANE_CORE.md` as the runtime authority. Execute the CP3 aggregate when Docker runtime is available:

   ```bash
   npm run cp3:qa-public-interface-smoke
   ```

   Preserve the command output as developer/runtime evidence until a human QA signer reviews and signs it.

5. Identity, policy, and certificate lifecycle QA

   Execute focused local gates:

   ```bash
   npm run cp4:auth-smoke
   npm run cp4:runtime-policy-smoke
   npm run cp4:identity-dashboard-smoke
   npm run cp5:renewal-scheduler-smoke
   ```

   Add Docker/runtime gates when the local environment supports them:

   ```bash
   npm run cp4:keycloak-runtime-smoke
   npm run cp4:opa-runtime-smoke
   npm run cp4:opa-bundle-rollout-smoke
   npm run cp5:renewed-sds-runtime-smoke
   ```

6. Operations, recovery, and release QA

   Execute:

   ```bash
npm run qa:production:preflight
   npm run cp6:failure-regression-smoke
   npm run cp6:release-regression-smoke
   npm run cp7:automated-qa-smoke
   npm run cp7:evidence-readiness-smoke
   ```

   Add runtime operations checks when Docker is available:

   ```bash
   npm run cp6:prometheus-runtime-smoke
   npm run cp6:grafana-alerts-smoke
   npm run cp6:alert-delivery-smoke
   npm run cp6:otel-runtime-smoke
   npm run cp6:telemetry-export-smoke
   npm run cp6:backup-restore-smoke
   npm run cp6:ha-runtime-smoke
   npm run cp6:release-integrity-smoke
   ```

7. Browser and dashboard QA

   Follow the [browser QA matrix](CLIENT_UI_QA_REFLECTION.md#qa-matrix) and
   [form routes](../api/FRONTEND_API_HANDOFF.md#current-frontend-shape).
   In an authorized disposable lab, register a test application and check
   its persisted state after a reload. Verify that invalid input is
   actionable and a denied action leaves the state unchanged. Check
   certificate and DNS progress separately from final activation. Record
   any unavailable integration as a limitation of the run.

   Execute:

   ```bash
   HEXSHIELD_DASHBOARD_FIXTURE=true npm run cp3:dashboard-accessibility-smoke
   HEXSHIELD_DASHBOARD_FIXTURE=true npm run cp3:dashboard-workflow-smoke
   ```

   If Playwright and Docker runtime are available, run the browser suite documented by `docs/runbooks/CONTROL_PLANE_CORE.md`.

8. Final local regression

   Execute:

   ```bash
   npm test
   npm run lint
   npm run build
   npm run secret-scan
   npm run tracker:validate
   npm run qa:human:readiness
   git diff --check
   ```

## Evidence Package

The QA evidence package must contain:

- Run ID.
- Tester identity and role.
- Date, branch, and commit.
- Environment classification: fixture, manual, local runtime, live external, production, or human signoff.
- Commands executed.
- PASS, FAIL, SKIPPED, BLOCKED_EXTERNAL, NOT_APPLICABLE, or QA_PENDING for each sequence.
- Redacted request and response samples for API tests.
- Browser screenshots or notes only if they contain no secrets.
- Docker service list and cleanup result when runtime smokes are used.
- Tracker rows reviewed.
- Defects filed.
- Explicit non-claims.

Do not store raw bearer tokens, session cookies, private keys, passwords, ACME account keys, DNS-01 TXT values, production endpoints, or production application data in QA evidence.

## Signoff Rules

`QA_FULL` may be claimed only when:

- The human QA signer is identified.
- The exact commit and environment are recorded.
- Required local and runtime checks pass or are explicitly accepted as skipped with a reason.
- Live HexDNS, production custody, and production approvals are either completed with evidence or explicitly excluded from the QA scope.
- UAT remains separate unless a UAT owner signs it.

Developer-run evidence remains `DEV_FULL` or `QA_PENDING`; it is not human QA signoff.

## External Gates

The following remain external or human gates and must stay visible in QA reports:

- Live HexDNS DNS-01 proof.
- Released HexDNS application-record compatibility including exact removal and tombstones, with production site evidence.
- Agent DNS-01 publication evidence where applicable.
- Production key custody approval.
- Production Keycloak governance evidence.
- Production OPA rollout evidence.
- Production HA, DR, telemetry retention, paging, signing, provenance, and performance target approval.
- Independent UAT.

## Cleanup

After runtime QA:

```bash
npm run dev:clean
git status --short
```

Remove only project-scoped temporary files. Never run global Docker prune commands as part of HexShield QA.
