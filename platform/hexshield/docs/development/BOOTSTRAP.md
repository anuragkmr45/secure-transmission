# HexShield Development Bootstrap

Status: AS_BUILT_DEVELOPMENT_REFERENCE
Owner: HexShield engineering
Last verified date: 2026-07-28
Verification method: Current tracker/status review, local npm gates, API contract reconciliation, evidence-readiness validation, and Docker/runtime smoke records.

## Start Here

1. Read the [README](../../README.md) and [product overview](../architecture/HEXSHIELD_PRODUCT_CONTEXT.md).
2. Use the [source map](../architecture/HEXSHIELD_CODE_STRUCTURE.md) to find the relevant service, CLI command or module.
3. Check [implementation status](../../IMPLEMENTATION_STATUS.md), the [work queue](../../WORK_QUEUE.md) and [SDK scope](NODE_SDK_DEFERRED_SCOPE.md).
4. For integration testing, use the [API map](../api/README.md), [dashboard QA scope](../ga/CLIENT_UI_QA_REFLECTION.md) and [human QA runbook](../ga/HUMAN_QA_EXECUTION_RUNBOOK.md).

The application runs as Node.js ES modules. The optional
[QUANTERRA lab](../overview/HEXSHIELD_MASTER_CONTEXT.md#quanterra-session-lab)
on the feature branch has additional native build prerequisites.

## Local Toolchain

Use Git, Node.js 20 or newer and npm. From the root of a fresh checkout,
`npm ci` installs the locked dependencies. An isolated site needs an approved
local package source or populated cache. The following checks require no
running Docker services or live DNS credentials.

```sh
node cmd/hexshield/hexshield.js --help
node cmd/hexshield/hexshield.js validate --config examples/config/hexshield.prod-mtls.yaml
node --test test/current-architecture-docs.test.js
```

For service tests, follow [lab setup](../../deploy/README.md) with Docker and
Compose. Browser tests also require Playwright and its browser runtime.
Report unavailable dependencies as missing prerequisites.

## Core Local Checks

```bash
npm test
npm run lint
npm run build
npm run secret-scan
npm run tracker:validate
git diff --check
```

`npm run build` currently runs the lint gate. `npm run fmt` may exist in historical commands; prefer the scripts listed in `package.json` for current execution.

## API And QA Contract Checks

```bash
npm run api:contract:check
npm run api:qa:sequence
npm run api:negative
npm run api:frontend-handoff
npm run qa:human:readiness
```

These commands validate the public control-plane API contract and QA handoff. They do not prove live HexDNS, Envoy runtime, xDS/SDS runtime, backend mTLS, Keycloak production runtime, OPA production rollout, browser interactivity, production custody, independent QA, UAT, or production readiness.

## Docker Runtime Smokes

Use `docs/runbooks/CONTROL_PLANE_CORE.md` for full Docker startup details.

Common focused smokes include:

```bash
npm run cp3:manual-dns-smoke
npm run cp3:probe-smoke
npm run cp3:dashboard-workflow-smoke
npm run cp3:dashboard-accessibility-smoke
npm run cp4:auth-smoke
npm run cp4:runtime-policy-smoke
npm run cp5:renewal-scheduler-smoke
npm run cp6:release-regression-smoke
npm run cp7:automated-qa-smoke
```

Docker smokes must use project-scoped resources only. Do not run global Docker prune commands.

## Cleanup

After Docker-based work:

```bash
npm run dev:clean -- --dry-run
npm run dev:clean
```

The cleanup command is project-scoped to known HexShield Compose projects and allowed HexShield temp artifacts. It must not be replaced by `docker system prune` or `docker volume prune`.

## Evidence Rules

After a code, docs, test, or tracker slice:

1. Update the relevant docs and evidence manifest.
2. Update `WORK_QUEUE.md`.
3. Update `IMPLEMENTATION_STATUS.md`.
4. Update `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md`.
5. Run `npm run tracker:sync` when tracker rows change.
6. Run the focused verification commands.
7. Commit only passing, coherent changes.

Evidence must not include raw private keys, bearer tokens, session cookies, client secrets, passwords, or raw DNS-01 values.

## Current External Gates

Do not try to unblock these during local bootstrap:

- Live HexDNS DNS-01 and application-record evidence.
- Production key-custody/provider validation.
- Production Keycloak/OPA/DR/HA/telemetry/release approvals.
- Independent human QA.
- UAT.
- Production readiness.
