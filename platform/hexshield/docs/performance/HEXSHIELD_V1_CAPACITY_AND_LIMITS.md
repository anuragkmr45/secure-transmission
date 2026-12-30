# HexShield V1 Capacity And Limits

Status: M4 readiness package prepared; release-candidate performance approval pending.

HexShield is a Docker-first application-access security control plane with a supported CLI administration and diagnostic interface.

## Scope

This document defines the current performance and capacity evidence boundary for HexShield V1 release-candidate review. It is not a Product/SRE approval, not an SLA, and not proof that a production topology has passed.

## Current Baseline Evidence

Current local performance evidence exists as regression baselines:

| Evidence | Purpose | Current release use |
| --- | --- | --- |
| `evidence/performance/PERF-001.json` | API and dashboard bottleneck remediation evidence | Historical/local baseline only |
| `evidence/performance/PERF-002.json` | worker and queue scalability remediation evidence | Historical/local baseline only |
| `evidence/performance/PERF-003.json` | xDS/SDS, OPA, and protected-path scalability remediation evidence | Historical/local baseline only |

These files are useful inputs for M4, but they are not current release-candidate approval by themselves.

## Required M4 Measurements

Before a release candidate can be claimed, the current release commit must have measured evidence for:

| Area | Required measurement | Current status |
| --- | --- | --- |
| API | p50, p95, p99, error rate, throughput, DB connections, pool saturation | PENDING_RELEASE_CANDIDATE_RUN |
| Worker | throughput, queue age, duplicate job handling, dead-letter behavior | PENDING_RELEASE_CANDIDATE_RUN |
| xDS/SDS | delivery latency, ACK/NACK behavior, last-known-good retention | PENDING_RELEASE_CANDIDATE_RUN |
| Certificate lifecycle | issuance, renewal, rotation, revocation, failed-rotation recovery | PENDING_RELEASE_CANDIDATE_RUN |
| OPA | decision latency, fail-closed behavior, bundle rollout | PENDING_RELEASE_CANDIDATE_RUN |
| Identity | login/session path, MFA and step-up checks, revocation behavior | PENDING_RELEASE_CANDIDATE_RUN |
| Protected path | complete browser/API through Envoy to backend mTLS request path | PENDING_RELEASE_CANDIDATE_RUN |
| Dashboard | response time, rendered size, accessibility, failure UX | PENDING_RELEASE_CANDIDATE_RUN |
| Resources | CPU, memory, file descriptors, container limits | PENDING_RELEASE_CANDIDATE_RUN |
| Soak | longer bounded soak with error rate and queue age | PENDING_RELEASE_CANDIDATE_RUN |
| Backup and restore | backup duration, restore duration, anti-replay, forward recovery | PENDING_RELEASE_CANDIDATE_RUN |

## Current Commands

The current local commands available for M4 performance and release review are:

```bash
npm run benchmark:api
npm run benchmark:dashboard
npm run benchmark:worker
npm run benchmark:xds-sds
npm run benchmark:opa
npm run benchmark:envoy
npm run benchmark:certificate-lifecycle
npm run benchmark:soak
npm run qa:m4:rc-technical
npm run qa:m4:soak-retest
npm run qa:m4:release-supply-chain
npm run qa:m4:external-scanners
npm run qa:m4:production-topology
npm run qa:m4:release-decision
npm run cp6:backup-restore-smoke
npm run cp6:ha-runtime-smoke
npm run cp6:release-integrity-smoke
npm run cp6:release-regression-smoke
npm run qa:supply-chain
npm run qa:m4:release-readiness
```

## Approval Rules

- Product/SRE targets must remain pending until a named authorized reviewer approves the exact release commit and evidence bundle.
- Current benchmarks are regression baselines, not automatic business SLAs.
- A lab signing key or local runtime measurement cannot approve production release signing, production custody, or production topology.
- Missing live HexDNS, production custody, independent QA, UAT, security, operations, performance, or release approval keeps production approval blocked.

## Current Limitations

- `npm run qa:m4:rc-technical` records current-commit local API,
  dashboard, worker, supply-chain, and release-regression evidence under
  `evidence/execution/HXV1-M4-002-local-rc-technical-gate.json`.
- `npm run qa:m4:soak-retest` runs the documented full-duration bounded soak
  retest and can retain evidence under `evidence/execution/`.
- The HXV1-M4-003 local full-duration bounded soak retest passed and retained
  evidence at
  `evidence/execution/HXV1-M4-003-full-duration-soak-retest.json`.
- `npm run qa:m4:production-topology` validates sanitized approved
  production-topology/database-pool evidence when supplied and otherwise fails
  closed as `BLOCKED_EXTERNAL`.
- The local soak pass is not production-topology evidence and does not replace
  Product/SRE target approval.
- No M4 release-candidate performance run has been attached to an exact `1.0.0-rc.N` artifact.
- No production-like topology run has passed all required outage and restart cases.
- No Product/SRE performance target approval is present.
- No live HexDNS, production custody, independent QA, UAT, security approval, operations approval, or release approval is present.
