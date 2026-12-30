---
title: HexDNS durable workflow scheduler stable regression evidence
status: bounded-current-source-regression-accepted
scope: HDNS-T0371 at source commit 914a90afcbeaca3b88c4c514964392af0cefabbb
owner_role: QA Lead
last_reviewed_sha: 914a90afcbeaca3b88c4c514964392af0cefabbb
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [FRD-WF-006, GA-CONTRACT-001, NFR-MAINT-002, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, TRD-API-004]
related_adrs: [ADR-0023, ADR-0028]
---

# Durable workflow scheduler stable regression

## Acceptance and boundary

HDNS-T0371 is accepted at bounded stable-regression scope. The repository CI lane promotes the independently accepted scheduling matrix through `test-regression` after the complete Manager and Agent suites, API fixtures, direct DNS, governed workflow, signed Agent, service-health and HA prerequisites. Before invoking the fresh scheduler project, the regression recipe removes CI-owned Compose identity so the scheduler harness cannot accidentally join or mutate the parent CI project.

The scheduler harness used its process-local mock provider. The accepted result proves stable API, database, worker, migration, lease/restart, security and cleanup behavior; it does not prove PowerDNS publication, Agent activation, dnsdist/Unbound reconfiguration or a DNS-client answer from the scheduled request. Browser role UAT, production scheduler operations, retained HTTP replay, release, RC and GA remain **NO-GO / UNVERIFIED**.

## Stable promotion path

Command: `make ci`

Fixed source: `914a90afcbeaca3b88c4c514964392af0cefabbb`

The executable chain is:

```text
scripts/ci/ci.sh
  -> static planning and contract gates
  -> make test-unit
  -> isolated base services
  -> make test-integration
  -> make test-regression
       -> Manager and Agent suites
       -> API fixtures
       -> DNS, workflow, signed-Agent, service-health and HA smokes
       -> clear ambient Compose identity
       -> scripts/dev/lab-workflow-schedule-qa.sh
  -> make test-security
  -> exact project teardown and unchanged-source check
```

The static validator `test_workflow_schedule_regression_promotes_qa_without_ci_compose_ambient` freezes the direct final delegation and rejects ambient `COMPOSE_FILE`, `COMPOSE_PROJECT_NAME` or `HEXDNS_LAB_NETWORK` inheritance. The CI exit trap independently verifies parent-project cleanup and fails if candidate content or semantic index state changes.

## Accepted fixed-source results

The complete CI run passed:

- 38 canonical documents plus 12 ADRs, 526 tracker rows and 386/386 traceability mappings;
- 118/118 validator tests, 182/182 OpenAPI routes, 13/13 version projections and all 11 Compose renders;
- complete Manager and Agent suites and API contract fixtures;
- PowerDNS direct apply/delete and dnsdist response, governed workflow execution, signed Agent reconciliation, service health and HA through their separately authorized paths;
- redaction, runtime hardening smoke, audit integrity, compliance, identity and secret gates; and
- exact project cleanup and unchanged-source verification.

CI deliberately skipped generic broad UAT. Its DNS answers belong to the direct-apply and governed-workflow smoke paths; they do not prove the durable scheduler's mock-provider request published to DNS.

## Promoted scheduler matrix

The regression's final fresh-project scheduler run was `t0370-914a90af-1784130947-12281`:

| Evidence | Accepted value |
|---|---|
| Migrations | 23/23 |
| Scenarios | 59/59 passed |
| Worker phases | disabled, enabled, enabled restart |
| Recovery | migration backfill, database loss, unexpired-claim preservation, expired-claim attempt-2 completion |
| Security | strict decoding, auth/RBAC, idempotency precedence, claim ownership, generated-credential/body-sentinel log scan |
| Source fingerprint | `ca2879f269a49054039393d507cbed2e743f81abfda64debe05e39c785d1fa79` |
| Retained JSON SHA-256 | `9a0fce73fd0944e766f109c41b808c614961f15bda785b7ac14f9ffc28ae4fcb` |
| Cleanup | zero containers, volumes and networks |

The mode-`0600` component record is `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-914a90af-1784130947-12281.json`. It records `make lab-workflow-schedule-qa`, not the parent `make ci`, because the CI orchestrator does not retain an aggregate log artifact. The accepted parent result is observed fixed-source evidence recorded in `RECORD_PUBLICATION_UAT.md` and `PROGRESS_LOG.md`; neither record is a signed release attestation.

The exact Docker frontend aggregate `t0395-914a90af-8200` separately passed 142/142 contracts with zero skipped, flaky or unexpected outcomes. This supplies stable browser non-regression for scheduling copy, state reconciliation, request locking, sanitized failures and bearer-free BFF traffic, but not real-role T0372/T0378 acceptance.

## Security, recovery and disposition

- Public mutations retain authoritative Manager authentication, RBAC and idempotency enforcement; browser visibility is not treated as an authorization boundary.
- PostgreSQL claim ownership, execution-start compare-and-set and globally unique execution keys remain covered. Ambiguous post-start execution dead-letters for operator reconciliation instead of unsafe replay.
- The worker remains feature-gated and disabled by default. It still lacks a claim heartbeat and production dead-letter reconciliation/alerting.
- No scheduler QA case activated external DNS state, so exact disposable-project cleanup and database/lease recovery are the applicable rollback evidence. Reverting real activated DNS would require a newer verified generation and is not proved here.
- HDNS-T0371 is Done at bounded stable-regression scope. HDNS-T0372 becomes Ready for the distinct real-role scheduler journey; HDNS-T0378 remains dependency-ordered behind it.

## Evidence

- `Makefile:92-102`
- `scripts/ci/ci.sh:1-65`
- `scripts/dev/lab-workflow-schedule-qa.sh`
- `scripts/quality/tests/test_validators.py:2138-2152`
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/DURABLE_WORKFLOW_SCHEDULER_QA.md`
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/RECORD_PUBLICATION_UAT.md`

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIGURATION`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_REGRESSION`.
