---
title: Current Docker-first CI at 2f3beb6
status: evidence
scope: Current-source static, unit, integration, DNS, workflow, security, and cleanup gate
owner_role: QA Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-SEC-001;GA-SEC-002;NFR-REL-001;NFR-SEC-001
related_adrs: ADR-0024;ADR-0025
---

# Current Docker-first CI

Evidence:

- Source commit: `2f3beb637f854871fa89377cc3ad9f6dd073eda8`.
- Command: `make ci`.
- The gate passed documentation, tracker, traceability, OpenAPI parity,
  version consistency, Compose rendering, the validator suite `140/140`,
  Dockerized Manager and Agent package tests, API fixtures,
  PowerDNS/Unbound/dnsdist DNS paths, governed workflow, secure-Agent,
  service-health, HA DNS, log-redaction, audit-integrity, compliance,
  identity, security-hardening, and the high-confidence secret scan.
- Workflow scheduler QA passed `61/61` cases across 41 migrations. Retained
  evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-2f3beb63-1784497167-11700.json`.
  SHA-256:
  `fdfc9665c158ff6d741c764f991549934e8f7c53c95262bee809d4f5a4ef5905`.
  The run reported source fingerprint
  `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387` and
  cleanup of zero containers, volumes, and networks.
- DNS smoke verified authoritative PowerDNS reads and Manager provider
  apply/delete read-back through Unbound and dnsdist, with external recursion
  refused. Workflow smoke verified approval and execution; secure-Agent
  verified enrollment, desired-state signing, lease renewal, health gating,
  and reporting; HA smoke verified both site paths and topology/replication
  endpoints.
- The first attempt at the preceding source exposed a source-scanner false
  positive on literal credential-shaped regex fragments in the two lab smoke
  scripts. Commit `16aed0c` separated runtime regex construction from scanner
  signatures, and `2f3beb6` bound the resulting script hashes in execution
  state. The final run passed `make secret-scan`; detection of real
  credential-shaped values was not disabled.

Evidence paths:

- `scripts/ci/ci.sh` — Docker-first gate ordering, isolated Compose project,
  cleanup, and explicit UAT skip.
- `scripts/dev/workflow-schedule-qa.sh` — 61-case scheduler/transaction/
  recovery acceptance and retained evidence.
- `scripts/dev/lab-dns-smoke.sh` — authoritative, recursive, dnsdist, and
  Manager PowerDNS-provider proof.
- `scripts/dev/lab-workflow-smoke.sh` — approval, idempotency, and DNS
  publication workflow.
- `scripts/dev/lab-agent-secure-smoke.sh` — signed desired state and secure
  Agent delivery.
- `scripts/dev/secret-scan.sh` — high-confidence secret scan.
- `docs/planning/CODEX_EXECUTION_STATE.yaml` — current-source and reviewed
  script hashes.

Limitations:

- Broad browser UAT is deliberately skipped by the repository's blocked
  `make test-uat` target; frontend-quality is the bounded substitute and is
  not equivalent to broad UAT.
- The run used the shared ARM64 Docker daemon and emitted linux/amd64 Unbound
  emulation warnings. It does not satisfy clean-target `HDNS-T0398`, which
  requires an initially empty disposable daemon/VM, independent manifest and
  egress evidence, offline qualification, and retained cleanup proof.
- Compose hardening reported 364 baseline findings and the optional Docker
  SBOM CLI plugin was unavailable. These are recorded limitations, not CI
  failures.
- This CI evidence does not prove production PKI issuance/renewal/revocation,
  CA rollover, failover/PITR, independent DNS observation, broad UAT, release
  provenance, or GA readiness.
