---
title: Current Docker-first CI evidence at 1b57e47
status: evidence
scope: Static governance, Dockerized services, DNS data plane, workflow, Agent security, recovery-adjacent QA, and isolated cleanup
owner_role: QA Lead
last_reviewed_sha: 1b57e474b4559b4ddef9d7b165f3f9e6f26c8448
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_A1FBB7C_EVIDENCE.md
related_requirements: NFR-AIR-001;NFR-TEST-001;GA-TEST-001
related_adrs: ADR-0029
---

# Current Docker-first CI

Evidence:

- Branch: `codex/hexdns-v1-architecture-maturity`.
- Source commit: `1b57e474b4559b4ddef9d7b165f3f9e6f26c8448`.
- Docker server: `29.5.3`, `aarch64`; Compose rendered all 11 declared
  profiles. The isolated CI project was
  `hexdns_ci_1b57e474_1784507348_24351`.
- Static docs, tracker, traceability, validator `140/140`, OpenAPI route parity
  `191/191`, version consistency, and Compose checks passed. The tracker
  remained at 545 rows with zero Ready tasks.
- Dockerized Manager and Agent packages passed. API contract fixtures, direct
  PowerDNS/Unbound/dnsdist paths, Manager PowerDNS provider read-back, governed
  workflow, secure-Agent desired-state verification, service-health restart
  and idempotency, and HA DNS topology passed.
- Scheduler QA passed `61/61` across `41` migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-1b57e474-1784507928-28486.json`
  with SHA-256
  `ae25d3f4fbc983771362ede5019ba9bf12d4b0b4e18fb3e55beca8eedabe2496`.
  The evidence records `exitCode=0`, source fingerprint
  `82aebc4b50cd4b4113e329192015f0d3b43237217d1b291ec1efc963af4fd680`, and
  zero cleanup containers, networks, or volumes.
- Security hardening, log redaction, audit integrity, compliance, identity,
  and high-confidence secret scanning passed. The final CI cleanup verified no
  labeled project containers, volumes, or networks remained.

Known limitations:

- Broad browser UAT was explicitly skipped by the repository guard; it remains
  a separate unfinished gate and `make test-uat` must not be bypassed.
- Unbound and HA Unbound used the repository's linux/amd64 images under the
  shared linux/arm64 daemon and emitted emulation warnings.
- The optional Docker SBOM CLI plugin was unavailable, and Compose reported
  364 known non-strict hardening baseline findings.
- This CI run does not prove clean-target `HDNS-T0398`, independent egress or
  broad UAT, production PKI/identity lifecycle, failover/PITR, release
  provenance, or GA readiness.

