---
title: Current Docker-first CI evidence at a1fbb7c
status: evidence
scope: Static validation, Dockerized service tests, DNS data-path, security, recovery-adjacent regression, and cleanup
owner_role: QA Lead
last_reviewed_sha: a1fbb7c1ddba984fc560f0449e3f7739a204f464
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_05148F9_EVIDENCE.md
related_requirements: NFR-AIR-001;NFR-TEST-001;GA-TEST-001
related_adrs: ADR-0029
---

# Current Docker-first CI

Evidence:

- Branch: `codex/hexdns-v1-architecture-maturity`.
- Source commit: `a1fbb7c1ddba984fc560f0449e3f7739a204f464`.
- Docker server: `29.5.3`, `aarch64`; Compose: `v5.1.4`.
- The first CI attempt correctly failed closed because the current frontend
  Manager fixture image lacked a local approval record. The supported
  `make frontend-quality-image` target then approved PostgreSQL
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  rebuilt the Manager image
  `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`,
  and rebuilt the frontend quality image
  `sha256:3b7da7a828eca4aaf5730a41a3d1bc7a22467ede0c7e379ff35fb046fe7e970d`.
- The second `make ci` completed successfully with isolated CI project
  `hexdns_ci_a1fbb7c1_1784505058_97074`. Static docs/tracker/traceability,
  140 validator tests, OpenAPI route parity `191/191`, version consistency,
  all 11 Compose profiles, Dockerized Manager and Agent suites, API fixtures,
  PowerDNS/Unbound/dnsdist DNS smoke, governed workflow, secure-Agent,
  service-health, HA DNS, audit-integrity, compliance, identity, and secret
  scan all passed. The project cleanup reported zero labeled containers,
  volumes, and networks.
- Scheduler QA passed `61/61` across 41 migrations in isolated project
  `hexdns_t0370_a1fbb7c1_1784505630_1348`. Retained evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-a1fbb7c1-1784505630-1348.json`;
  SHA-256 `a3d7bbd037de790d3e040ac6527b358601cc157670e97357c6e17f2436ad26c4`.
- CI intentionally skipped broad browser UAT. The repository's `make test-uat`
  guard remains the authoritative blocker; this CI run does not claim
  independent role-based UAT, clean-target `HDNS-T0398`, production PKI,
  failover/PITR, release provenance, or GA readiness.

Known environment warnings:

- Unbound and HA Unbound used the repository's linux/amd64 images under the
  shared linux/arm64 daemon and emitted emulation warnings.
- The optional Docker SBOM CLI plugin was unavailable.
- Compose reported 364 known non-strict runtime-hardening baseline findings.
