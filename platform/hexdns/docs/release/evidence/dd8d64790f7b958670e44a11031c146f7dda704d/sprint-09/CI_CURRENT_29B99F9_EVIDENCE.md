---
title: Current Docker-first CI at 29b99f9
status: evidence
scope: Repository validators, Manager/Agent tests, lab DNS/workflow/security/runtime checks, and isolated cleanup
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-INSTALL-002;GA-MAT-010;NFR-AIR-001
related_adrs: ADR-0027;ADR-0029
---

# Current Docker-first CI

Evidence:

- Command: `make ci`.
- Source commit: `29b99f97a93baf0bfb3c4ae0b98abc95594303c0`.
- Docker server: `29.5.3`, architecture `aarch64`; Compose `v5.1.4`.
- Documentation, tracker, traceability, validator, OpenAPI, version, and
  Compose checks passed. The Compose validator rendered 11/11 projects with
  zero validation errors; its existing runtime-hardening baseline reported 364
  findings as warnings.
- Dockerized Manager and Agent Go test suites passed. API contract fixtures,
  PowerDNS/Unbound/dnsdist DNS smoke, Manager PowerDNS read-back, governed
  workflow, secure-Agent delivery, service-health restart/idempotency, and HA
  DNS paths passed.
- Scheduler QA passed `61/61` across 41 migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-29b99f97-1784500249-44725.json`
  SHA-256 `5756fc61b5fb4c6d8a70488332b414a58c533e43790f03132d4df0f7c2250c76`.
- Log redaction, audit integrity, compliance, identity, and high-confidence
  secret scan passed. The CI project was
  `hexdns_ci_29b99f97_1784499670_40724`; teardown reported zero labeled
  containers, volumes, and networks.

Limitations:

- CI explicitly skipped broad browser UAT (`HEXDNS_CI_INCLUDE_UAT` was not
  enabled). The standalone `make test-uat` guard remains an expected exit-2
  blocker until the repository's broad UAT suite is complete.
- This is same-daemon ARM64 evidence with known linux/amd64 Unbound emulation.
  The optional Docker SBOM CLI plugin was unavailable, and the 364 Compose
  hardening findings remain a recorded baseline.
- Clean-target `HDNS-T0398`, independent egress attestation, production PKI/
  identity lifecycle, Agent-only writer cutover, independent DNS observation,
  failover/PITR, release provenance, and GA remain unverified.
