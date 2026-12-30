---
title: Current Docker-first CI at c715a3c
status: evidence
scope: Repository validators, Manager/Agent tests, DNS smokes, security scans, scheduler QA, and isolated cleanup
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-OPS-001;GA-MAT-010;NFR-AIR-001;TRD-TEST-003
related_adrs: ADR-0027;ADR-0029
---

# Current Docker-first CI

Evidence:

- Command: `make ci`.
- Source commit: `c715a3c1dafc9503d92cdafa0aaa76d39e0cf8e8`.
- Documentation, tracker, traceability, OpenAPI route parity (191/191),
  version consistency, and 11/11 Compose renders passed.
- Validator suite passed 140/140. Manager and Agent Dockerized Go tests passed.
- PowerDNS/Unbound/dnsdist DNS-path and provider smokes passed, including
  external recursion refusal. Governed workflow, secure-Agent, service-health,
  and HA DNS smokes passed.
- Scheduler QA passed 61/61 across 41 migrations. Retained evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-c715a3c1-1784493351-65441.json`
  SHA-256 `c2420d303bcd69cce842f0f93c93bbdda5699106a5e35734ca383d59c55d762c`.
- Log-redaction, audit-integrity, compliance, identity, security-hardening,
  and secret-scan phases passed.
- Exact isolated cleanup passed: the CI project had no labeled containers,
  volumes, or networks after teardown.

Limitations and warnings:

- The repository explicitly skipped broad browser UAT because `make test-uat`
  remains gated; frontend-quality-contract is the bounded substitute.
- Unbound and HA Unbound used the known linux/amd64 emulation warning on the
  shared ARM64 daemon. This is not clean-target ARM64 qualification.
- Compose reported 364 runtime-hardening baseline findings as warnings with
  zero validation errors. The Docker SBOM CLI plugin was unavailable, but the
  CI path continued and passed its defined checks.
- Production PKI/identity lifecycle, independent UAT, failover/DR acceptance,
  clean-target `HDNS-T0398`, release provenance, and GA remain open.
