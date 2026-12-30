---
title: Docker-first CI at 20b1866
status: evidence
scope: Current-head repository CI and bounded runtime regression evidence
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-MAT-010;GA-OPS-001
related_adrs: ADR-0027;ADR-0029
---

# Current-head CI

Evidence:

- Command: `make ci`
- Current commit: `20b18666dcf9d56a0352e9a63989b3a61519a821`
- Documentation, tracker, traceability, OpenAPI, version, and Compose checks passed.
- Validator suite: `140/140`.
- Manager and Agent Dockerized unit tests passed.
- API fixtures, PowerDNS, Unbound, dnsdist, workflow, secure-Agent,
  service-health, HA DNS, audit, compliance, identity, and secret scans passed.
- Scheduler QA passed `61/61` across `41` migrations.
- Retained scheduler artifact:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-20b18666-1784490208-23489.json`
- Retained artifact SHA-256:
  `67611bdef7580f12124d2baa8bd30fd2384982e396d86bc26ab9d6ca976198cf`
- CI cleanup verified zero labeled containers, volumes, and networks.

Limitations:

- The CI path deliberately skips broad browser UAT; `make test-uat` remains an
  explicit blocked gate.
- The run used the shared ARM64 Docker daemon and emitted the known linux/amd64
  Unbound emulation warning; it does not close clean-target `HDNS-T0398`.
- Production PKI/certificate lifecycle, independent UAT, failover/PITR,
  release, and GA acceptance remain open.
