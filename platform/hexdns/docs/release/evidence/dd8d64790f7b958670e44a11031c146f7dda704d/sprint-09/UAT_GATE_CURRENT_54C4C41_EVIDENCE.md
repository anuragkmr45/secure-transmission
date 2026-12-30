---
title: Current broad UAT gate at 54c4c41
status: evidence
scope: Repository UAT gate behavior and the current broad-browser-UAT blocker
owner_role: QA Lead
last_reviewed_sha: 54c4c419459e8ad8bf0216c9870c3a529d9398da
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-MAT-010;NFR-AIR-001
related_adrs: ADR-0029
---

# Current broad UAT gate

Evidence:

- Branch: `codex/hexdns-v1-architecture-maturity`.
- Source commit: `54c4c419459e8ad8bf0216c9870c3a529d9398da`.
- Docker server: `29.5.3`, `linux/aarch64`; Compose `v5.1.4`.
- Command: `make test-uat`.
- Result: expected exit code `2`.
- Output: `BLOCKED: broad Dockerized browser UAT remains unfinished; use
  frontend-quality-contract only for the bounded exact contract.`

Interpretation:

- The repository intentionally fails closed when broad role-based browser UAT
  has not been delivered. This run did not bypass, weaken, or relabel the gate.
- The bounded frontend quality contract remains available for current-source
  browser/API/mock evidence, but it is not a substitute for independent broad
  UAT or production acceptance.
- No production code, tracker status, or test was changed by this run.

Open acceptance gap:

- Broad independent browser UAT, including role-based user/operator journeys,
  must be implemented and executed from a clean Docker environment before a
  release or GA claim can be made. Clean-target `HDNS-T0398`, independent
  egress attestation, production PKI/identity lifecycle, failover/PITR,
  release provenance, and GA remain separate open gates.
