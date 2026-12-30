---
title: Current broad UAT gate at ae765a8
status: current-source evidence
scope: Repository broad-browser-UAT gate and explicit remaining acceptance blocker
---

# Current broad UAT gate

Evidence:

- Branch: `codex/hexdns-v1-architecture-maturity`.
- Source commit: `ae765a89c6a9ea4b1390b39bb8fee19d3e675246`.
- Command: `make test-uat`.
- Result: expected exit code `2`.
- Output: `BLOCKED: broad Dockerized browser UAT remains unfinished; use
  frontend-quality-contract only for the bounded exact contract.`

Interpretation:

- The repository intentionally fails closed when broad role-based browser UAT
  has not been delivered. This run did not bypass, weaken, or relabel the
  gate.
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
