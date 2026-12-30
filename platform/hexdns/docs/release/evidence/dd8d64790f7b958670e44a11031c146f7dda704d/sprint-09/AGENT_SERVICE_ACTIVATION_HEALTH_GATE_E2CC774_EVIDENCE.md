---
title: Agent service activation health-gate correction at e2cc774
status: Review
owner_role: QA Lead
---

# Agent service activation health-gate correction at `e2cc774`

## Evidence

Commit `e2cc774` makes the Agent health gate fail closed when
`allowServiceReload` is enabled but a reload or status result is skipped or
otherwise not successful. The default no-op/lab mode remains unchanged. The
focused test covers both the rejected skipped activation and the accepted
reload-plus-status success path:

- `make test-agent`: all Agent packages pass.
- `make test`: Manager and Agent packages pass.
- `make lint`: Manager and Agent `go vet` pass.
- `make lab-up && make test-regression && make lab-down`: DNS/provider,
  workflow, secure-Agent, service-health, HA DNS, and scheduler QA pass;
  scheduler QA is `61/61` across `41` migrations.
- `make test-security && make lab-down`: log-redaction, security-hardening,
  audit-integrity, compliance, identity, and secret-scan phases pass.
- Retained scheduler evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-b7921b4d-1784429409-12412.json`
  (SHA-256
  `fc8ffb65b4c1742df15cde8c9199c4f1949c8be1d561ec15952dbf381d9cd334`).

## Boundary

This correction prevents a false-success health report; it does not prove an
effective production PowerDNS/Unbound/dnsdist activation path, independent DNS
observation, daemon read-back, rollback-resistant fencing, live Agent mTLS or
certificate lifecycle. B0012 remains In Progress and product, release,
production, and GA status remain **NO-GO / UNVERIFIED**. The current Docker
Desktop run used the shared ARM64 daemon; it is not the clean-target evidence
required by `HDNS-T0398`.
