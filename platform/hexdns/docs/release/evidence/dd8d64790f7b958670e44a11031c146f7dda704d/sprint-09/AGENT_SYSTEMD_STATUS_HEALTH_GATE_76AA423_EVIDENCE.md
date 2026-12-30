---
title: Agent systemd active-status health gate at 76aa423
status: Review
owner_role: QA Lead
---

# Agent systemd active-status health gate at `76aa423`

## Evidence

Commit `76aa423` makes the explicit systemd controller accept a successful
status result only when `systemctl is-active` reports exactly `active`.
Non-active output is converted to a failed, redacted result; the no-op and
disabled systemd defaults remain unchanged.

- `make test-agent`: all Agent packages pass, including active/non-active
  status tests.
- `make test`: Manager and Agent packages pass.
- `make lint`: Manager and Agent `go vet` pass.
- The supported `make lab-up && make test-regression && make lab-down` sequence
  passes DNS/provider, workflow, secure-Agent, service-health, HA DNS, and
  scheduler QA `61/61` across `41` migrations.
- Retained scheduler evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-2a41d78e-1784431320-30588.json`
  (SHA-256
  `a307b7c2388d2b3a11fb625e062bff931cdd73d852c00d5a01f9160afde9d81b`).

## Boundary

This is a service-status interpretation safeguard. It does not prove that a
production daemon served the staged generation, provide independent DNS
observation, implement PowerDNS writer fencing, or complete mTLS/certificate
lifecycle and UAT. B0012 remains In Progress; product, release, production,
and GA remain **NO-GO / UNVERIFIED**. The shared ARM64 daemon run is not the
clean-target evidence required by `HDNS-T0398`.
