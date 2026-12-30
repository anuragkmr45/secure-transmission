---
title: Current Agent reconciliation and secure delivery smoke
status: current-source evidence
source_sha: d66982bf8ffd692c489a30c5cfe5cf2d9ecdc3a0
scope: Agent continuous reconciliation, signed delivery, lease renewal, and service-health restart
---

# Current Agent reconciliation and secure delivery smoke

## Result

The current source passed both supported Agent runtime smoke paths after a
documented lab startup. `make lab-agent-secure-smoke` enrolled a node,
verified the pinned signed desired state, exercised sanitized dead-letter and
retry handling, renewed a node-authenticated lease, and reported a
health-gated desired configuration. `make lab-service-health-smoke` then
verified migration backfill, an active desired-state claim across a Manager
restart, idempotent retained delivery, and fail-closed unissued/mismatched
reports. The lab was torn down with `make lab-down`.

## Evidence

Evidence:

- `services/agent/cmd/hexdns-agent/main.go:181-231` starts the HTTP server,
  continuous reconciliation loop, certificate-renewal loop, and coordinated
  signal shutdown.
- `services/agent/internal/reconcile/loop.go:20-53` polls repeatedly,
  applies bounded retry backoff, adds jitter, and returns cleanly on context
  cancellation.
- `services/agent/internal/signing/signing.go` and
  `services/agent/internal/config/config.go` enforce the configured desired-
  state trust anchor and delivery-time signature checks.
- `scripts/dev/lab-agent-secure-smoke.sh` — current-source run passed node
  enrollment, signed desired-state verification, dead-letter/retry handling,
  authenticated lease renewal, health-gated promotion/reporting, and exact
  cleanup.
- `scripts/dev/lab-service-health-smoke.sh` — current-source run passed
  migration 027 upgrade backfill, desired-state key pinning, enrollment,
  Manager restart with an active claim, retained-delivery idempotency, and
  rejection of unissued or mismatched reports.
- `make lab-up` emitted the known `linux/amd64` Unbound-on-ARM64 emulation
  warning; it did not fail either Agent smoke. `make lab-down` removed the lab
  containers and network.

## Scope limits

This is same-daemon ARM64 lab evidence. It does not prove production mTLS/CA
rollover, workload/application certificate issuance or renewal, mandatory
PowerDNS writer fencing, independent DNS observation, multi-node failover,
clean-target `HDNS-T0398`, independent UAT, release, or GA acceptance.
Workload certificate lifecycle remains in the approved SecureCommKit/HexShield
or site-PKI trust plane; HexDNS Agent certificate renewal is node identity
maintenance only.
