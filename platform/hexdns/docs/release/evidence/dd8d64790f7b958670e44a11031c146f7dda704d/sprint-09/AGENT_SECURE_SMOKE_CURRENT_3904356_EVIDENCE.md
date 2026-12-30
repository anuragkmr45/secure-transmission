---
title: Current Agent secure reconciliation smoke
status: current-source evidence
source_sha: 3904356df2fa42ce527a497f00237608668a4bc5
scope: Agent enrollment, signed desired-state verification, retry/dead-letter handling, lease renewal, and health-gated reporting
owner_role: QA Engineer
last_reviewed_sha: 3904356df2fa42ce527a497f00237608668a4bc5
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_RUNTIME_CURRENT_D66982B_EVIDENCE.md
related_requirements: GA-DNS-004;NFR-SEC-007
related_adrs: ADR-0023;ADR-0028
---

# Current Agent secure reconciliation smoke

## Result

The supported sequence `make lab-up`, `make lab-agent-secure-smoke`, and
`make lab-down` passed at committed source
`3904356df2fa42ce527a497f00237608668a4bc5`.

The Agent enrolled against the lab Manager, verified the pinned signed desired
state, exercised sanitized dead-letter/retry handling, renewed a
node-authenticated lease, verified the desired configuration, and reported a
health-gated result. The lab teardown removed the run-owned containers and
network.

## Evidence

Evidence:

- `services/agent/cmd/hexdns-agent/main.go` starts the reconciliation and
  certificate-renewal loops and performs coordinated shutdown.
- `services/agent/internal/reconcile/loop.go` implements repeated polling,
  bounded retry backoff, jitter, and context cancellation.
- `services/agent/internal/signing/signing.go` and
  `services/agent/internal/config/config.go` enforce the configured desired-
  state trust anchor and signature checks.
- `scripts/dev/lab-agent-secure-smoke.sh` reported successful enrollment,
  pinned signed-state verification, sanitized dead-letter/retry handling,
  authenticated lease renewal, desired-config verification, and health-gated
  reporting.
- `docker ps -aq` and the run-owned lab network were empty after
  `make lab-down`; pre-existing named lab volumes remain retained by the
  documented lab teardown policy.

## Scope limits

This is same-daemon ARM64 lab evidence and the lab transport uses its explicit
development compatibility authentication. It does not prove production mTLS
reconnect, CA rollover, workload/application certificate issuance or renewal,
PowerDNS-enforced renewable writer fencing, independent DNS observation,
multi-node failover, clean-target `HDNS-T0398`, independent UAT, release, or GA
acceptance. Workload certificate lifecycle remains owned by SecureCommKit,
HexShield, or the approved site-PKI trust plane; Agent certificate renewal is
node-identity maintenance only.
