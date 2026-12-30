---
title: Agent command-controller active-status health gate
status: bounded-implementation
scope: Require an explicit active status from configured Agent command-controller status actions
owner_role: Platform Engineer
last_reviewed_sha: 18dde3e
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0011, ADR-0027]
---

# Outcome

The Agent command controller now interprets a successful configured status
command as healthy only when trimmed, case-insensitive stdout is exactly
`active`. Empty, inactive, contradictory, or otherwise unrecognized output is
converted to a failed redacted result. This prevents a command that merely
exits successfully from being treated as proof that the daemon is serving the
promoted configuration.

Evidence:

- `services/agent/internal/service/controller.go:133` — command-controller
  status results pass through the active-state adapter.
- `services/agent/internal/service/controller.go:311` — non-active output
  fails closed and clears stdout; active output is retained only as a generic
  success message.
- `services/agent/internal/service/controller_test.go:83` — active and
  inactive command-status cases.
- `docs/adr/0011-agent-service-reload-health-probes.md` — command status
  contract and consequences.

## Verification

- Expected-red Dockerized `make test-agent` failed before the implementation:
  both new cases observed the old unconditional `command completed` result.
- At exact source `18dde3e`, `make test-agent` passed all Agent packages.
- At exact source `18dde3e`, `make test` passed Manager and Agent packages.
- At exact source `18dde3e`, `make lint` passed Manager and Agent `go vet`.
- At current source `7d9b2cd` (documentation-only descendants of the code
  commit), `make lab-up && make test-regression && make lab-down` passed DNS,
  provider, workflow, secure-Agent, service-health, HA DNS, and scheduler QA
  `61/61` across `41` migrations. Retained scheduler evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-7d9b2cd1-1784432514-40615.json`
  with SHA-256
  `e8f78f421e1d834396c36545da2590d1d777bdb9363ea4bb94a129582970b306`.
- The exact lab teardown passed and left zero project containers, volumes, and
  networks.
- `git diff --check` passed.

## Boundary

This is a fail-closed interpretation boundary, not proof of effective daemon
read-back, independent authoritative DNS observation, PowerDNS writer fencing,
outage/restart serving continuity, rollback-resistant activation, production
systemd acceptance, live mTLS/certificate lifecycle, UAT, or production/GA
readiness. B0012 remains In Progress and T0398 remains Blocked.
