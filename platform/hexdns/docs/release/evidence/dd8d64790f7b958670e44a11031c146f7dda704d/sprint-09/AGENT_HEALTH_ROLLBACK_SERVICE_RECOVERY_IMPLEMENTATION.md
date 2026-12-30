---
title: Agent health-gated rollback service recovery
status: bounded-implementation
scope: Re-apply enabled service boundaries after filesystem rollback of a failed generation
owner_role: Security Engineer
last_reviewed_sha: 4435c96
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, NFR-OPS-004]
related_adrs: [ADR-0011, ADR-0027]
---

# Agent health-gated rollback service recovery

## Outcome

Commit `4435c96` closes a bounded serving-state gap in the Agent health-gated
apply path. Before this change, an activation could reload a daemon with the
new generation, fail a health gate, and then restore only the on-disk
`active/` directory. The daemon could therefore continue serving the failed
generation while the filesystem reported the previous one.

The shared `rollbackAfterHealthFailure` path now restores the previous
generation and, when service reload is enabled, runs the configured service
reload and status actions against the restored files. Apply-result and
heartbeat evidence includes the recovery actions and reports rollback failure
when either filesystem restoration or enabled service recovery fails. The
filesystem result remains separately available so state can identify the
restored active generation even when a daemon reload fails.

This is a bounded local recovery correction. It does not prove that a real
PowerDNS, Unbound or dnsdist daemon accepts the restored configuration, that a
DNS client observes the old answer, or that service reload is enabled in the
production profile.

## Evidence

Evidence:

- `services/agent/cmd/hexdns-agent/main.go:734-843` — health-gated
  reconciliation invokes rollback recovery, records rollback service actions,
  includes them in service-health and heartbeat reporting, and clears pending
  state when the previous filesystem generation is restored.
- `services/agent/cmd/hexdns-agent/main.go:1053-1061` — manual `apply` uses the
  same rollback recovery helper after a failed health gate.
- `services/agent/cmd/hexdns-agent/main.go:1708-1740` —
  `rollbackAfterHealthFailure` restores `previous/` and re-runs enabled service
  reload/status actions, failing closed on recovery action failure.
- `services/agent/cmd/hexdns-agent/main_test.go:565-674` — proves successful
  rollback reloads the restored generation and that a failed service reload is
  reported separately while the filesystem remains on the prior generation.
- `services/agent/internal/apply/apply.go:162-214` — performs the atomic
  previous-to-active filesystem rollback and updates the last-known-good marker.
- `services/agent/internal/service/controller.go:88-246` — defines the
  configured command/systemd/no-op service action boundaries and status results.

## Dockerized verification

- `make test-agent` — pass; all Agent packages, including the new rollback
  recovery tests.
- Dockerized `gofmt` on the two changed Agent files and `git diff --check` —
  pass.
- `make fmt-check` — pass after formatting.

## Boundary and remaining qualification

The default service controller remains no-op and service reload remains
configuration-gated. No independent outage/restart test, production daemon
read-back, DNS-client observation, multi-node failover, rollback-resistant
Agent state, or clean-target `HDNS-T0398` qualification is claimed. `HDNS-B0012`
therefore remains **In Progress**; product, release, production and GA remain
**NO-GO / UNVERIFIED**.
