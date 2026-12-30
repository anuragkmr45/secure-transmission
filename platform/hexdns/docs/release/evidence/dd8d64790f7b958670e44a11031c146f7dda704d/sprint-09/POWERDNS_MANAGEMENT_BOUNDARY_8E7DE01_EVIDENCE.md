---
title: HexDNS Agent PowerDNS management boundary evidence
status: verified-bounded
scope: Agent-rendered PowerDNS management endpoint allow-list
owner_role: Security Engineer and DNS Engineer
last_reviewed_sha: 8e7de01d9a57baebd26f1a9006335cfd8ad9858c
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: [NFR-SEC-001, TRD-MAT-002, GA-MAT-005]
related_adrs: [ADR-0021, ADR-0024, ADR-0027]
---

# PowerDNS management boundary at `8e7de01`

## Result

The Agent-rendered PowerDNS configuration now explicitly keeps the PowerDNS
web/API management endpoint on loopback and permits only `127.0.0.1/32`.
The DNS listener remains separately configurable through `local-address` and
`local-port`; this change does not make authoritative DNS loopback-only.

Evidence labels:

- `VERIFIED_CODE`: `RenderPowerDNS` emits `webserver-address=127.0.0.1` and
  `webserver-allow-from=127.0.0.1/32`.
- `VERIFIED_TEST`: the renderer regression test rejects wildcard management
  addresses and requires the loopback allow-list.
- `VERIFIED_RUNTIME`: the Dockerized Agent enrollment/render/report smoke and
  the full lab regression passed at the exact implementation commit.
- `PARTIAL`: this is an explicit configuration boundary, not proof of the
  future node-local writer gateway, PowerDNS-enforced renewable lease, or
  Agent-only record mutation cutover.

## Implementation evidence

Evidence:

- `services/agent/internal/renderer/renderer.go:264-278` — common PowerDNS
  configuration emits the loopback webserver address and allow-list while
  retaining the DNS listener address/port.
- `services/agent/internal/renderer/renderer_test.go:158-181` —
  `TestRenderPowerDNSManagementBoundaryIsLoopbackOnly` asserts the positive
  loopback contract and rejects wildcard webserver exposure.

## Commands and results

All commands below were run against committed source `8e7de01`.

1. `make test-agent` — PASS for every Agent package, including
   `internal/renderer`.
2. `make fmt-check` — PASS.
3. `make test-security` — PASS: log-redaction, security-hardening,
   audit-integrity, compliance, identity, and high-confidence secret scan;
   temporary lab resources were removed by the security harness.
4. `make lab-up && make lab-agent-smoke && make lab-down` — PASS: Agent
   enrollment, desired-state rendering, health/reporting, and exact cleanup.
5. `make lab-up && make test-regression && make lab-down` — PASS. The retained
   scheduler QA run was `t0370-8e7de01d-1784545266-28307`, with 61/61 cases
   across 41 migrations and zero containers, volumes, or networks after
   teardown.

Retained regression evidence:

- JSON: `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-8e7de01d-1784545266-28307.json`
- SHA-256: `e0e7cdf00bd3a6b0d35dad378b56cd743d81961c085918a03c61247d145d5f2b`
- Source fingerprint: `4dc186e39f4f7163666cc598388e4d86536bb7eea0de629442af2ded23d43ca8`
- Manager image: `sha256:35f9aadebfaaae632ad5c175d378fb9bcc426b421d4765258dbc1bcd120b56bd`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

## Scope limits

The management allow-list does not establish production readiness. The
following remain open: a node-local typed writer gateway, PowerDNS-enforced
renewable writer fencing and epoch transitions, Agent-only normal record
publication, independent observed-state verification, forward recovery,
multi-node failover/PITR, broad UAT, clean-target `HDNS-T0398`, production PKI
and certificate lifecycle evidence, release provenance, and GA acceptance.
