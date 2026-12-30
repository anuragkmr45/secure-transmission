---
title: Agent explicit systemd unit validation
status: bounded-implementation
scope: Validate explicitly selected systemd DNS units before Agent activation actions
owner_role: Platform Engineer
last_reviewed_sha: 17cd878
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0011, ADR-0027]
---

# Agent explicit systemd unit validation

## Outcome

The Agent's explicit `systemd` controller is now wired to the configuration
flag that already gates service reload. With `serviceController=systemd` and
`allowServiceReload=true`, the Agent validates each normalized DNS unit with a
bounded `systemctl show --property=LoadState --value` check before activation
actions. A unit must report `loaded`; any other result fails closed. The
default `noop` controller and disabled systemd policy remain unchanged.

## Evidence

Evidence:

- `services/agent/cmd/hexdns-agent/main.go:1660-1684` — passes the explicit
  service-reload policy into `SystemdEnabled` when constructing the controller.
- `services/agent/internal/service/controller.go:206-230` — normalizes the
  allowlisted DNS service name, honors the disabled policy, runs the bounded
  unit-load command, and rejects non-`loaded` output.
- `services/agent/internal/service/controller.go:276-290` — removes command
  output from the retained successful/failure result after interpreting it.
- `services/agent/internal/service/controller_test.go:76-106` — covers loaded,
  non-loaded, and disabled-policy outcomes without requiring a host systemd.

## Dockerized verification

- `make test-agent` — pass for every Agent package, including the service
  controller and Agent reconciliation suites.
- Dockerized Go 1.22 `gofmt` on changed files — pass.
- `git diff --check` — pass.

## Boundary and remaining qualification

This slice proves only unit-load preflight and configuration wiring. It does
not prove syntax validation of PowerDNS/Unbound/dnsdist configuration,
effective daemon reload, service permissions, DNS serving continuity,
independent observation, rollback fencing, or production systemd acceptance.
B0012 remains **In Progress** and clean-target `HDNS-T0398` remains
deferred/**Blocked**.
