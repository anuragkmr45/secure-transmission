---
title: ACME DNS-01 live Agent HA cleanup observed-state evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Agent HA Cleanup Observed-State Evidence

## Scope

This evidence covers the current worktree after commit `a02043f7`. It extends
the bounded local HA ACME DNS-01 Agent writer smoke and Manager observed-state
model; it is not production evidence.

This increment allows explicit empty-RRset absence observations in the Manager
`hexdns-observed-state-v1` API/store/history path. The accepted absence shape is
strict: top-level `expectedRRset` is empty, every source `completeObservedRRset`
is empty, and `observedTTL` is `0`. Non-empty expected RRsets still require
non-empty observed RRsets and positive observed TTL values.

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for local lab persistence
of ACME DNS-01 HA present and cleanup observations through the Manager
observed-state API/store/history model. This remains bounded local Docker lab
evidence only.

## Verified Behavior

- `make lab-acme-dns01-agent-ha-smoke` runs the live ACME DNS-01 Agent writer
  path through Manager durable intent, signed auth-primary desired state, real
  `hexdns-agent poll-once` over HTTPS/mTLS, Unix-socket `hexdns-zone-writer`,
  HA PowerDNS hidden-primary mutation/readback, primary notify API, secondary
  AXFR, direct secondary DNS, and site A/site B dnsdist gateway probes.
- The HA smoke persists the present TXT RRset observation through
  `POST /api/v1/zones/{id}/observed-state` and verifies newest history
  readback. Present observed-state ID:
  `f40004db-a23e-4c39-abc4-c2bd0366f75d`.
- The HA smoke persists cleanup absence through the same Manager observed-state
  API/store/history path with an empty expected RRset, empty complete observed
  RRsets, and TTL `0`. Cleanup observed-state ID:
  `6d2440dd-feb7-4bd8-822e-4a745fa12cbc`.
- The cleanup observed-state artifact retains six observation sources:
  `hidden-primary`, `secondary-1`, `site-a-authoritative-vip-udp`,
  `site-a-authoritative-vip-tcp`, `site-b-authoritative-vip-udp`, and
  `site-b-authoritative-vip-tcp`.
- The cleanup artifact truthfully records RRset absence with serial divergence:
  `convergenceState=RRSET_CONVERGED_SERIAL_DIVERGED`,
  `driftState=SOA_SERIAL_DIVERGED`, and
  `dnsdistVipResult=MATCHED_RRSET_SERIAL_DIVERGED`.

## Verification

```text
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/topology.go internal/api/topology_test.go internal/api/observed_state_worker.go internal/api/observed_state_worker_test.go && go test ./internal/api -run "TestTopologyObservedState|TestObservedStateWorker" -count=1 -v'
bash -n scripts/dev/lab-acme-dns01-agent-writer-smoke.sh
make lab-acme-dns01-agent-ha-smoke
make lab-acme-dns01-agent-writer-smoke
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
```

All listed commands passed on 2026-07-25.

Retained machine-readable artifacts:

- `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-present-artifact.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-present-response.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-present-history.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-cleanup-artifact.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-cleanup-response.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-cleanup-history.json`
- `.hexdns-lab/acme-dns01-agent-writer/smoke-observation.json`

## Limitations

This is local lab evidence only. The cleanup RRset absence matched, but the
gateway cleanup path still reported SOA serial divergence and the artifact keeps
that divergence visible instead of claiming full no-drift convergence. The
dynamic-zone secondary observation still relies on delayed secondary startup
after the per-run zone metadata exists. This evidence does not prove production
observer behavior, production dnsdist/VIP behavior, production PostgreSQL or
PowerDNS operation, SecureCommKit/HexShield certificate lifecycle automation,
UAT, release, or GA.
