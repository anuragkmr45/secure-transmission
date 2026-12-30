---
title: Agent zone-writer contract foundation evidence
status: partial
scope: HexDNS Version 1 Agent-side DNS writer boundary
reviewed_sha: a767d78
---

# Agent zone-writer contract foundation

## Verified from code

- `services/agent/internal/writer/contract.go` defines a versioned,
  complete-RRset replacement envelope with delivery identity, idempotency key,
  zone generation, zone/recovery epochs, fencing token and an explicit validity
  window.
- The contract rejects duplicate owner/type sets and duplicate values, sorts
  canonical RRsets deterministically, limits record/value sizes, requires owner
  names to remain inside the requested zone, and verifies exact read-back.
- The `Gateway` interface exposes only `Replace` and `Read`; it carries no
  PowerDNS API key, database credential, or private key. The intended
  implementation boundary remains a privileged loopback/Unix-socket gateway.
- `services/agent/internal/config/config.go` adds an explicit disabled-by-
  default `zoneWriterEnabled` flag and requires an absolute socket path and
  `allowApply=true` before opt-in.

## Verified from tests

- `services/agent/internal/writer/contract_test.go` covers deterministic
  ordering/hash stability, duplicate and out-of-zone rejection, validity-window
  enforcement, exact read-back mismatch, missing-fence rejection and unsupported
  record types.
- `services/agent/internal/config/config_test.go` covers disabled defaults and
  fail-closed partial/relative socket configuration.
- Dockerized `make fmt-check` and `make test-agent` pass at the recorded source.

## Not implemented by this slice

- No gateway process or Unix-socket server exists yet.
- The Agent desired-state envelope and Manager migrations do not carry the
  `RecordSets` payload through to this contract.
- No PowerDNS mutation, SOA serial allocation, renewable lease allocator,
  epoch/promotion ceremony, independent serving observer, rollback executor,
  or production UAT is claimed.

This evidence is a contract/validation foundation only. It does not close
HDNS-B0011, HDNS-B0012, or the production/GA gates.
