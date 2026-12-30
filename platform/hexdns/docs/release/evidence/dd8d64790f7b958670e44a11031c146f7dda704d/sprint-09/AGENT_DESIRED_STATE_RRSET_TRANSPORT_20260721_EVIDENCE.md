---
title: Complete zone RRset desired-state transport
status: partial
scope: HexDNS Version 1 Manager-to-Agent DNS publication boundary
reviewed_sha: 7447886
---

# Complete zone RRset desired-state transport

## Result

This slice expands the signed Manager-to-Agent desired-state envelope with a
complete, Manager-approved zone RRset projection. It is deliberately opt-in
and requires the existing signed, expiring per-zone delivery-fence policy.
When `zoneWriterEnabled` is enabled, the Agent now sends each fence-bound
projection through the node-local Unix-socket gateway and records exact
PowerDNS read-back hashes/SOA serials. Renderer-only profiles remain fail
closed when they receive serving-state RRsets.

## Evidence

Evidence:

- `services/manager-api/internal/models/node.go` defines
  `NodeDesiredStateZone` and its complete `RecordSets` payload. The field is
  included in `NodeDesiredState` and therefore participates in signed desired
  state canonicalization.
- `services/manager-api/internal/api/node.go` derives the payload only when
  `HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS=true`, requires signed/expiring zone
  delivery fences and the `auth-primary` role, and snapshots the Manager's
  managed-zone desired projection before issuance.
- `services/manager-api/internal/store/node_postgres.go` and
  `services/manager-api/internal/store/node_seed.go` persist and clone the
  payload; `services/manager-api/migrations/043_node_desired_state_zone_record_sets.sql`
  adds the JSONB transport projection with an array-shape check.
- `services/agent/internal/enrollment/enrollment.go` carries the matching
  desired-state types. `services/agent/cmd/hexdns-agent/main.go` keeps the
  default renderer-only profile fail closed, and the opted-in reconciliation
  path calls `applyDesiredStateWriter` only after service validation/reload;
  the result is persisted in the redacted apply-result `zoneWriter` summary.
- `services/manager-api/openapi/openapi.yaml` exposes the payload as a
  read-only `zoneRecordSets` response projection and documents that it is not
  serving-state proof.
- `services/agent/cmd/hexdns-agent/zone_writer.go` converts each payload zone
  into the existing writer contract only after exact zone-generation/hash and
  one-fence-per-zone binding; `verifyDesiredState` performs this validation
  before retaining the explicit no-gateway fail-closed result.
- `services/agent/internal/writer/unix_socket.go` adds an unprivileged,
  bounded Unix-socket transport client. It rejects relative, oversized,
  symlinked or non-socket paths, applies context/deadline limits, validates
  request windows and hides gateway response text behind generic errors.
- `services/agent/internal/writer/unix_socket_server.go` adds the protocol
  server foundation: every replace request is validated at the server clock,
  read requests are zone-validated, and backend failures return generic
  rejection responses. The backend interface remains the only place allowed
  to own PowerDNS credentials.
- `services/agent/internal/writer/powerdns_backend.go` implements an explicit
  PowerDNS HTTP backend behind that interface. It sends complete `REPLACE`
  RRsets, performs a GET read-back, verifies exact content, records the
  observed SOA serial, and supports CA/client-certificate TLS configuration;
  HTTP/TLS configuration mismatches fail closed.
- `services/agent/cmd/hexdns-zone-writer/main.go` and
  `services/agent/Dockerfile.writer` provide an explicit signal-aware,
  non-root gateway process with HTTPS required by default; the API key is
  supplied only through runtime environment and is not embedded in the image.
- `services/agent/internal/writer/unix_socket_listener.go` enforces an
  existing real parent directory, no-clobber startup, and mode `0600` socket
  cleanup.
- `services/agent/cmd/hexdns-agent/zone_writer.go` performs the Agent-side
  gateway call without carrying an API key, preserves bounded hash/SOA result
  data, and fails the health gate if a configured writer rejects a request.
- `services/agent/internal/writer/contract_test.go` exercises replace/read
  framing against a disposable Unix socket, server dispatch plus exact
  read-back, and endpoint symlink rejection.
- `services/manager-api/internal/config/agent_delivery_test.go`,
  `services/manager-api/internal/store/node_delivery_test.go`,
  `services/manager-api/internal/migrate/migrations_test.go`, and
  `services/agent/cmd/hexdns-agent/main_test.go` cover configuration gating,
  persistence cloning, migration presence and fail-closed Agent behavior.

## Verification

Dockerized `make fmt-check`, `make test-manager`, and `make test-agent` pass for
the source in this slice.

## Not implemented by this slice

- The privileged gateway process and backend image are packaged, and the
  Agent-side call is wired behind an explicit opt-in, but no durable
  idempotency/fence ledger, service unit, Compose instantiation, rollout, or
  production deployment wiring is enabled. A lost response after a remote
  write remains an uncertain outcome; local rollback cannot claim to restore
  the remote RRset.
- No SOA serial allocator, renewable PowerDNS-enforced lease, promotion/epoch
  ceremony, independent serving observer, activation reload, or rollback
  executor is claimed.
- The feature flag remains disabled by default, and this evidence does not
  close HDNS-B0011, HDNS-B0012, production/UAT, release, or GA gates.
