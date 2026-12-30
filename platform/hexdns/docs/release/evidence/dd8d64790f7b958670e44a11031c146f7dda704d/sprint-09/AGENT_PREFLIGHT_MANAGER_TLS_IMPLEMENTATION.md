---
title: Agent preflight Manager TLS trust boundary
status: Review
owner: Security Engineer
---

# Agent preflight Manager TLS trust boundary

## Scope

This slice makes the Agent's Manager reachability preflight use the same
configured trust boundary as the operational Manager client. It does not
change the reconciliation protocol, issue certificates, or replace the
SecureCommKit/HexShield/site-PKI ownership of certificate issuance and
revocation.

## Implementation

- `preflight.Run` now calls `ManagerReachableWithConfig` instead of probing
  with an unconfigured `http.Client`.
- Explicit CA and client certificate/key paths are loaded through the shared
  `mtls.ClientTLSConfig` helper.
- Explicit `mtls` or `requireMTLS=true` requires a complete enrolled CA,
  certificate, and private key set; missing material is a failed preflight
  result rather than a misleading network warning.
- `auto` mode discovers an existing state-directory identity generation when
  present and otherwise preserves its documented HTTPS system-root fallback.
- Existing `ManagerReachable(string)` remains available for simple callers and
  keeps its network-only compatibility behavior.

Evidence:

- `services/agent/internal/preflight/preflight.go`: `Run`,
  `ManagerReachableWithConfig`, `managerTLSConfig`, and `managerReachable`.
- `services/agent/internal/preflight/preflight_test.go`: trusted HTTPS CA
  probe and missing-required-mTLS negative coverage.
- `services/agent/internal/mtls/mtls.go`: shared TLS material parsing and
  required mTLS guard.

## Verification

```text
make test-agent
```

The complete Dockerized Agent package suite passes. Live on-prem Manager
handshake, production certificate rollout, CA rollover, revocation, trusted
time, multi-replica continuity, independent UAT, and clean-target ARM64
qualification remain open.
