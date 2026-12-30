---
title: Agent desired-state trust-anchor runtime revalidation
status: current-source evidence
source_sha: 4ffdf2566da71c71f826f06884319e2e531a7ee5
scope: Agent delivery-time desired-state signature verification
---

# Agent desired-state trust-anchor runtime revalidation

## Result

Commit `c45883f02f3fdd193eebd5ecd749a37ca7aaf104` extends the startup trust
anchor invariant into delivery-time verification. Every configured public-key
file reread now requires a non-empty regular file no larger than 16 KiB. A
symlink, non-regular file, missing file, oversized file, or unreadable file is
rejected before signature verification, with a generic path-free error.

The follow-up lab commits `7d9917326f419d954505b3228ee5d7461758c6b4` and
`4ffdf2566da71c71f826f06884319e2e531a7ee5` make the lease-window assertions
portable for Go RFC3339 timestamps with variable fractional-second precision.
They do not relax the five-minute lease checks.

This prevents a later filesystem replacement from bypassing the startup guard
while the Agent reconciles a desired-state delivery. The configured key remains
an Ed25519 PKIX public key, and payload signature, hash, expiry, nonce, scope,
and generation checks remain unchanged.

## Evidence

Evidence:

- `services/agent/internal/signing/signing.go:24-26,87-108` bounds and
  revalidates the configured trust-key file with `os.Lstat` before reading it.
- `services/agent/internal/signing/signing_test.go:109-158` covers a valid
  signature plus expected-red runtime symlink and oversized-file replacements.
- The expected-red Docker test failed before the implementation because a
  symlinked configured key was accepted; the same focused test passed after
  the implementation.
- Dockerized `make test-agent` passed all Agent packages, including signing;
  `make fmt-check` and `make lint` passed.
- The corrected lab sequence (`make lab-up`, then
  `make lab-agent-secure-smoke`, then `make lab-down`) passed enrollment,
  pinned signed desired-state verification, dead-letter retry, node-authenticated
  lease renewal, health-gated reporting, and exact teardown.
- The full Docker regression (`make lab-up`, `make test-regression`,
  `make lab-down`) passed Manager and Agent packages, API fixtures,
  PowerDNS/Unbound/dnsdist paths, provider read-back, governed workflow,
  secure-Agent delivery, service-health restart/idempotency, HA DNS, and
  scheduler QA `61/61` across 41 migrations. Retained evidence is
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-4ffdf256-1784477717-97982.json`
  (SHA-256 `f7a7812cc888265bbe8d11419e7c8fa2f1b91d76571ce06e9395ca41072dd574`);
  its source fingerprint was unchanged and cleanup reported zero containers,
  networks, and volumes. The evidence JSON records `dirtyState=true` because
  the documentation synchronization files were pending during the run; no
  product/runtime file changed during the run.

The known pinned linux/amd64 Unbound emulation warning on the ARM64 host is a
separate clean-target qualification limitation. This slice does not claim
production mTLS/reconnect, CA rollover, workload certificate lifecycle,
PowerDNS writer fencing, independent DNS observation, or GA readiness.
