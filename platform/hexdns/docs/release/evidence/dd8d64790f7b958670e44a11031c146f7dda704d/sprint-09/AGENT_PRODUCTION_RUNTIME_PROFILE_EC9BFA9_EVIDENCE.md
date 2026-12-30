---
title: Agent explicit production runtime security profile
status: current-source evidence
source_sha: 0263e53f8a68d5e47d9d77b9ef19c50f819e257f
scope: Agent configuration fail-closed boundary and on-prem VM3 wiring
---

# Agent explicit production runtime security profile

## Result

Commit `ec9bfa9ecf360380ec44ee4b3a7e531f5c529f6f` adds an explicit
`runtimeProfile` to Agent configuration. Follow-up commit
`0263e53f8a68d5e47d9d77b9ef19c50f819e257f` makes the packaged image select
the same production profile by default. The default `lab` profile preserves
the documented HTTP/auto and bearer compatibility fixtures. The on-prem VM3
Compose profile selects `production` explicitly.

The production profile fails closed at configuration load unless all of the
following are true:

- the Manager URL uses HTTPS;
- `authMode=mtls` and `requireMTLS=true`;
- desired-state signature verification is enabled;
- desired-state expiry enforcement is enabled; and
- `allowInsecureHTTP=false`.

Unknown profiles are rejected. The configured Ed25519 public key is still
validated by the existing startup and delivery-time trust-anchor guards; this
slice does not provision keys or claim a live mTLS handshake.

## Evidence

Evidence:

- `services/agent/internal/config/config.go`: `Config.RuntimeProfile`, the
  `HEXDNS_AGENT_RUNTIME_PROFILE` loader, profile normalization, and
  `validateSecurity` production requirements.
- `services/agent/internal/config/config_test.go`:
  `TestLoadProductionRuntimeProfileRequiresSecurityControls`,
  `TestLoadRejectsUnknownRuntimeProfile`, and
  `TestLoadReadsProductionRuntimeProfileFromEnvironment`.
- `services/agent/internal/diagnostics/diagnostics.go`: diagnostics snapshots
  expose the selected profile without exposing credentials.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` and
  `deploy/onprem/.env.example`: VM3 selects `production`; the lab Compose
  compatibility path does not set the profile.
- `scripts/quality/tests/test_onprem_agent_signing.py`: static contract
  requires the production profile in the VM3 deployment and packaged image.
- `services/agent/Dockerfile`: production image default
  `HEXDNS_AGENT_RUNTIME_PROFILE=production`.
- Expected-red Dockerized configuration tests failed before the new field and
  profile constants existed; the same focused tests passed after
  implementation.
- Dockerized `make test-agent`, `make fmt-check`, `make lint`,
  `python3 scripts/quality/tests/test_onprem_agent_signing.py`,
  `python3 scripts/quality/check_compose.py`, and `git diff --check` passed.
- The image-default follow-up changed only the Dockerfile environment and its
  static contract; the full regression below was run at the preceding
  runtime-equivalent source `ec9bfa9` before that image-only change.
- The clean Docker regression at this committed source passed Manager and
  Agent packages, API fixtures, PowerDNS/Unbound/dnsdist, provider read-back,
  governed workflow, secure-Agent, service-health, HA DNS, and scheduler QA
  `61/61` across `41` migrations. Retained evidence:
  `.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-ec9bfa9e-1784478928-8896.json`
  (SHA-256
  `704476b7ad3e32c73ead6dff9aa509cb4f098613d4f5a1cd78aa76d9aa5ab811`).
  The JSON records `head=ec9bfa9ecf360380ec44ee4b3a7e531f5c529f6f`,
  `sourceUnchanged=true`, `dirtyState=false`, zero failed scenarios, and
  zero containers/networks/volumes after teardown. The host emitted the known
  pinned linux/amd64 Unbound emulation warning.

## Boundaries and remaining gaps

This is implemented and used for the packaged/on-prem Agent startup contract. It is
not evidence of live production mTLS, certificate issuance or renewal,
revocation, CA rollover, trusted-time qualification, reconnect-before-
retirement, multi-replica rollout, PowerDNS writer fencing, independent DNS
observation, effective daemon activation, UAT, GA, or the clean-target ARM64
qualification blocker `HDNS-T0398`.

Workload/application certificate issuance and lifecycle remain outside
HexDNS, in the approved site PKI/SecureCommKit/HexShield trust plane. HexDNS
only supplies DNS-01 proof where that integration is used.
