# On-Prem Production Envelope Environment Evidence

Date: 2026-07-26
Source commit: a79492ce18a32deea9973d9b43dd25c3eefa98dc
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The on-prem production profile now aligns Manager-issued desired-state envelope
environment with the VM3 Agent production runtime expectation. VM1 Manager
emits `production` desired-state envelopes by default, and VM3 Agent expects
`production` envelopes by default.

## Evidence

- `deploy/onprem/docker-compose.vm1-management.yml` sets
  `HEXDNS_DESIRED_STATE_ENVIRONMENT=production` by default for Manager.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` already sets
  `HEXDNS_AGENT_EXPECTED_ENVIRONMENT=production` by default for Agent.
- `deploy/onprem/.env.example` now includes both values so operator-managed
  environments keep Manager and Agent envelope boundaries aligned.

## Reviewed Hashes

- `deploy/onprem/.env.example`: `9bc4937379b4219e16f38efb20dfb257a8db8e5e32d4b2231e23d6c75ef09f86`
- `deploy/onprem/docker-compose.vm1-management.yml`: `cf8c7a9c61e13b48915e9d98f7b0de2c50fa7e25221d6285e75913d092c77555`
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`: `ec5a64282bdfbcf1f6d82a57423ff404372e2a447fca7a268888a71d283053d9`

## Verification

- `make contract-check-strict` passed, including 11/11 compose renders.
- `make docs-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `make tracker-check` passed with tracker validation, traceability validation, and 189/189 validator tests.
- `git diff --check` passed.

## Limits

This is bounded on-prem configuration evidence only. It does not prove live
production mTLS reconnect, external signing-key custody or rotation ceremony,
revocation distribution, CA rollover, multi-replica continuity, independent
QA/UAT, clean-target `HDNS-T0398`, release, production acceptance, or GA.
`HDNS-B0013` remains In Progress.
