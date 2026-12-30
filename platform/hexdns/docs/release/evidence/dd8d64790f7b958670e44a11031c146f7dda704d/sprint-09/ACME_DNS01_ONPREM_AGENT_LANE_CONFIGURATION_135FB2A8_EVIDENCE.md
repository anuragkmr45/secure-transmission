---
title: ACME DNS-01 on-prem Agent lane configuration evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 On-Prem Agent Lane Configuration

## Scope

This evidence covers a bounded production-profile configuration correction
after commit `135fb2a8`. The on-prem VM1 Manager profile already required
fenced Agent zone delivery, signed desired-state envelopes, and expiry
enforcement. It now also enables the Manager zone-record-set compiler and
file-key encrypted challenge-value custody required for ACME DNS-01 present and
cleanup requests to enter the fenced Agent publication lane.

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED` for on-prem configuration
alignment. This is static Compose, environment, documentation, and contract-test
evidence only; it is not production runtime, UAT, or certificate issuance proof.

## Verified Behavior

- `deploy/onprem/docker-compose.vm1-management.yml` sets
  `HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS: "true"` alongside
  `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES: "true"`.
- The VM1 Manager profile defaults to `HEXDNS_SECRETS_ENCRYPTION_MODE=file-key`,
  `HEXDNS_SECRETS_KEY_FILE=/manager-secrets/secrets.key`,
  `HEXDNS_SECRETS_KEY_ID=manager-primary`, and
  `HEXDNS_SECRETS_DEV_AUTO_CREATE=false`.
- The Manager secrets directory is mounted read-only from
  `HEXDNS_MANAGER_SECRETS_DIR` to `/manager-secrets`.
- `deploy/onprem/.env.example` exposes the same settings and documents that the
  secrets key is provisioned by the approved custody process.
- `deploy/onprem/README.md` tells operators to provision a root-owned
  Manager secrets key before starting VM1, with development auto-create
  disabled.
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md` now states that fenced
  DNS-01 present/cleanup requires zone-record-set delivery, signed/expiring
  desired state, and encrypted challenge-value custody; missing prerequisites
  fail closed instead of falling back to direct Manager/provider mutation.
- `scripts/quality/tests/test_onprem_agent_signing.py` now enforces the VM1
  compose, `.env.example`, and README contract for the ACME Agent publication
  prerequisites.

## Verification

```text
python3 scripts/quality/tests/test_onprem_agent_signing.py
make contract-check-strict
```

Both listed commands passed on 2026-07-25.

## Limitations

This does not start the on-prem four-VM topology, prove production PostgreSQL or
PowerDNS operation, prove production dnsdist/VIP convergence, issue a workload
certificate, rotate a workload certificate, exercise SecureCommKit or
cert-manager webhook code, close UAT, or close GA/release gates. It only closes the
configuration contradiction where the production profile required Agent fences
but omitted prerequisites for ACME DNS-01 Agent intent recording.
