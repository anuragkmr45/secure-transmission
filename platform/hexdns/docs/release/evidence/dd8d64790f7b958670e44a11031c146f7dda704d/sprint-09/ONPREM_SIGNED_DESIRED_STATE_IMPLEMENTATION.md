---
title: On-prem signed desired-state Manager/Agent boundary
status: Review
owner: Security Engineer
---

# On-prem signed desired-state Manager/Agent boundary

## Scope

The on-prem VM1/VM3 Compose profiles now agree on the desired-state trust
contract. VM1 signs and expires Agent envelopes with an operator-provisioned
key pair; VM3 verifies the matching public key. This is a deployment
configuration boundary, not a claim that HexDNS is a production CA or HSM.

## Implementation

- `deploy/onprem/docker-compose.vm1-management.yml` enables
  `HEXDNS_DESIRED_STATE_SIGNING_ENABLED=true`, points Manager at the mounted
  signing pair, disables development auto-create, and enables expiry
  enforcement. The signing directory is read-only and mounted only on VM1.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` already requires
  explicit mTLS, signed desired state, expiry enforcement, and the public key
  under the Agent trust directory; this contract is now backed by a signing
  Manager profile rather than an unsigned default.
- `deploy/onprem/.env.example` documents the root-owned VM1 key directory,
  public-key transfer to VM3, and the bounded envelope lifetime.
- `deploy/onprem/README.md` states the provisioning order and fail-closed
  behavior. The private key remains on VM1; only the matching public key is
  copied to VM3.
- `scripts/quality/tests/test_onprem_agent_signing.py` verifies the Compose,
  environment-example, and operator-documentation contract and rejects
  development signing-key auto-create in the Manager profile.

## Verification

```text
python3 scripts/quality/tests/test_onprem_agent_signing.py
python3 scripts/quality/check_compose.py
git diff --check
```

These checks pass for the current source. The operator-provisioned key pair,
public-key distribution, live mTLS/signed delivery, key custody/rotation,
multi-replica rollout, independent UAT, and production acceptance remain open.
SecureCommKit/HexShield/site PKI remains the external authority for workload
certificate issuance and rotation.
