---
title: Current Dockerized frontend quality evidence
status: current-source-bounded
scope: HexDNS V1 frontend build, lint, and API/mock browser contract gate
owner_role: QA Lead
last_reviewed_sha: 1dc7e26
last_reviewed_date: 2026-07-20
related_requirements: [GA-CONTRACT-001, NFR-REL-001, NFR-SEC-001]
related_adrs: [ADR-0027, ADR-0029, ADR-0031]
---

# Current Dockerized frontend quality evidence

## Result

The explicitly authorized `make frontend-quality-image` followed by
`make frontend-quality-all` passed against committed source
`1dc7e265ca11a668601834511114b9ac1af4dd9a` (short SHA `1dc7e26`). The
retained run was `t0395-1dc7e265-80728` in isolated project
`hexdns_frontend_1dc7e265_t0395-1dc7e265-80728`.

The fresh PostgreSQL BFF custody contract passed `16/16`; BFF/session/OIDC/TLS
tests passed `108/108`; client and SSR builds passed; lint covered 196 files
with zero errors and 16 warnings; artifact and browser-secret scans passed;
and the API/mock browser contract suite passed `146/146` with zero skipped,
flaky, or unexpected tests. The new mock Secure DNS certificate-boundary
contract passed as test 135. Source stability and exact project cleanup also
passed.

Retained machine-readable evidence:

```text
.hexdns-airgap-work/frontend-quality-evidence/t0395-1dc7e265-80728.json
SHA-256: 658b2d240da2365ed20e7d25b8ea20eb9d25c5c8db266bb28905c8560f9e3f42
```

The run used the approved `linux/arm64` fixtures:

```text
PostgreSQL: sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
Manager:    sha256:4db1b8b205aa7ec5aebb37cb07cc422148e23c84c3700b9cbf6ef070af94d40e
Quality:    sha256:3c662943fc2eb5d75b05c740ac07b56a259048ac00604b64f9a0ba2c9178363b
```

## Boundaries

This is same-daemon ARM64 Dockerized frontend evidence. It proves the
repository's bounded build, lint, BFF custody, and API/mock browser contracts;
it does not prove clean-target air-gap qualification, independent public-egress
attestation, broad role UAT, production certificate/identity lifecycle,
PowerDNS writer fencing, failover/PITR, release provenance, or GA. The known
linux/amd64 Unbound emulation warning and unavailable optional Docker SBOM
plugin remain outside this gate.

The certificate fixture regression is deliberately UI-truthfulness coverage:
it does not issue, rotate, revoke, bind, or reload an application certificate.
Those operations remain owned by site PKI/SecureCommKit/HexShield, while
HexDNS's ACME DNS-01 role is limited to authorized temporary
`_acme-challenge` TXT proof.
