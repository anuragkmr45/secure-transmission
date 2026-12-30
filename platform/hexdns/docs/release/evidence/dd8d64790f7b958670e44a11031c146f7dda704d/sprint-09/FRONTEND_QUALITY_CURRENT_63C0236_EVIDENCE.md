---
title: Current-source frontend quality aggregate at 63c0236
status: current-source evidence
source_sha: 63c0236532dfb1472c627ccacbc0a50879e82722
scope: HexDNS browser BFF/session boundary and Dockerized frontend quality
---

# Current-source frontend quality aggregate at 63c0236

## Result

The approved Docker-first frontend aggregate passed at the current clean
documentation checkpoint. The browser/API boundary remains bearer-free: API
mode uses the opaque BFF session cookie and keeps OAuth tokens server-side.

## Evidence

Evidence:

- Retained machine-readable run:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-63c02365-58471.json`
- Retained evidence SHA-256:
  `b233406241497111c6ca4107efd570622cf4cc0d5fe5e184946e283b61c260f2`
- Source SHA:
  `63c0236532dfb1472c627ccacbc0a50879e82722`
- Source fingerprint:
  `497d511534e14509b0a92b6ffd78c8b05141f0bb364169a23272f11971990387`
- `hexdns-console/src/lib/api/client.ts:124-147` — browser Authorization
  headers are stripped and requests use same-origin credentials.
- `hexdns-console/server/bff-session.mjs:1696-1708` — hardened opaque
  HttpOnly/Secure/SameSite cookie construction.

## Verification

- `make frontend-quality-all`: PASS, run `t0395-63c02365-58471`.
- Fresh PostgreSQL BFF custody: `16/16`.
- BFF/OIDC/TLS tests: `108/108`.
- Browser/API/mock contracts: `144/144`, zero skipped, flaky, or unexpected.
- Client and SSR builds, artifact/browser-secret scans, and source stability:
  PASS.
- Lint: 196 files, zero errors, 16 warnings.
- Exact cleanup: zero project containers, networks, volumes, and runner
  containers; transient run root removed.
- Platform: `linux/arm64`; Docker Engine `29.5.3`.

## Limitations

This is same-daemon ARM64 evidence. It does not prove clean-target
qualification `HDNS-T0398`, independent egress-denial attestation, broad
Dockerized UAT, production IdP/MFA ceremony, multi-replica/failover
acceptance, or production certificate issuance/renewal/revocation.
