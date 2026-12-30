---
title: HexDNS current frontend quality evidence at d164c36
status: bounded-candidate
scope: Same-daemon linux/arm64 frontend quality run after Agent certificate ancestor hardening
owner_role: QA Lead
last_reviewed_sha: d164c3677d89d4d455dfb1e3e02e0c8218f8dbfd
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [TRD-TEST-003, NFR-REL-001]
related_adrs: [ADR-0027]
---

# Current frontend quality evidence

## Verified test evidence

The authorized current-source Docker run completed with:

```text
make frontend-quality-image
make frontend-quality-all
```

Evidence:

- Run: `t0395-d164c367-92058`.
- Retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-d164c367-92058.json`.
- JSON SHA-256: `4827270ac719e42f4fb866d3ca260a71bc5398efb8aee19f186401674cac3a92`.
- Source SHA: `d164c3677d89d4d455dfb1e3e02e0c8218f8dbfd`.
- Source fingerprint used by the frontend harness: `7022f9cf35ae4a53cf8eb46387103ac2519f803f939ff297a8ae1df6459cb52a`.
- Platform: `linux/arm64`; Docker Server `29.5.3`.
- Manager image: `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`.
- Frontend quality image: `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`.
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- BFF PostgreSQL custody: `16/16`.
- Browser/API/mock contracts: `144/144`, zero skipped, flaky or unexpected tests.
- Build, zero-error lint, artifact/secret scans and exact cleanup all passed; cleanup reported zero project/runner containers, networks and volumes and unchanged source.

## Qualification boundary

This is verified same-daemon Docker evidence. The linux/arm64 run still uses the
repository's emulated amd64 Unbound fixture where applicable. It does not prove
the clean-target import, independently supplied public-egress denial evidence,
broad UAT, production, release or GA gates required by `HDNS-T0398`. The formal
blocker remains open until those independent attestations and a disposable
initially empty target are available.

The run verifies the browser security boundary: API mode uses only the
same-origin hardened session cookie, while OAuth/Manager bearer tokens remain
server-side BFF state. It does not change certificate ownership. Workload and
application certificate issuance, renewal, revocation and CA rollover remain
SecureCommKit/HexShield or the approved site trust plane responsibility; the
HexDNS ACME lane carries temporary `_acme-challenge` TXT proof only. Agent
node-identity certificates are a separate Manager/Agent PKI lifecycle.
