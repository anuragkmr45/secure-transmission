---
title: Current-source frontend quality and BFF session-boundary evidence
status: bounded-verification
scope: Verify the browser session boundary and frontend quality aggregate at current source 38c582e
owner_role: QA Engineer
last_reviewed_sha: 38c582e
last_reviewed_date: 2026-07-19
supersedes: [FRONTEND_QUALITY_DDC50BBC_EVIDENCE.md]
related_requirements: [TRD-TEST-003, NFR-SEC-001, NFR-MAT-010]
related_adrs: [ADR-0029]
---

# Current-source frontend quality and BFF session-boundary evidence

## Verified run

The authorized Docker-first commands ran at exact source SHA
`38c582e14c640fd6b35edd525fbb3a0b64106876`:

```text
make frontend-quality-image
make frontend-quality-all
```

The run passed on the available `linux/arm64` Docker host:

- fresh PostgreSQL BFF custody: `16/16`
- BFF/session/OIDC/TLS tests: `108/108`
- client and SSR builds, artifact/browser-secret scans: pass
- lint: 196 files, 0 errors, 16 warnings
- Playwright API/mock aggregate: `144/144`, zero skipped, flaky, or unexpected tests
- source stability and run-owned cleanup: pass

Image and source identities:

- Manager image: `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`
- Frontend quality image: `sha256:a71bce36cbf27010e3718ae7aba1aefa3534f2789b750d2c019c55c54562288b`
- source fingerprint: `8c177057071bb255080f71277f112177051376fa5de9ca49016ebf3021642a04`

Retained machine-readable evidence:

- `.hexdns-airgap-work/frontend-quality-evidence/t0395-38c582e1-70915.json`
- SHA-256: `e4ecff79e97a4217a56a0569cad2f4a5155b69f63839290beb45a755ed033c05`

## Security and certificate boundary

The BFF contract verifies that the browser receives only an opaque,
HttpOnly/Secure/SameSite session cookie while Manager and Keycloak access,
refresh, and ID tokens remain server-side. Legacy browser bearer keys are
cleared and the aggregate includes the no-bearer, CSRF, OIDC, source-truth,
permission, mock-isolation, and secret-exposure contracts.

This is current-source same-daemon ARM64 evidence. It does not clear
`HDNS-T0398`, which still requires an initially empty clean target and
independent egress-denial attestation. It also does not claim workload
certificate issuance, renewal, revocation, or CA rollover: SecureCommKit,
HexShield, or the approved site PKI owns that lifecycle. HexDNS only manages
the scoped ACME DNS-01 TXT challenge contract and its separate Agent
node-identity lifecycle.
