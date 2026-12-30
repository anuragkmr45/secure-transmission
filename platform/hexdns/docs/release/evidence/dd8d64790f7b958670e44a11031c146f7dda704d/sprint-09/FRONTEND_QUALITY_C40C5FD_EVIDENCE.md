---
title: Frontend quality aggregate at c40c5fd
status: Review
owner_role: QA Lead
---

# Frontend quality aggregate at `c40c5fd`

## Evidence

The authorized Docker-first aggregate ran at current committed source
`c40c5fd24e3b6f69f40efb788f4633072a7aa07d` on Docker Desktop `linux/arm64`
(`29.5.3`):

```text
make frontend-quality-image
make frontend-quality-all
```

- Run: `t0395-c40c5fd2-8422`; runner: `t0395-c40c5fd2-8574-3069`.
- BFF PostgreSQL custody: 16/16.
- BFF/OIDC/TLS tests: 108/108.
- Client/SSR builds, artifact and browser-secret scans: pass.
- Lint: 196 files, zero errors, 16 warnings.
- Browser/API/mock contracts: 144/144, zero skipped, flaky, or unexpected tests.
- Source fingerprint:
  `ea0effefc8d467921a854d1d854e285da39371eacb7a8d8701e618ee7a83e384`.
- Manager image:
  `sha256:eb476644690fdedf69fb153ad209a03014e9e553265514df8f62e3ff76bab381`.
- Frontend quality image:
  `sha256:638a7c301ced74fcb7b44a28db1e4b28ccebdcff0097497495fcee9eb4a520f4`.
- Retained JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-c40c5fd2-8422.json`.
- Retained JSON SHA-256:
  `3a23c1301b35e7418bd62ba0726a4ab3cc88c5414776e95d5b9316cadec6a02b`.
- Exact cleanup passed with zero project/runner containers, networks, and
  volumes; source remained unchanged. The retained JSON is mode `0600`.

## Boundary

This is current-source same-daemon ARM64 evidence. It does not satisfy
`HDNS-T0398`: the shared daemon is not an initially empty disposable target and
no independent external egress-denial attestation was supplied. It also does
not prove production PKI/certificate lifecycle, broad role UAT, or GA
acceptance.
