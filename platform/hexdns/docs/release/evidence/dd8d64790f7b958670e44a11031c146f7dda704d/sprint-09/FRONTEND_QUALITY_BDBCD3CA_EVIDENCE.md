# Frontend quality and regression evidence — `t0395-bdbcd3ca-6408`

Date: 2026-07-19  
Source commit: `bdbcd3ca534953b69a2089b57d421e6cf20af7d0`  
Evidence file: `.hexdns-airgap-work/frontend-quality-evidence/t0395-bdbcd3ca-6408.json`  
Evidence SHA-256: `4a24e4698ed3fd73a39536362be07d8a25f91f5fa2782c07478b6290bb2acb3a`

## Result

The authorized Docker-first frontend gates passed on the current source:

- `make frontend-quality-image` built the pinned Manager and frontend quality images for the `linux/arm64` target.
- `make frontend-quality-all` passed the fresh-PostgreSQL BFF custody suite (`16/16`), BFF/OIDC unit suite (`104/104`), client/SSR builds, artifact and browser-secret scans, and lint (`194` files, zero errors, `16` warnings).
- Playwright discovered and executed `144/144` API/mock browser contracts with zero skipped, flaky, or unexpected tests.
- The run recorded source stability, exact run-owned cleanup, and no project containers, networks, or volumes remaining.

## Security boundary verified

The browser-session contracts continue to pass: the browser sends same-origin requests with an opaque cookie and no bearer `Authorization` header; Keycloak and Manager access/refresh tokens remain server-side. Mock authentication is confined to the explicit mock lane and produces no Manager traffic.

## Qualification boundary

This is current-source same-daemon evidence on the local Docker Desktop ARM64-targeted runtime. It does not satisfy `HDNS-T0398`'s separate clean-target qualification, independently issued egress-denial attestation, or production/release/UAT acceptance. It also does not prove workload certificate issuance, rotation, CA rollover, or live DNS-daemon activation.
