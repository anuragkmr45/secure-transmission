# Current-source frontend quality evidence

## Result

At committed source `23bb366`, the authorized Dockerized frontend quality
aggregate passed in an isolated same-daemon `linux/arm64` run:

- PostgreSQL BFF custody: 16/16
- BFF/session/OIDC/TLS tests: 108/108
- Browser/API/mock contracts: 146/146
- Skipped, flaky, and unexpected browser tests: 0/0/0
- Client and server builds: passed
- Browser artifact and secret scans: passed
- ESLint: 196 files, 0 errors, 16 warnings
- Version parity: passed
- Exact container, network, volume, source-stability, and run-root cleanup: passed

## Evidence

Evidence:

- Source commit: `23bb366d2b655336b3506708541935d9257da119`
- Source fingerprint: `7126e108ed2a08ee773c154345f239bd93c42dcdef2cf4386443a1b579c1ae20`
- Retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-23bb366d-51800.json`
- Retained JSON SHA-256: `62e3467b31b8ae87a576da0df058733617843054b2d888aa9a92ae975bf35250`
- Quality image: `sha256:fe10920ad7bfa3acadf981bc7ce6849f99d05b319bc56336ec19f1088418d2ae`
- Manager fixture image: `sha256:3d407a81ca4b10fcf3ab6c3c8f0b2907270c271f971fbeead6cec477b6f34606`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- Run ID: `t0395-23bb366d-51800`

## Scope and remaining work

This is current-source same-daemon ARM64 contract evidence. It does not prove
clean-target Docker import, independently supplied manifest verification,
independent egress-denial evidence, broad browser UAT, production identity or
certificate lifecycle, multi-replica failover, release provenance, or GA
readiness. `HDNS-T0398` remains blocked until the disposable clean target and
external attestations are available.
