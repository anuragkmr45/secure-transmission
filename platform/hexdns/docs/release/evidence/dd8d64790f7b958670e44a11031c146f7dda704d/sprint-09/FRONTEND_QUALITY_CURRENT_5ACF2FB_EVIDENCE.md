# Frontend quality aggregate — 5acf2fb

## Scope

The authorized `make frontend-quality-image` followed by
`make frontend-quality-all` passed at the current source checkpoint. The run
covered the pinned frontend image, Manager fixture, fresh PostgreSQL BFF
custody, build, lint, artifact and browser-secret scans, API/browser contracts,
mock contracts, version parity, and exact cleanup.

## Retained run

Evidence:

- Run ID: `t0395-5acf2fb0-40590`
- Retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-5acf2fb0-40590.json`
- Retained JSON SHA-256: `ef7db3349423cd21e2377763c1b65d75a7884fcec1bf543c55e82e1741a80fb5`
- Source checkpoint: `5acf2fb`
- Source fingerprint: `03bafbcc63fb7cb619051df0bef874203c04d2d8e2f9254fe7131f15d3da80fb`
- Platform: `linux/arm64`
- Browser/API/mock contracts: 146 discovered, 146 executed, 146 expected;
  zero skipped, flaky, or unexpected tests
- PostgreSQL BFF custody: 16/16 passed
- BFF/session/OIDC/TLS suite: 108/108 passed
- Client and server builds: passed
- Lint: zero errors; existing warnings remain reported by the quality tool
- Artifact and browser-secret scans: passed
- Exact cleanup and source-stability checks: passed

## Image identities

Evidence:

- Quality image: `sha256:a73f49c17415eb329ce34c2dd2508031e4c3ebdb268167f29fdddca652c4be3a`
- Manager image: `sha256:da93c743e8255997bce359af5d042aee2c88a7b3b90b071afae530d725cf33ca`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

This is bounded same-daemon ARM64 evidence. It does not satisfy clean-target
HDNS-T0398 qualification, independent egress attestation, broad independent
QA/UAT, production PKI lifecycle, failover, release, or GA acceptance.

The first full-gate invocation stopped before product assertions because the
local Manager fixture lacked an approval record. Rebuilding the exact
source-bound fixture with `make frontend-quality-image` restored the supported
approval precondition; the unchanged full gate then passed.
