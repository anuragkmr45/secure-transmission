# Frontend quality aggregate — a4bd40e

## Scope

`make frontend-quality-image` and `make frontend-quality-all` passed at
committed source `a4bd40e`. The run exercised the pinned frontend image,
Manager fixture, PostgreSQL BFF custody, build, lint, browser/API contracts,
mock contracts, and exact cleanup.

## Retained run

Evidence:

- Run ID: `t0395-a4bd40ed-28386`
- Retained JSON: `.hexdns-airgap-work/frontend-quality-evidence/t0395-a4bd40ed-28386.json`
- Retained JSON SHA-256: `ec571520373a71e4ddaed38c827db36fb47a0750c2f48040300ab14eada0b6ae`
- Source: `a4bd40ed7328505377be42cb18faa312de7b27fb`
- Source fingerprint: `ee6a5435507f4d73a5fc873b046cee79c8f80b1a1662c8f08cefcfe11fbd8e4c`
- Platform: `linux/arm64`
- Contract: 146 discovered, 146 executed, 146 expected; zero skipped, flaky,
  or unexpected tests
- Build: client and server bundles passed
- Lint: 196 files, zero errors, 16 warnings
- PostgreSQL BFF custody: 16/16 passed
- Browser security/API tests: 108/108 passed
- Cleanup: zero project containers, networks, or volumes; source unchanged

## Image identities

Evidence:

- Quality image: `sha256:4f19ae6b5b1a2a89fb8fe03b84798f286507a09cdd7a9881ce31394293e24e2e`
- Manager image: `sha256:f5f6096455cf4db143472e903461ec11ea623ba8387824ce3b75bf2a779cd12d`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

This is bounded same-daemon ARM64 quality evidence. It is not independent
clean-target qualification, broad production/UAT acceptance, or release/GA
approval; those remain open, including HDNS-T0398.
