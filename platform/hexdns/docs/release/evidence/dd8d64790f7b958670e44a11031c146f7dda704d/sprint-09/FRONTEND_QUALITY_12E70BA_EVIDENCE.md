# Frontend quality aggregate at required-mTLS policy source

## Scope and boundary

This record retains the authorized Dockerized frontend/BFF aggregate at exact
source `12e70baf21076e80afe46b83ff72b94ef5c3fcef`, after the Agent required-mTLS
signed-state guard. It is same-daemon `linux/arm64` evidence only. It does not
qualify the clean-target ARM64 task `HDNS-T0398`, independent egress
attestation, production Agent mTLS/reconnect, or workload-certificate
lifecycle.

## Result

- Run: `t0395-12e70baf-42140`; runner:
  `t0395-12e70baf-42290-2169`.
- Retained JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-12e70baf-42140.json`.
  SHA-256: `2c84543a1bf6a03b9a7eb2052c80f809232775cce46bbd5c99348ec91ea7563c`.
- Source fingerprint:
  `7022f9cf35ae4a53cf8eb46387103ac2519f803f939ff297a8ae1df6459cb52a`;
  context SHA-256:
  `911cf1c4f1a67e801c17225e720cbc83538711ea9e554c5c45358b7c05db1f1e`.
- PostgreSQL BFF custody: `16/16`.
- Browser/API/mock contracts: `144/144`, with zero skipped, flaky, or
  unexpected outcomes.
- Lint: 194 files, zero errors, 16 warnings. Client/SSR builds, artifact
  scans, browser-secret scans, source stability and exact cleanup passed.
- Toolchain: Docker Server `29.5.3`, Bun `1.3.5`, Playwright `1.60.0`,
  Chromium `148.0.7778.0`, platform `linux/arm64`.

## Security interpretation

The BFF tests continue to prove that OAuth/Manager bearer material remains
server-side and the browser uses only the opaque secure session boundary. The
Agent policy change is covered by Go config tests and is not exercised by this
frontend aggregate. Production mTLS/reconnect, signing-key custody/rotation,
CA rollover, PowerDNS fencing, UAT and clean-target qualification remain open.

Evidence:

- `hexdns-console/server/bff-session.test.mjs`
- `hexdns-console/e2e/specs/bff-browser-session-contract.spec.ts`
- `hexdns-console/e2e/specs/bff-keycloak-session-security.spec.ts`
- `services/agent/internal/config/config.go`
- `services/agent/internal/config/config_test.go`
