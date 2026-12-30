# BFF trusted-proxy client identity implementation

## Status and scope

This is accepted same-daemon implementation and regression evidence for a bounded part of `HDNS-B0008`. It closes the source-level absence of an explicit reverse-proxy identity contract, but it does not complete the parent defect, qualify a real reverse proxy or secured proxy-to-BFF link, prove a highly available proxy rollout, or constitute independent QA, UAT, release, production, or GA acceptance. Product status remains **NO-GO / UNVERIFIED**.

Exact implementation source: `5f8d0bed672bad4e366d5e855e55ac5a60f5ff11` (`feat(console): validate trusted proxy identity`).

Browser token custody is unchanged: the browser receives only the short-lived opaque Secure/HttpOnly/SameSite cookie, and Manager/Keycloak access, refresh, and ID tokens remain encrypted on the BFF/server side.

## Implemented contract

- Trusted-proxy mode is disabled by default. With no `HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES`, the accepted socket peer remains the pre-session limiter identity and forwarding headers from clients are ignored.
- The opt-in value accepts at most sixteen unique exact numeric IPv4 or IPv6 socket addresses. Hostnames, CIDRs, client networks, empty entries, duplicates, zone identifiers, and malformed values fail startup.
- The BFF trusts `X-Forwarded-For` only when the direct socket peer exactly matches one configured proxy address. The configured proxy must overwrite this header on every `/api/` request.
- A trusted proxy must supply exactly one numeric client address, no longer than 64 bytes. Missing, malformed, comma-separated, chained, or otherwise ambiguous values receive a generic no-store `400 BFF_PROXY_IDENTITY_INVALID` before any Manager credential or token is forwarded.
- An unconfigured or non-matching socket peer cannot select another limiter identity through `X-Forwarded-For`; its forwarding header is ignored and the socket peer remains the identity.
- The validated address is used only as input to the existing domain-separated HMAC rate-limit key derivation. The raw client or proxy address is not stored in PostgreSQL.
- General RFC 7239 `Forwarded` parsing and multi-hop proxy-chain interpretation are intentionally unsupported. This is a strict single-last-hop deployment contract, not a general proxy discovery mechanism.

## Rollout and recovery

Leave `HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES` empty for direct deployments. For a reverse-proxy deployment:

1. Place the BFF behind an authenticated and integrity-protected proxy-to-BFF link whose direct source address is stable and independently verified.
2. Configure only the exact last-hop proxy socket addresses, never a client subnet, CIDR, hostname, or broad load-balancer range.
3. Configure every proxy replica to delete any inbound forwarding value and write exactly one validated client IP to `X-Forwarded-For` on every `/api/` request.
4. Canary the configuration and prove ordinary clients cannot reach the BFF directly, missing/ambiguous values fail before Manager, distinct clients receive distinct peer budgets, and every replica has the same proxy-address set.

Rollback clears the environment value and restarts/canaries the BFF. This restores direct-socket-peer aggregation, may cause clients behind one proxy to share a peer budget, and never restores browser bearer storage. No schema, Manager intent, certificate, PowerDNS record, Agent desired state, or DNS serving generation changes.

## Test-first and senior-review evidence

Expected-red tests first failed because the trusted-proxy parser and middleware contract did not exist. The completed tests cover bounded configuration, exact IPv4/IPv6 values, hostname/CIDR/duplicate/overflow rejection, ordinary-client spoof resistance, distinct trusted client budgets, and missing/malformed/chained identity rejection before Manager forwarding.

Senior review retained an explicit allowlist rather than implicit loopback or header trust, limited the list and header size, rejected multi-hop parsing, kept default behavior unchanged, and required a deployment-owned overwrite invariant. A stale TypeScript declaration was also corrected so the public BFF types match the current account-keyring and trusted-proxy interfaces.

## Accepted verification

- Focused BFF/OIDC tests: 47/47 pass.
- Fresh PostgreSQL BFF integration: 11/11 pass across all 40 migrations.
- `make frontend-quality-image`: quality image `sha256:030ca5d2f23edfb40f96368cc9f6e0389ce9afab3a3cacf2071f9d155051f29a` approved; Manager image `sha256:bebd327f67ea45e077415621e48cdd3506e188250d2748158ed73f387c777146`; PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- `make frontend-quality-all`: exact committed-source run `t0395-5f8d0bed-48773` passed all 40 migrations, PostgreSQL BFF 11/11, focused BFF/OIDC 47/47, client/SSR builds, error-page 2/2, CSP/SSR 5/5, lint across 188 files with zero errors and 16 warnings, scans, and 142/142 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes.
- Retained frontend evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-5f8d0bed-48773.json`.
- Retained frontend evidence SHA-256: `bd9a567c6526c6360a84f612411c454d13765be9d4b7a7284d60ebe9d6c5308c`.
- Source fingerprint: `4351a0e607cf719f530577dae71efb87f63484d0a1e3a31d30ffad5563cb4f14`.
- Context SHA-256: `3faafafd7acde9bec0c15fad550bdb6ae6d8956cf362a72dc3f06f2a1ba6a364`.
- `make test-unit` and `make test-security`: complete Manager/Agent and security suites pass.
- `make test-regression`: the first invocation stopped before DNS assertions because the supported lab topology was not running and is rejected as an environment-prerequisite result. After `make lab-up`, the unchanged committed source passed Manager/Agent, 18 API fixtures, live PowerDNS/Unbound/dnsdist, governed workflow, signed Agent delivery, service health/Manager restart, two-site HA, and scheduler QA.
- Scheduler run `t0370-5f8d0bed-1784262644-53210`: 61/61 scenarios pass across all 40 migrations; retained evidence SHA-256 `b271d74b7fe2de4190d6800506758fe55508b8073823d7c56df9bc36f0a9a180`.
- Built-in frontend cleanup reported zero exact-project containers, networks, volumes, or runner containers, and source remained unchanged.

## Remaining gaps and tradeoffs

- No live reverse proxy, proxy-to-BFF TLS or authenticated transport, direct-access denial, proxy overwrite rule, proxy failover, or multi-replica configuration-consistency exercise has been independently accepted.
- A trusted last hop can assert any client address. Its configuration, access control, logs, availability, and header sanitation are part of the security boundary and require separate operations evidence.
- Multi-hop proxy chains and standardized `Forwarded` fields are unsupported. Adding them would require a separate threat model and deterministic trusted-hop algorithm.
- Fixed windows permit boundary bursts. Adaptive controls, progressive delay, abuse correlation, and a failed-attempt-only account policy remain open.
- Live Keycloak lifecycle, refresh-token reuse detection, accepted subject-linking/recovery, versioned cross-language Unicode canonicalization, database failover/load, live key-rotation drills and bridge-set attestation, MFA/step-up, independent QA/UAT, and production acceptance remain open.

## External primary sources

- IETF RFC 7239, `Forwarded` HTTP Extension, section 8 security considerations: forwarding information cannot be trusted without a verified proxy boundary and secured communication.
- Node.js `node:net` documentation: `net.isIP()` and exact-address `net.BlockList` checks support bounded numeric-address validation without DNS lookup.

## Evidence paths

- `hexdns-console/server/bff-session.mjs`
- `hexdns-console/server/bff-session.d.mts`
- `hexdns-console/server/bff-session.test.mjs`
- `hexdns-console/server/bff-session-store.test.mjs`
- `hexdns-console/vite.config.ts`
- `deploy/onprem/images/console-server.mjs`
- `deploy/onprem/images/console.Dockerfile`
- `deploy/onprem/docker-compose.vm1-management.yml`
- `deploy/onprem/.env.example`
- `hexdns-console/.env.example`
- `docs/adr/0029-management-console-bff-secure-session.md`
- `docs/operations/IDENTITY_INTEGRATION.md`
