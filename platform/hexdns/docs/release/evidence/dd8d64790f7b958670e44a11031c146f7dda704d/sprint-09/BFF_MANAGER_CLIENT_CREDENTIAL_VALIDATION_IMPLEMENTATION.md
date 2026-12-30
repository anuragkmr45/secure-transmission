# BFF Manager client-credential validation implementation

## Scope and disposition

`HDNS-B0029` is **Done** at a bounded BFF-startup validation scope. Commit `fac09fa96cbe0d51d6a934fcfd62942eb63803c4` parses the configured Manager mTLS client certificate and private key before creating the transport, proves that they are an exact pair, and rejects a certificate outside its validity window. Malformed, mismatched, not-yet-valid, and expired credentials produce one generic `ManagerClientCredentialError` without native parser, key, certificate, or pathname detail.

This does not validate the complete CA chain locally, impose an additional EKU policy, perform revocation checks, hot reload credentials, issue or renew certificates, coordinate a CA rollover, or prove trusted-time operations. The Manager-side TLS handshake still performs CA validation and client-certificate enforcement. The approved site trust plane, SecureCommKit, or HexShield integration owns issuance, delivery, renewal, revocation, and CA rollover; HexDNS consumes staged credentials and may publish authorized ACME DNS-01 proof records only.

## Code and test evidence

- `hexdns-console/server/bff-session.mjs` uses Node `X509Certificate` and `createPrivateKey`, checks the certificate/private-key relationship, and checks the current time against the certificate validity interval before returning the Manager transport.
- `hexdns-console/server/bff-session.test.mjs` generates real two-day RSA clientAuth credentials with the immutable quality image's OpenSSL. No test private key is committed. It covers a valid pair, a mismatched key, malformed certificate bytes, a mocked time before `notBefore`, and a mocked time after `notAfter` in addition to the existing key-custody cases.
- The production console image uses `node:22-alpine`; the exact Docker quality image uses Node 24. Both execute the selected Node crypto APIs.

Fail-first selection against the previous immutable quality image produced **0/2**: both new startup-rejection tests failed with a missing expected exception. After correction, the six relevant valid/invalid credential and key-custody cases passed **6/6**, and the complete BFF/session-store/OIDC unit set passed **69/69** with zero failures, skips, or TODOs. Pinned Prettier, ESLint, high-confidence secret scanning, and diff hygiene passed.

## Current-source runtime evidence

Exact source commit: `fac09fa96cbe0d51d6a934fcfd62942eb63803c4`
Reviewed worktree fingerprint: `2158a4ccde0bc4980a022232f5d5dbad79bc71571d032f422f7e71f652244d6f`

- `make frontend-quality-image` built Manager fixture `sha256:ef723d8c2fd71f22ccc4bc0d1ce3e56e7dd248e2ab9c29669c183b950c95faa5` and frontend quality image `sha256:eea2bcd07c85b0d47d149e7d72297d3f1eac0b84b011de32ef3e2c0c8974a923` against the approved PostgreSQL fixture `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- `make frontend-quality-all` run `t0395-fac09fa9-25170` passed all 41 migrations, PostgreSQL BFF integration 14/14, BFF/OIDC units 69/69, client and SSR builds, error-page 2/2, CSP/SSR 6/6, lint with zero errors, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Exact cleanup passed. Retained evidence SHA-256: `9916abcefff21c0637afd29820b0fbbb641734edb8f333d571bc530f047f2518`.
- `make live-oidc-smoke` run `b0008-live-oidc-fac09fa9-26148` passed with a real mode-`0400` client credential pair, confidential Keycloak, encrypted least-privilege PostgreSQL session/token custody, the bound Manager actor over CA-validated mTLS, refresh, logout/revocation, no-client-certificate rejection, zero browser bearer/localStorage/sessionStorage exposure, and exact cleanup. Retained evidence SHA-256: `fdad59b991ce7991c6d14f668ee4a58a6338b89db5b39a831dcc68dedf3b5d25`.
- `make test-security` passed log redaction, authentication/session/token hardening, break-glass defaults, audit integrity, compliance, identity, and the high-confidence secret scan.
- After starting the documented complete lab prerequisite, unchanged `make test-regression` passed Manager and Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, direct provider mutation, governed workflow publication, signed Agent delivery, service health and Manager restart, two-site HA, and scheduler run `t0370-fac09fa9-1784316983-30404` at 61/61 across all 41 migrations. Retained scheduler evidence SHA-256: `cd2f531c5a66574336ae69e7d3bceb82433972037deed76fb150e3db03d10bed`. Scheduler and final shared-lab cleanup reported zero project containers.

The first image attempt's sandboxed Docker-socket result, the absent pinned Keycloak preflight, and the regression attempt before the complete lab was started are environment diagnostics and receive no product-failure or pass credit. The exact pinned ARM64 fixtures were verified or reacquired before unchanged reruns. Mutable DNS tags, AMD64-emulated Unbound, network-capable fixture acquisition, and same-daemon execution keep this bounded development/QA evidence rather than clean-target offline or production qualification.

## Recovery and remaining gates

Recovery is to atomically stage a valid current certificate/private-key pair from the approved trust plane and restart the BFF. Recovery must not disable mTLS and changes no Manager database, OAuth session schema, DNS desired state, Agent state, or serving generation.

`HDNS-B0008` remains **In Progress**. Complete certificate-chain policy, revocation, hot reload, production issuance/delivery/renewal/CA rollover, controlled rolling restart/rollback, trusted-time acceptance, protected proxy/link/HA, database failover/load, MFA/step-up, broader independent identity QA/UAT, clean-target `HDNS-T0398`, release, production, and GA remain open. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.
