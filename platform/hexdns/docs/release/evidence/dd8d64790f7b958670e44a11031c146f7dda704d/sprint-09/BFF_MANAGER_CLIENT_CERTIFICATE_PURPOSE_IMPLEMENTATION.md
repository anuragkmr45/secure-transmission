# BFF Manager client-certificate purpose validation implementation

## Scope and disposition

`HDNS-B0032` is **Done** at a bounded BFF-startup leaf-purpose validation scope. Commit `d7d0be605b27c4b06e49da9839d7db37c35777bb` extends the existing Manager mTLS credential guard: the configured certificate must be a non-CA leaf with the explicit TLS `clientAuth` extended-key usage, in addition to parsing successfully, matching the configured private key, and being currently valid. A CA-marked certificate, a `serverAuth`-only certificate, or a certificate without explicit EKU fails before any Manager request with the same generic path-free `ManagerClientCredentialError`.

The guard requires `clientAuth` but does not require it to be the certificate's only EKU. It does not locally validate the complete certification chain, check revocation, hot reload credentials, prove production trusted time, issue or renew certificates, execute rolling rotation, or coordinate CA rollover. The Manager-side TLS handshake remains responsible for CA validation and listener-side client-certificate enforcement. The approved site trust plane, SecureCommKit, or HexShield owns issuance, delivery, renewal, revocation, and CA rollover; HexDNS consumes staged credentials and may publish authorized ACME DNS-01 proof records only.

## Fail-first development and review

- `hexdns-console/server/bff-session.test.mjs` generates valid `clientAuth`, `serverAuth`-only, no-EKU, and CA-marked RSA certificates at runtime. No private key or certificate fixture is committed.
- Against the previously accepted immutable quality image, the three new negative cases passed **0/3**: every wrong-purpose certificate was accepted by the old implementation.
- The first corrected run exposed that the CA test fixture asserted `CA:TRUE` without CA key usage; Node correctly did not classify that fixture as a CA. The fixture was corrected to add `keyCertSign` and `cRLSign`; the production check and safety assertion were not weakened.
- Final focused Manager mTLS credential coverage passes **9/9**. The complete BFF/session-store/OIDC unit set passes **85/85** with zero failures, skips, or TODOs. Pinned Prettier and ESLint checks pass.
- Node 22 production-runtime compatibility was checked directly: `X509Certificate.ca` and `X509Certificate.keyUsage` are available, and `keyUsage` exposes the TLS-client-auth OID `1.3.6.1.5.5.7.3.2` used by the guard.

## Exact current-source evidence

Exact source commit: `d7d0be605b27c4b06e49da9839d7db37c35777bb`

Reviewed source fingerprint: `c802e1ef31c5e4258013ad182a1df3f72821eeb4a83334e775d054390e630964`

- `make frontend-quality-image` built Manager fixture `sha256:4eaab432f4f7fd8fcdb39eb3066282fc4513247b436e40553c1523b032109cc0` and frontend quality image `sha256:98e952ed4b0cd0fbeefca6ef02340916a91bc1d1bb2e9eae489cce2977bafeda` against PostgreSQL fixture `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- `make frontend-quality-all` run `t0395-d7d0be60-97603` passed all 41 migrations, PostgreSQL BFF integration 14/14, BFF/OIDC units 85/85, client and SSR builds, error-page 2/2, CSP/SSR 6/6, lint with zero errors, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Exact cleanup passed. Retained evidence SHA-256: `c1fc858a5993309b1512c685127194004b3e20e2a24651063d85b3e1cc9d7f68`.
- `make live-oidc-smoke` run `b0008-live-oidc-d7d0be60-98281` passed with a generated non-CA `clientAuth` certificate, confidential Keycloak, signed provider and Manager authentication assurance, encrypted least-privilege PostgreSQL custody, the bound Manager actor over CA-validated mTLS, refresh, logout/revocation, zero browser bearer/localStorage/sessionStorage exposure, and exact cleanup. Retained evidence SHA-256: `6c9d7a1e5c841439279eefdb453f7e2273fc0a241e7b6c1f2a94562b80191093`.
- `make test-security` passed log redaction, password/session/token hardening, break-glass defaults, audit integrity, compliance, identity, and high-confidence secret scanning.
- With the documented lab running, unchanged `make test-regression` passed Manager and Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, direct provider mutation, governed workflow publication, signed Agent delivery, service health and Manager restart, two-site HA, and scheduler run `t0370-d7d0be60-1784328271-3052` at 61/61 across all 41 migrations. Retained scheduler evidence SHA-256: `9f1869c914c00c7ef47fe62c6eb8d9b74771d531a03eab6bf8b7f7a61fe25c06`. Scheduler and final shared-lab cleanup passed.

The first sandboxed live-OIDC and regression invocations could not inspect the Docker socket and receive no pass or product-failure credit; authorized identical reruns passed. Mutable DNS tags, AMD64-emulated Unbound, same-daemon execution, and network-capable development tooling keep this bounded development/QA evidence rather than clean-target offline or production qualification.

## Recovery and remaining gates

Recovery is for the approved trust plane or HexShield to issue and atomically stage a current non-CA certificate containing `clientAuth` and matching the private key, then restart and canary the BFF. Retain the prior still-valid pair for bounded rollback. Never disable Manager TLS, client-certificate enforcement, or browser BFF custody. Recovery changes no Manager database, OAuth schema, DNS desired state, Agent state, or serving generation.

`HDNS-B0008` remains **In Progress**. Complete local chain policy, revocation, hot reload, production trusted-time acceptance, production provisioning/renewal/rolling rotation/restart/rollback, CA rollover, protected proxy/link/HA, database failover/load, provider MFA ceremony, action-specific step-up, broader independent identity QA/UAT, clean-target `HDNS-T0398`, release, production, and GA remain open. Product, release, production, and GA remain **NO-GO / UNVERIFIED**.
