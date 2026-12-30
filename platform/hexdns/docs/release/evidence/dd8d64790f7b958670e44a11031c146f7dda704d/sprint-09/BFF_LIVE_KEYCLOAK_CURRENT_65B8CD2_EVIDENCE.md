---
title: Current live Keycloak BFF custody smoke at 65b8cd2
status: evidence
scope: Confidential OIDC, server-side token custody, browser cookie boundary, refresh, step-up, and Manager mTLS
owner_role: Security Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: PRD-FUNC-001;PRD-MAT-010;FRD-MAT-010;NFR-MAT-010;GA-MAT-010
related_adrs: ADR-0029
---

# Current live Keycloak BFF custody smoke

Evidence:

- Command: `make live-oidc-smoke`.
- Source commit: `65b8cd221d68ce67849eaded0f424e2c2caf4dcd`.
- Run: `b0008-live-oidc-65b8cd22-56594`.
- Retained evidence:
  `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-65b8cd22-56594.json`
  SHA-256 `b7c1b38074d0c25c4f58b63ce14eff3a0c07d6f77164ef50f303d88c1df331dd`.
- Keycloak 26.7.0 used a confidential authorization-code client with PKCE
  S256, discovery/JWKS validation, and enforced authentication assurance.
- Provider behavior passed: two refresh calls, access-token replacement,
  replacement refresh-token acceptance, stale mutation denial without Manager
  forwarding, same-identity step-up with deliberate retry, one cleanup call,
  and retained refresh-token rejection.
- Manager behavior passed: OIDC authorization, authentication-assurance
  enforcement, six requests, validated TLS, and required mutual TLS.
- PostgreSQL behavior passed: encrypted server-side session storage, readiness,
  Manager-relation access denial for the BFF runtime role, one encrypted session
  row before logout, and zero rows after logout.
- Browser behavior passed: zero bearer request headers, zero `localStorage`
  entries, zero `sessionStorage` entries, and a `__Host-hexdns_session` cookie
  with `HttpOnly`, `Secure`, `SameSite=Strict`, and a maximum observed age of
  121 seconds.
- Images were exact ARM64 fixtures: quality
  `sha256:8671b155f9aca46ffe41a495a63a81f992d51e412c610c4d141db08f6ed15059`,
  Manager `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`,
  PostgreSQL `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56fddf30ffc07777`,
  and Keycloak base `sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0`.
- Exact cleanup passed.

Limitations:

- This is a Dockerized same-daemon ARM64 smoke using a generated site-test CA
  and a local Keycloak fixture. It is not production IdP MFA, certificate
  issuance/revocation, CA rollover, multi-replica/failover, trusted-time, or
  independent UAT evidence.
- Production client-secret and workload-certificate lifecycle, protected
  proxy/link acceptance, adaptive controls, and broad identity acceptance
  remain open. Product, release, and GA remain NO-GO / UNVERIFIED.
