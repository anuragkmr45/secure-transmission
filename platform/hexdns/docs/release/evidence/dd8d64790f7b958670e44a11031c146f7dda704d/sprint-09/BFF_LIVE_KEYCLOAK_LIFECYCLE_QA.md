---
title: BFF Live Keycloak Lifecycle QA Evidence
status: in-progress-candidate
scope: Bounded live-provider authorization-code, refresh, logout, revocation, and browser token-isolation QA for HexDNS Version 1
owner_role: Security Engineer
last_reviewed_sha: c3de3b31dfc5f5a3892fd8437706a6f667276111
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-FUNC-025, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF live Keycloak lifecycle QA

## Outcome and bounded scope

Commit `b7481ed2ee8255d4909bcd628e44b07653dae8ea` added the first self-cleaning Docker QA journey against the exact ARM64 Keycloak 26.7.0 image digest. Commit `9e63077` extends that journey through a real Manager configured for OIDC and a fresh 41-migration PostgreSQL database. Commit `bb52c1f` changes the fixture to a confidential OIDC client, creates a random secret per run, gives Keycloak the import value, and exposes only a private mode-`0400` file to the BFF. Commits `5a6f1c5`, `0eb02d0`, and `c3de3b3` add CA-validated BFF-to-Manager HTTPS with a dedicated BFF client certificate, require and verify client certificates on the Manager listener, isolate the Manager server-key and BFF client-key volumes, and correct the canonical HTTPS URL protocol check. The setup creates a real Manager user, persists an exact issuer/subject binding through the Manager API, provisions the least-privileged BFF runtime role, rejects a Manager request that trusts the CA but supplies no client certificate, and then exercises authorization-code login with PKCE S256, HTTPS discovery/JWKS validation, mTLS Manager authorization, encrypted PostgreSQL session custody, token refresh, BFF logout, provider cleanup, and rejection of the retained refresh credential. The browser receives only the opaque `__Host-hexdns_session` cookie.

This is accepted bounded implementation and regression evidence, not production identity acceptance. The fixture proves confidential-client authentication, server-only secret-file custody, and one site-test-CA BFF-to-Manager mTLS path. It retains a self-signed laboratory browser/BFF chain accepted with `ignoreHTTPSErrors`, a single Manager/BFF/PostgreSQL instance, ephemeral fixture OIDC and mTLS credentials rather than accepted production provisioning/rotation mechanisms, and a mock DNS provider. It does not prove production CA issuance, certificate delivery/renewal/revocation, CA rollover, production OIDC client-secret custody/rotation, restart/failover/load behavior, signing-key rotation, provider outage, protected proxy/link/HA behavior, MFA, independent UAT, or production operations.

Evidence:
- `scripts/dev/live-oidc-smoke.sh:1-747` — exact-image preflight, isolated Manager/PostgreSQL/Keycloak/BFF topology, per-run OIDC and TLS credential generation/private-file delivery, key-volume isolation, evidence validation, secret rejection, and exact cleanup
- `hexdns-console/e2e/live-oidc/Keycloak.Dockerfile:1-9` — optimized pinned Keycloak QA image construction
- `hexdns-console/e2e/live-oidc/hexdns-live-realm.json:1-73` — bounded realm, confidential client with PKCE S256, and fixture user
- `hexdns-console/e2e/live-oidc/setup.mjs:12-103` — CA-validated Manager readiness, no-client-certificate rejection, positive mTLS request, Manager bootstrap/login, durable OIDC binding, runtime-role provisioning, and least-privilege denial check
- `hexdns-console/e2e/live-oidc/server.mjs:19-118,140-286` — private regular secret-file validation, confidential production OIDC/BFF/PostgreSQL modules, CA/client-certificate Manager transport, encrypted-row checks, refresh/cleanup counters, and revocation probe
- `hexdns-console/e2e/live-oidc/lifecycle.mjs:16-176` — browser login, confidential-client and mTLS Manager assertions, PostgreSQL lifecycle evidence, cookie assertions, refresh, logout, and storage/header isolation
- `hexdns-console/server/bff-session.mjs:947-999` and `hexdns-console/server/bff-session.test.mjs:914-960` — complete-pair/HTTPS-only client-certificate configuration, CA/cert/key transport wiring, and positive/negative regression coverage
- `deploy/onprem/docker-compose.vm1-management.yml:19-99` — production-default Manager client-certificate requirement and separate read-only Manager/console TLS bundles
- `hexdns-console/server/oidc-client.mjs:269-325` and `hexdns-console/server/oidc-client.test.mjs:329-368` — serialized refresh-token revocation before access-token cleanup
- `Makefile:68,482-484` — supported `make live-oidc-smoke` entry point

## Exact current-source verification

Exact reviewed source `c3de3b31dfc5f5a3892fd8437706a6f667276111` had source fingerprint `fb2f5f750037580f7628ae8592669fe3b9a4e183864b5b5e796e29981cfcf545`. `make live-oidc-smoke` completed as run `b0008-live-oidc-c3de3b31-14136` using Keycloak 26.7.0 at exact ARM64 digest `sha256:2eb3cd316835c990e69e26ade292ffa78f6fb0db7d5fc6377463c162e1979ac0`.

Retained schema-v4 evidence `.hexdns-airgap-work/live-oidc-evidence/b0008-live-oidc-c3de3b31-14136.json` has SHA-256 `89492e2220cd4f27f0913ba36b2664db1d036bfdab711bf836c78efb0ddc3974` and mode `0600`. It records:

- confidential-client authentication, authorization code, and PKCE S256 observed;
- discovery/JWKS-backed ID-token validation completed;
- at least one refresh call and a changed access token;
- at least one provider cleanup call;
- the retained refresh credential rejected after logout;
- three successful OIDC-authorized Manager requests and the exact bound Platform Admin actor;
- CA-validated Manager TLS plus a listener that rejects a request without a client certificate and accepts the dedicated BFF client identity;
- one encrypted PostgreSQL session row before logout and zero after logout;
- denial of BFF runtime-role access to the Manager `users` relation;
- zero browser bearer request headers;
- zero localStorage and sessionStorage entries;
- cookie name `__Host-hexdns_session`, `HttpOnly=true`, `Secure=true`, `SameSite=Strict`, and remaining lifetime no greater than 121 seconds;
- the raw per-run client secret is absent from retained evidence and from the browser/runner boundary;
- exact run-owned container, volume, network, and derived-image cleanup.

The same exact source passed `make frontend-quality-all` as `t0395-c3de3b31-22479`: all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 64/64, error-page 2/2, CSP/SSR 6/6, builds, lint across 191 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes. Retained evidence SHA-256 is `61139f11955cb4d7b6382b705a6ac15627f6a2b2e4a7935e6498a2ff30f5f309`; the exact quality image is `sha256:47b052fb035e8fdc8477d2d95ff83d8ab175493c66e841fc173f758fe1fac7ae`.

Complete `make test-security` and lab-backed `make test-regression` also passed at `c3de3b3`. Scheduler run `t0370-c3de3b31-1784298939-18215` passed 61/61 scenarios across all 41 migrations; retained evidence SHA-256 is `86253fe20ceb3e7237b6f375bab80fb3c9e0f85f80662e921251132e26b505d6`. The DNS lab used mutable upstream PowerDNS/dnsdist/Unbound tags and an emulated AMD64 Unbound image, so that part is functional regression evidence only, not immutable offline or native ARM64 production qualification.

## Expected-red and correction history

The original harness was developed fail-first. Rejected runs exposed and corrected isolated network naming and volume ownership, executable permissions, optimized Keycloak build/start requirements, the PostgreSQL realm provider, realm user-profile compatibility, formatting, and one cold Vite route-render timeout. Commit `d1b118902981e1e44d5ccb31c6601dbff477de8c` bounds only the shared dev-server page-render wait at 20 seconds.

The integrated extension was also fail-first: validator tests first required evidence schema v2, Manager/PostgreSQL image identities, Manager authorization, encrypted row lifecycle, and least-privilege relation denial. Senior review then found that provider cleanup could start access-token revocation while refresh-token revocation was still pending, which could make the retained-refresh rejection check race. The expected-red ordering test at `hexdns-console/server/oidc-client.test.mjs:329-368` reproduces the race; commit `30adb6d` serializes refresh-token revocation before access-token cleanup while preserving the requirement to attempt both and return only generic errors. Commit `e14cb33` contains only the formatting correction required by the exact Docker lint gate. The confidential-client extension was fail-first as well: validator cases first rejected the public realm client and absence of a server-only secret path; commit `bb52c1f` advances evidence to v3 and makes both contracts executable.

The Manager mTLS extension remained fail-first. Static isolation checks rejected an initial shared private-key volume before commit `5a6f1c5` separated the Manager server and BFF client bundles. The first isolated-volume live run then exposed a root-owned named-volume initialization failure; commit `0eb02d0` adds a non-root initialization step. Run `b0008-live-oidc-0eb02d07-8570` next failed closed because the transport compared `.protocol` on the canonical URL string rather than a parsed URL. A focused Docker regression first reproduced that valid HTTPS client-certificate pairs were rejected, then passed after commit `c3de3b3` parsed the validated URL. The full 64-test BFF/OIDC suite, exact aggregate, and schema-v4 live lifecycle passed afterward; no test was skipped or weakened.

Official Keycloak container, startup realm-import, management/health, and 26.7.0 release documentation were reviewed on 2026-07-17. Those sources support the fixture mechanics but do not substitute for HexDNS runtime evidence.

## Acceptance boundary and remaining work

This checkpoint removes “no live Keycloak lifecycle evidence,” “no real Manager/PostgreSQL integration,” “no confidential-client proof,” and “no BFF-to-Manager mTLS runtime proof” as accurate bounded-lab gaps. It does not close `HDNS-B0008`, `HDNS-T0444`, or `HDNS-T0457`. The remaining identity work includes accepted production OIDC client-secret provisioning/rotation, production client-certificate issuance/delivery/renewal/revocation and CA rollover, BFF/Manager restart/replica/database-failover/load tests, provider outage and signing-key rotation, refresh-token reuse evidence beyond generic `invalid_grant`, accepted linking/recovery, live protected proxy/link/HA qualification, LDAP/enterprise group mapping, MFA/step-up, external event operations, and independent security/UAT acceptance.

`HDNS-T0398` remains the sole formal Blocked task pending an initially empty ARM64 target. Product, release, production, and GA status remains **NO-GO / UNVERIFIED**.
