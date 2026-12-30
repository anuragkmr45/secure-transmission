---
last_reviewed_sha: ebe871584f1d0f581c98d5749e95105fe81222a8
---

# Frontend quality evidence at `ebe8715`

## Scope

This is current-source, same-daemon ARM64 development and QA evidence for the
browser/BFF boundary and the frontend artifact. It records the authorized
`make frontend-quality-image` and `make frontend-quality-all` runs after the
PowerDNS management-boundary change. It does not claim release, production, or
GA acceptance.

## Verified from commands and retained artifacts

- `make frontend-quality-image` passed. It approved the PostgreSQL fixture
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  built the Manager fixture
  `sha256:35f9aadebfaaae632ad5c175d378fb9bcc426b421d4765258dbc1bcd120b56bd`,
  and built the frontend quality image
  `sha256:a2fbbc057adbb57ab7d21abf103cea2e6bb84e582964cb647ac5c5a7e00f33e8`.
- `make frontend-quality-all` passed in the isolated project
  `hexdns_frontend_ebe87158_t0395-ebe87158-37722`.
- PostgreSQL-backed BFF custody passed `16/16`.
- BFF/OIDC/TLS tests passed `108/108`.
- Browser/API/mock contracts passed `146/146` with zero skipped, flaky, or
  unexpected tests.
- Client and SSR builds, lint, browser artifact/secret scans, source stability,
  version parity, and exact cleanup passed. Lint reported zero errors and the
  repository's existing warning count.
- Retained frontend evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-ebe87158-37722.json`
  with SHA-256
  `380d1a92c9dab51df94848fb40e7cc965a3aaf0b32ad47c719a1c432775f7cf8`.

## Security boundary verified

The browser stores only the opaque BFF session cookie. The tests verify that
Keycloak/Manager access and refresh tokens remain server-side, browser
`Authorization` headers are not forwarded, legacy localStorage/sessionStorage
bearer keys are removed, CSRF and same-origin checks remain active, and the
session cookie is HttpOnly, Secure in HTTPS mode, SameSite=Strict, and bounded
by the server session lifetime.

## Not proven by this run

- The clean initially-empty independent ARM64 target, manifest provenance, and
  independent egress-denial attestation required by `HDNS-T0398`.
- Independent role-based UAT, production PKI/certificate issuance or rotation,
  multi-replica/failover behavior, Agent-only PowerDNS publication, or GA.
- SecureCommKit/HexShield certificate issuance or renewal. HexDNS still only
  publishes the authorized DNS-01 TXT proof; the workload certificate remains
  owned by the site trust plane.

## Evidence classification

- **VERIFIED_CODE:** BFF server-side token custody and browser bearer-removal
  paths at this source.
- **VERIFIED_TEST:** the exact frontend/BFF test, build, lint, scan, and contract
  results listed above.
- **VERIFIED_RUNTIME:** Docker image digests and isolated project cleanup.
- **PARTIAL:** same-daemon ARM64 evidence only; `HDNS-T0398`, independent UAT,
  production certificate lifecycle, failover, release, and GA remain open.
