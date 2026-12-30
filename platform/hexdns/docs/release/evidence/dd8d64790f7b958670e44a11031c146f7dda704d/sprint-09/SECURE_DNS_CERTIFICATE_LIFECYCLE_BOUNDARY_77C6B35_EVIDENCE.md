---
title: Secure DNS certificate lifecycle ownership boundary at 77c6b35
status: current-source-bounded
scope: Secure DNS certificate metadata, ACME DNS-01 proof, BFF browser-token custody, and UI/API truthfulness
owner_role: Tech Lead
last_reviewed_sha: 77c6b35f846e2bcf6a6780a64c30f213beb6abf7
last_reviewed_date: 2026-07-20
related_requirements: [NFR-SEC-001, NFR-REL-001, PRD-UX-002]
related_adrs: [ADR-0029, ADR-0030]
---

# Certificate lifecycle ownership boundary

## Result

HexDNS does not issue, install, renew, or revoke application/workload HTTPS,
DoT, or DoH certificates. The Manager now returns an explicit typed ownership
contract: the approved site PKI or SecureCommKit/HexShield trust plane owns the
certificate lifecycle, while HexDNS owns only certificate metadata/file
references and temporary ACME DNS-01 `_acme-challenge` TXT proof. The console
renders that boundary and fails closed if Manager does not return the contract.

This answers the operational question directly: rotate the application
certificate in HexShield/SecureCommKit or the approved site PKI workflow, not in
the HexDNS Secure DNS page. HexDNS must be involved only when the trust-plane
automation needs an authorized DNS-01 TXT present/check/cleanup operation.

## Evidence

Evidence:

- `services/manager-api/internal/models/secure_dns.go:70-91` defines
  `SecureDNSStatus.CertificateLifecycle` and the explicit issue/renew/revoke
  capability flags.
- `services/manager-api/internal/api/secure_dns.go:12-19,231-241` publishes
  the fixed external owner and TXT-only ACME role in `GET /api/v1/secure-dns/status`.
- `services/manager-api/internal/api/secure_dns_test.go:15-46` verifies the
  external ownership and false issue/renew/revoke capabilities.
- `services/manager-api/openapi/openapi.yaml:4338-4374` documents the typed
  `certificateLifecycle` response contract.
- `hexdns-console/src/routes/_app.secure-dns.tsx:90-109,593-653` decodes the
  field, displays the external trust-plane owner, and refuses to infer
  lifecycle capability when the field is missing.
- `hexdns-console/e2e/specs/backup-secure-dns-permission-contract.spec.ts:169-247`
  verifies the API-mode boundary and temporary `_acme-challenge` TXT wording.
- `docs/architecture/AS_BUILT_HEXDNS_V1.md:481-482` separates workload
  certificate ownership from Agent identity certificate renewal and records the
  existing ACME DNS-01 scope.
- `docs/architecture/SECURITY_AND_TRUST_BOUNDARIES.md:101-107` records the
  BFF/Keycloak flow and the external trust-plane certificate boundary.

## BFF token custody

The browser does not store a Keycloak or Manager bearer token. API mode sends
same-origin requests with an opaque session cookie; the BFF stores encrypted
access/refresh/ID tokens server-side and strips browser-supplied `Authorization`.
The current Dockerized quality run retained the following results:

- Run: `.hexdns-airgap-work/frontend-quality-evidence/t0395-08fe5283-73010.json`
- Evidence SHA-256: `cf4c4bd624e542504373a24f3f6283dbb0c8687d341be14859161ff7161b29c7`
- Source content fingerprint: `fb8a1018d753fb92fb07fdfc079015d08d699aba050504946f87e9d1af541075`
- PostgreSQL BFF custody: `16/16`
- BFF/OIDC/TLS server tests: `108/108`
- Browser/API/mock contracts: `146/146`, skipped `0`, flaky `0`, unexpected `0`
- Client/SSR builds: pass; lint: `196` files, `0` errors, `16` baseline warnings
- Browser artifact/secret scans, version parity, source stability, and exact cleanup: pass

The quality run was executed against the exact worktree content immediately
before commit `77c6b35`; the retained source SHA in the artifact is the prior
HEAD (`08fe5283`), while the content fingerprint is unchanged by the commit.

## Verification gates

The following Docker-first gates passed for the committed implementation:

- `make test-manager`
- `make test-security`
- `make fmt-check`
- `make contract-check-strict`
- `make docs-check`
- `make tracker-check`
- `make frontend-quality-image`
- `make frontend-quality-all`

## Classification and limits

Verified from code, configuration, and focused tests: external workload
certificate ownership is explicit; ACME DNS-01 is represented as temporary TXT
proof only; the browser/BFF bearer boundary is enforced by the current tests.

Not found: a live SecureCommKit/HexShield issuance or renewal run, certificate
installation/revocation run, CA rollover, or independent production PKI
acceptance. Agent node-identity certificate renewal is a separate, opt-in
Agent path and must not be confused with application certificate rotation.
`HDNS-B0018`, production PKI lifecycle, independent UAT, failover, and clean
target `HDNS-T0398` remain open; this evidence is not a production or GA claim.
