---
title: Secure DNS certificate fixture ownership boundary
status: current-source-bounded
scope: HexDNS console mock Secure DNS certificate metadata and rotation disclosure
owner_role: QA Lead
last_reviewed_sha: fc151d3
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: [PRD-MAT-009, NFR-MAT-009, GA-CONTRACT-001]
related_adrs: [ADR-0029, ADR-0031]
---

# Secure DNS certificate fixture ownership boundary

## Result

Commit `fc151d3` changes the mock Secure DNS page so its certificate metadata
is explicitly marked `Walkthrough · Unverified` and `fixture, not bound`. The
fixture now identifies its issuer as `Site PKI fixture (unverified)` rather
than implying a HexDNS-owned internal CA.

The walkthrough notice states that application and secure-DNS certificates are
issued, installed, renewed, and revoked by the approved site PKI,
SecureCommKit, or HexShield trust plane. It states that HexDNS only publishes
the temporary `_acme-challenge` TXT proof for an authorized DNS-01 flow.

## Verification

- `bunx eslint src/routes/_app.secure-dns.tsx e2e/specs/compliance-evidence-truth.spec.ts` passed.
- Mock compliance contract passed `2/2`, including the new certificate-boundary test.
- API backup/Secure DNS permission contract passed `5/5`.
- No certificate issuance, rotation, listener binding, or production PKI behavior is claimed by this fixture.
