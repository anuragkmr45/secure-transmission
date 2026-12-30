---
title: Current compliance walkthrough boundary evidence
status: current-source-bounded
scope: HexDNS V1 B0016 and T0445 frontend contract correction
owner_role: Tech Lead
last_reviewed_sha: 7e43d48fd0537429e17c84cf592d1707059deab0
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: [BRD-STK-004, PRD-FUNC-022, PRD-UX-001, NFR-COMP-001, GA-CONTRACT-001]
related_adrs: [ADR-0025, ADR-0029]
---

# Current compliance walkthrough boundary evidence

## Outcome

The Security & Compliance walkthrough now labels its fixed mock data as
`Walkthrough · Unverified` and explicitly says it is not compliance evidence.
Mock mode no longer exposes report or audit-anchor actions that only displayed a
success toast without a Manager mutation. API mode remains unchanged: it uses
Manager-returned compliance fields, keeps evidence-boundary disclosures, and
gates report/anchor actions through the existing Manager permission contract.

This is a presentation and regression correction. It does not create retention,
WORM, Merkle, external notarization, DNS-propagation, certificate-rotation,
backup, MFA, or disaster-recovery evidence.

## Exact current-source verification

The authorized Dockerized run used committed source `7e43d48fd0537429e17c84cf592d1707059deab0`:

- `make frontend-quality-image && make frontend-quality-all` passed;
- fresh PostgreSQL BFF custody tests passed `16/16`;
- BFF/OIDC/TLS tests passed `108/108`;
- client and SSR builds, artifact/browser-secret scans and source-stability
  cleanup passed;
- lint covered 196 files with zero errors and 16 warnings;
- browser/API/mock contracts discovered, expected and executed `145/145`, with
  zero skipped, flaky, or unexpected results;
- exact retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-7e43d48f-46609.json`
  with SHA-256
  `f1900cb54b7774c17826658ab8706e0807e97f769a80d34fb2dc6d8af1ed9047`;
- the run used linux/arm64 images: Manager
  `sha256:4db1b8b205aa7ec5aebb37cb07cc422148e23c84c3700b9cbf6ef070af94d40e`,
  PostgreSQL
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  and quality image
  `sha256:3ade4df80680ab3918876207580822df4c00396cfcc13991e02a6b12db9436e3`.

## Reviewed boundary

- `hexdns-console/src/routes/_app.security-compliance.tsx`: mock-only
  walkthrough notice and API-only dangerous actions.
- `hexdns-console/e2e/specs/compliance-evidence-truth.spec.ts`: API tests are
  tagged `@api`; the mock test asserts the unverified notice and absence of
  report/anchor actions.
- `hexdns-console/playwright.config.ts`: the focused contract is discovered in
  the correct API and mock projects without duplicate execution.
- `hexdns-console/src/components/app/sourceMetadata.ts`: mock source metadata
  remains `Walkthrough · Unverified`.

## Remaining acceptance

B0016 and T0445 remain **In Progress**. Independent QA/UAT, Manager-backed
mutation evidence, canonical per-value freshness from live Manager responses,
production compliance retention/anchoring and attestation remain open. The
product, release and GA decision remains **NO-GO / UNVERIFIED**; same-daemon
ARM64 evidence does not clear clean-target `HDNS-T0398`.

## Recovery

The correction changes browser presentation and test routing only. If it causes
compatibility trouble, retain the Manager authorization and API evidence
boundary, revert the presentation commit, and forward-fix the fixture labels or
project selection. Do not restore unverified mock actions or invented evidence
claims.
