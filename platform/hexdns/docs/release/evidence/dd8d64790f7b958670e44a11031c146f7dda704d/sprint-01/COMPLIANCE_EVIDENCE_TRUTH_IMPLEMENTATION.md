---
title: Compliance Evidence Truth Implementation Candidate
status: in-progress-candidate
scope: HexDNS Version 1 B0016 source and local frontend verification
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-STK-004, PRD-FUNC-021, PRD-FUNC-022, PRD-UX-001, NFR-AUD-001, NFR-COMP-001, GA-CONTRACT-001]
related_adrs: [ADR-0025, ADR-0029]
---

# Compliance Evidence Truth Implementation Candidate

## Outcome

B0016 has a bounded current-worktree candidate, not completed runtime acceptance. In API mode, the Security & Compliance page now displays only fields returned by the Manager compliance-summary and audit-integrity endpoints. It no longer substitutes fixed walkthrough scores, identities, login/token counts, certificate/TSIG rotation dates, HSM claims, restore results, export history, co-signers or external/physical anchoring claims.

The workflow request panel now labels Manager-returned request fields as request metadata. API mode no longer generates a request hash, Blake3 fingerprint, Merkle-chain status or WORM/retention/DC claim. Mock mode retains the guided walkthrough data behind the explicit walkthrough source boundary.

The report action is labelled as a report snapshot because the Manager endpoint returns a compliance summary and writes an audit event; it is not presented as a downloadable evidence bundle. The local anchor action states that it does not imply external notarization or co-signing.

## Test-first evidence

Before the compliance-page production edit, the focused API-mode browser test received an explicit Manager fixture but failed because the page rendered the fixed walkthrough values instead of `3 verified`, `7 legacy`, `18 chars`, `2 unencrypted` and `1 expiring soon`. The captured page still claimed `MFA 6/6 admins` and a fixed verified-chain timestamp.

After the compliance-page correction, that case passed. A second test was then added before the workflow edit and failed because the API-mode workflow page still rendered `tamper-evident`, generated SHA-256/Blake3 values, `merkle-chained` and `7y · WORM bucket · DC1+DC2`. After the workflow correction, the focused suite passed 2/2.

Final bounded local checks:

- the impacted actor, evidence, record-publication, request-detail, workflow-decision, workflow-schedule and mock aggregate passed 47/47;
- `npx tsc --noEmit` passed;
- `npm run build` passed client and SSR production builds;
- `npm run lint` exited zero with 22 existing warning-class findings and no errors;
- the OpenAPI compliance schema now covers every field emitted by `buildComplianceSummary`, including the Manager's known gaps.

## Reviewed code boundary

- `hexdns-console/src/routes/_app.security-compliance.tsx`: API-only Manager-sourced view, explicit unavailable/loading behavior, accurate report/anchor copy and evidence-boundary disclosures.
- `hexdns-console/src/routes/_app.workflows.tsx`: API-mode request metadata replaces generated cryptographic, Merkle and retention proof.
- `hexdns-console/e2e/specs/compliance-evidence-truth.spec.ts`: exact source-backed positive assertions and forbidden walkthrough-claim assertions for both routes.
- `services/manager-api/internal/api/security.go`: authoritative compliance-summary field construction; reviewed but unchanged by B0016.
- `services/manager-api/openapi/openapi.yaml`: exact published compliance-summary shape used by the corrected view.

## Exact-gate result

After acquiring and approving the exact `linux/arm64` fixture IDs, `make frontend-quality-image` and `make frontend-quality-all` passed against committed source `34f28e317969f03b3b96edd863028674b7647ed3`. The aggregate discovered, expected, and executed 136/136 browser contracts with zero skipped, flaky, or unexpected results, including the B0016 compliance/workflow evidence contract. Build, lint, scans, source verification, and exact cleanup also passed. The retained record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-34f28e31-88130.json` with SHA-256 `48f80eae741f063301a8cfb69dffb489ffea6aaac79e7c9d90a90b7ec1c3229e`.

Independent QA, Manager-backed mutation coverage, Product UAT, production attestation and GA acceptance remain open. B0016 stays **In Progress**. Product, release and GA remain **NO-GO / UNVERIFIED**.

## Recovery

The candidate changes browser presentation and OpenAPI description only. It changes no database row, Manager authorization decision, provider call, Agent state or DNS serving generation. If compatibility fails, keep the Manager endpoints unchanged and roll forward with a corrected source-backed renderer. Do not restore invented hashes, retention/WORM/Merkle claims, fixed security counts or mock fallback in API mode.
