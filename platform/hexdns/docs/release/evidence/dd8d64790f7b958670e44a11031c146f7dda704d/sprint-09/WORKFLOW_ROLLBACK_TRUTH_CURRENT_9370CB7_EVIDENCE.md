---
title: API workflow rollback evidence truthfulness at 9370cb7
status: current-source-bounded
scope: Console API-mode workflow evidence, rollback-plan rendering, and Dockerized frontend quality
owner_role: Tech Lead
last_reviewed_sha: 9370cb702927aab11451b683f932700e8d9c8af4
last_reviewed_date: 2026-07-20
related_requirements: [NFR-REL-001, PRD-UX-002]
---

# API workflow rollback evidence truthfulness

## Result

Commit `9370cb7` removes an API-mode console claim that described a static
rollback procedure as if it were reported by Manager. API mode now says that a
rollback execution plan is not reported and keeps the panel informational.
The five-step rollback walkthrough remains available only in explicitly
configured mock mode.

## Evidence

Evidence:

- `hexdns-console/src/routes/_app.workflows.tsx:862-917` branches the rollback
  panel on `apiMode`; API mode renders `workflow-rollback-plan-unreported`,
  while mock mode retains the labelled walkthrough.
- `hexdns-console/e2e/specs/compliance-evidence-truth.spec.ts:163-185` asserts
  the API-mode limitation and rejects the former snapshot, transfer, hidden
  primary, node, and walkthrough-window claims.
- `docs/planning/CODEX_EXECUTION_STATE.yaml` records the reviewed hashes for
  both changed console files so the strict Docker quality harness used the
  exact candidate.
- Retained aggregate evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-a20b6aa8-82554.json`
  with SHA-256
  `75b3824f7b3dcb781c98a770c67c9edf33485c5584b667d54de7e0047e8ddd5b`.
  The run was executed against the exact candidate worktree immediately before
  source commit `9370cb7`; its retained `source.sha` names the prior HEAD, and
  the retained content fingerprint binds the tested candidate files.
- `make frontend-quality-image && make frontend-quality-all` passed on the
  pinned linux/arm64 same-daemon fixture: PostgreSQL BFF custody `16/16`,
  BFF/OIDC/TLS `108/108`, client/SSR builds, lint (`196` files, zero errors,
  `16` warnings), artifact/browser-secret scans, source stability, version
  parity, exact cleanup, and browser/API/mock contracts `146/146` with zero
  skipped, flaky, or unexpected tests.
- Image digests were Manager
  `sha256:e57d1d17e7544eedd580dade5f7648c8678b6b896d515aedd74209f716c4a5c9`,
  frontend quality
  `sha256:4f1cdc86579c3093e2d63eebd0cf72e9223a7e4dda8d6330b3d7f8e3a8606bf4`,
  and PostgreSQL
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- `make docs-check tracker-check` passed: documentation `38`/`38`, tracker
  `545` rows, traceability `386/386`, and validator self-tests `141/141`.

## Classification and limits

Verified from code and focused browser tests: the API-mode UI no longer
overclaims an executable rollback plan, and mock walkthrough content is
explicitly scoped to mock mode.

Not found: a Manager API rollback execution-plan payload, an Agent-backed
rollback implementation, or an independent production recovery ceremony.
This same-daemon ARM64 evidence does not clear independent UAT, clean-target
`HDNS-T0398`, production PowerDNS writer/readback/forward-recovery work,
production PKI/certificate lifecycle, failover/PITR, release provenance, or
GA acceptance.
