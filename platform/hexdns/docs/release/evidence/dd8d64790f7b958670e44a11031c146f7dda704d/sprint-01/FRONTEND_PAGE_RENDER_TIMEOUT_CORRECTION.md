---
title: HexDNS frontend cold-route page-health timeout correction evidence
status: verified-bounded-quality-correction
scope: HDNS-T0398 shared Playwright page-health wait for constrained Dockerized ARM64 contract runners
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: [PRD-AC-001, PRD-AC-002, TRD-TEST-003]
related_adrs: [ADR-0027]
---

# Frontend cold-route page-health timeout correction

## Failure and correction

The first current-source `make lab-e2e-full-contract` run executed 143 tests
successfully, but the topology/DNSSEC/secure-DNS mutation contract timed out
once while rendering `/secure-dns`; the same test passed on its retry. The
aggregate therefore failed closed as flaky. The failure occurred in the
shared `assertPageHealthy` wait, before the route heading or mutation
assertions, and no application crash or server error was reported.

`hexdns-console/e2e/utils/ui.ts` now uses a 45-second page render/hydration
budget instead of 20 seconds. The assertion set is unchanged: `<main>` must
be visible, the app must hydrate, the expected heading must render, crash
patterns remain rejected, and raw-secret checks remain active. This is a
test-runner cold-transform accommodation; it does not skip, retry, or weaken
the product contract.

## Current verification

| Check | Result |
|---|---|
| Source | committed source `917fe239fae357ea60d45f22279080bf055784a1` |
| Image refresh | `make frontend-quality-image` passed; Manager image `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`; frontend quality image `sha256:6312a1aee644d35c1785b061f67270776c0bb58bfb93690f798b38520aa150bf`; PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| BFF custody | 16/16 encrypted PostgreSQL session-store tests passed |
| Browser contract | 144/144 passed with zero skipped, flaky, or unexpected results |
| Artifact safety | frontend artifact and browser-artifact scans passed |
| Cleanup | isolated project, nested quality resources, and source fingerprint cleanup passed |
| Run | `t0395-917fe239-72156` via `make frontend-quality-contract` |

The subsequent clean-worktree `make frontend-quality-all` aggregate at source
`6f7f88efb964ccf07d328d51034629d74fd46f97` also passed. Run
`t0395-6f7f88ef-82849` retained
`.hexdns-airgap-work/frontend-quality-evidence/t0395-6f7f88ef-82849.json`
(SHA-256
`28eba247433fdc03682522cf1a43fd6475ee9263028dea5bd87772ce1fc0f629`):
BFF custody `16/16`, BFF/OIDC/TLS `108/108`, builds, frontend unit/CSP tests,
lint `196` files with zero errors and 16 warnings, scans, exact cleanup, and
browser/API/mock `144/144` with zero skipped, flaky, or unexpected results.
The source fingerprint is
`f85de339d5343bbd8e8192f8aace1e9f887b0e920f5c440c6f26776955456ec7` and the
quality image is
`sha256:6312a1aee644d35c1785b061f67270776c0bb58bfb93690f798b38520aa150bf`.

This is same-daemon ARM64 evidence. It does not close the clean disposable
ARM64 target and independent egress-attestation requirement of `HDNS-T0398`,
nor production, broad UAT, release, or GA acceptance.

## Recovery boundary

The change affects only shared browser-test timing. Reverting the file restores
the previous timeout and changes no Manager, database, certificate, provider,
Agent, or DNS serving state.
