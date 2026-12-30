---
title: Current request-detail state contract
status: current-source evidence
source_sha: 60cbccc450b6f6c0a198a3093bed3a7b57ea1006
scope: Frontend request-detail loading, API failure/retry, unknown-ID, and mutation boundaries
owner_role: QA Lead
last_reviewed_sha: 60cbccc450b6f6c0a198a3093bed3a7b57ea1006
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/REQUEST_DETAIL_ROUTE_PARITY.md
related_requirements: PRD-FUNC-009;FRD-WF-001;FRD-WF-004;GA-CONTRACT-001
related_adrs: ADR-0029
---

# Current request-detail state contract

## Result

`make lab-e2e-full-contract` passed at committed source
`60cbccc450b6f6c0a198a3093bed3a7b57ea1006`.

The isolated Dockerized frontend contract passed `144/144` tests with zero
skips, flakes, or unexpected results. The request-detail contract passed all
three cases: slow collection loading, sanitized terminal Manager API failure
with retry, and unknown ID only after a successful collection response. All
non-loaded states kept approval, rejection, and rollback controls hidden and
made zero decision calls.

## Evidence

Evidence:

- `hexdns-console/src/routes/_app.requests.$id.tsx` distinguishes
  `api-loading`, API error, successful unknown ID, and loaded request states.
- `hexdns-console/e2e/specs/request-detail-state-contract.spec.ts` asserts the
  three states, sanitized backend failure text, retry recovery, navigation, and
  zero unauthorized decision calls.
- The run also passed PostgreSQL BFF custody `16/16` and version parity
  `0.22.0-rc3` with source fingerprint
  `82aebc4b50cd4b4113e329192015f0d3b43237217d1b291ec1efc963af4fd680`.
- The supported lab teardown removed the run-owned containers and network; the
  pre-existing named lab database volumes were retained by documented design.

## Scope limits

This is current same-daemon ARM64 Docker evidence. It does not prove
independent live-role/object-scope UAT, production reverse-proxy behavior,
clean-target `HDNS-T0398`, or release/GA acceptance. The contract target emits a
terminal transcript rather than a retained JSON artifact.
