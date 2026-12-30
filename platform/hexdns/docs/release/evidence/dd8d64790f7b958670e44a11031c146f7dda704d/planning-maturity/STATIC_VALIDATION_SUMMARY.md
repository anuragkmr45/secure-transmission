---
title: HexDNS V1 Planning-Maturity Static Validation Summary
status: planning-static-gates-passed
scope: DOC-1, DOC-2, PLAN-1 and PLAN-2 daemon-free evidence at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: []
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# Planning-maturity static validation summary

## Claims boundary

This record proves the four documentation-before-code loops at the reviewed product/source baseline and reviewed planning worktree: DOC-1, DOC-2, PLAN-1 and PLAN-2. It is a **planning/static gate only**. It does **not** prove a build, container startup, migration, API runtime, DNS answer, clean runtime QA environment, product UAT, security control, recovery, HA or production/GA capability. No product/runtime implementation was changed in these planning loops, and the ADRs remain `Proposed` pending human acceptance.

Docker API access recovered after the planning loops. An authorized Docker Desktop restart restored containerd storage, and project-only cleanup removed the recorded seven containers, two volumes and one network. The bounded default `make ci` subsequently passed its included layers and fail-closed teardown; controlled fixed-port and first-smoke failures also removed all generated resources and preserved unrelated canaries. No `sudo`, global prune, socket-permission change or unrelated-project mutation was used. The runtime details are recorded separately in the Sprint-01 CI quality baseline; this document's four planning-loop claims remain static in scope.

## Static results

| Command/review | Result | Interpretation |
|---|---|---|
| `git rev-parse HEAD` | PASS: `dd8d64790f7b958670e44a11031c146f7dda704d` | Immutable product/source baseline inspected by the documentation |
| DOC-1 technical-writer/architect review | PASS | Canonical current behavior, evidence labels and supersession were reconciled; product remains NO-GO/UNVERIFIED |
| DOC-2 architect/DNS/security/platform review | PASS for the planning baseline | Required ADRs and migration/trust/failure decisions are coherent planning inputs; ADRs remain Proposed and runtime-unproven |
| `python3 scripts/quality/validate_tracker.py` | PASS: 522 rows, 12 epics, 15 slices, 57 Done rows, `HDNS-T0398` Blocked, zero Ready, 205/205 `LEG-IT`, 33/33 `LEG-BL` | No task is promoted from source/export evidence; T0396 and T0397 remain dependency-ordered Backlog |
| `python3 scripts/quality/check_traceability.py` | PASS: 386/386 inventory, 386/386 RTM and 386/386 bounded acceptance coverage | Umbrella, deferred and legacy inventory rows are excluded from bounded acceptance proof; no formal requirement is missing |
| Focused `FrontendQualityImageBundleTests` | PASS: 27/27 | Exact five-image export/verify/import/qualification path, out-of-band trust, portable descriptor versus local-ID semantics, context/daemon drift, runtime substitution, exact import/inner evidence, egress-window validity, output preflight, process-group extinction, verification-before-load, and no-clobber cases pass in source/static simulation; live target execution is not claimed |
| `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` / `make quality-self-test` | PASS: 107/107 in 49.839 seconds | Complete final matrix passes, including the focused 27 T0398 cases and all prior planning, artifact, frontend-quality, containment, timeout, evidence, and cleanup guards |
| `python3 scripts/quality/check_openapi_routes.py --allow-known docs/planning/KNOWN_STATIC_DEVIATIONS.json` | PASS: 179 code / 179 spec / 0 known | Fixed route/method parity is complete; this does not prove response schemas or frontend field parity |
| `python3 scripts/quality/check_openapi_routes.py` | PASS: 179 code / 179 spec | Strict fixed-route parity passes for `HDNS-T0362` |
| `python3 scripts/quality/check_version_consistency.py --allow-known docs/planning/KNOWN_STATIC_DEVIATIONS.json` | PASS: 13 source/packaging projections, zero known, zero errors | Active version mismatch allowlist is empty; bounded public/browser and stable-regression proof are separately recorded, while Dockerized frontend quality and broad UAT remain open |
| `python3 scripts/quality/check_version_consistency.py` | PASS: 13, zero errors | Bounded strict source/build-input parity for T0390; T0393 artifact proof is separately recorded |
| T0393 external trusted wrapper plus composite verifier | PASS: Manager/console IDs, accepted 305-artifact bundle, Manager/Agent outputs, excluded volatile attestations, exact cleanup | Bounded local `linux/arm64` artifact parity only; unsigned authenticity and release provenance remain open |
| T0392 current-worktree stable regression | PASS: fresh image and bundle semantics, Manager/Agent suites, signed desired-state handling, 39 applicable browser/API cases with two explicit opposite-project guards, secret scan, fingerprint preservation, and exact cleanup | Bounded local `linux/arm64` and HTTP bearer/localStorage proof only; mTLS, signing, registry provenance, strict RC, production, and GA remain open |
| T0399 Dockerized frontend-quality contract | PASS: source-sampled host-tool/incomplete-lock inventory, frozen-lock and pinned-local-image target, exact contract/browser/security/failure/evidence boundary, canonical requirements/RTM/risk/release synchronization, three independent reviews | Historical documentation prerequisite; T0395 subsequently implemented and passed the bounded local contract, while cold-cache supply, broad UAT, strict RC, production, and GA remain absent |
| T0395 Dockerized frontend-quality implementation | PASS for the bounded local `linux/arm64` contract: complete Bun lock, digest/platform-pinned image inputs, exact reviewed context, immutable local approvals, hardened runner, internal no-pull fixture, build, lint, Chromium, 30/30 exact API/mock tests, scans, unchanged source, retained evidence, and exact cleanup | This closes the Dev implementation row only; it is same-daemon preloaded-image evidence, not T0398 clean-daemon import proof |
| T0398 frontend-quality artifact operations | BLOCKED after final source/export checkpoint: 27/27 focused tests; real exact five-role `linux/arm64` ID-only export/self-verification; manifest SHA-256 `6ff103331eafa328f370a1b6eb13ebcf6a7f89565d549ca919209e794741bce9`; supporting same-daemon 30/30 aggregate with exact cleanup | No initially empty local-Unix-socket egress-denied daemon or VM imported and executed the workflow. Offline rebuild/mirror completeness, signatures/provenance, multi-architecture, broad UAT, production, and GA remain later gates |
| `python3 scripts/quality/check_compose.py` | PASS: 11/11 maintained Compose sets render daemon-free, including the standalone frontend-quality fixture | Syntax/interpolation only; not runtime evidence |
| `python3 scripts/quality/check_compose.py --strict-runtime-hardening` | EXPECTED FAIL: 362 | The added fixture is included in the current inventory; later Agent packaging, reused Manager fixture, and broader container/runtime hardening gaps remain release blockers |
| Reviewed-worktree content manifest | PASS: all material tooling/contract/test/evidence paths pinned by SHA-256 | Documentation validation rejects an unreviewed or subsequently changed material path |
| `git diff --check` | PASS | No whitespace error in the planning worktree |
| `make docs-check`, `make tracker-check`, `make contract-check` | PASS together | Canonical docs/links/paths, tracker/traceability/negative fixtures, known-deviation contract/version baseline and 11 Compose renders agree |
| `make ci` first attempt | FAIL after static + Manager/Agent unit PASS | Integration aliases assumed a pre-existing lab; `HDNS-B0020` records the reproduced orchestration defect |
| `make ci` isolated-project rerun | HISTORICAL FAIL | Static, both Go unit suites and `lab-dns-smoke` passed before Docker Desktop/containerd storage I/O; this created the resolved environment incident |
| Authorized restart and project-only cleanup | PASS | The stale project's seven containers, two volumes and one network were removed without global prune or unrelated mutation |
| Final bounded `make ci` | PASS: project `hexdns_ci_dd8d6479_1783880750_9425` | 30 validators and included unit/integration/regression/HA/security smokes passed; browser UAT SKIP; cleanup and independent inventory found zero resources |
| Controlled lifecycle failure drills | PASS | Fixed-port partial startup and first-smoke failure exited nonzero, cleaned exact projects, forced serial integration under inherited `-j8`, and preserved unrelated canaries |

## Gate disposition

- `DOC-1`: **PASS** for canonicalization and evidence reconciliation at the reviewed source baseline.
- `DOC-2`: **PASS** for a coherent proposed architecture and migration-safety baseline. This is not human ADR acceptance or runtime proof.
- `PLAN-1`: **PASS**. All 386 formal requirements have inventory, RTM and bounded acceptance coverage; all 205 checklist and 33 backlog items retain a disposition.
- `PLAN-2`: **PASS**. T0398 adds 27/27 focused cases and the complete final validator matrix passes 107/107.
- Documentation-before-code gate: **PASS**.
- The target production architecture remains unimplemented. Bounded Sprint-01 version source, corrected historical local artifact work, scan-corrected local public/browser QA, the current-worktree stable regression, the Dockerized frontend-quality documentation prerequisite, and bounded T0395 implementation are Done. T0398 is Blocked before live clean-daemon public-egress-denied artifact import/execution; T0396/T0397 remain Backlog and there are zero Ready rows.
- Product/GA readiness: NO-GO / UNVERIFIED.
- Docker runtime evidence: the bounded default CI and its lifecycle failure/cleanup QA passed. Browser UAT, recovery/PITR, strict RC, runtime hardening and production/GA remain unpassed and must not be inferred from that result.

## Exact next boundary

`HDNS-B0019` through `HDNS-B0022`, fixed-route tasks `HDNS-T0359`–`HDNS-T0362`, documentation prerequisites `HDNS-T0394` and `HDNS-T0399`, source task `HDNS-T0390`, corrected bounded artifact task `HDNS-T0393`, scan-corrected local public/fleet/browser task `HDNS-T0391`, post-security-fix stable regression task `HDNS-T0392`, and bounded Dockerized frontend implementation task `HDNS-T0395` are Done. `HDNS-T0398` is Blocked pending an initially empty disposable local-Unix-socket daemon or VM using externally issued, independently hashed public-egress-denial evidence plus independently supplied manifest/evidence digests; T0396 and T0397 remain dependency-blocked Backlog. Fixed routes pass 179/179 and strict source parity passes 13/13; broader body/schema/frontend gaps remain. No production capability, mTLS, clean-target artifact execution, Dockerized broad browser UAT, recovery, or production readiness is called Done.
