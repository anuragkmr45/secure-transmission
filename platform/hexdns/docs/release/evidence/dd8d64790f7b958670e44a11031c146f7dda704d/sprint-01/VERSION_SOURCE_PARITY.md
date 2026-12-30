---
title: HexDNS Sprint 01 version source parity evidence
status: verified-dev
scope: HDNS-T0390 reviewed worktree at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [BRD-BIZ-007, PRD-AC-001, NFR-MAINT-002, TRD-API-001, TRD-COMP-001, TRD-COMP-010, GA-CONTRACT-001]
related_adrs: [ADR-0027]
---

# Sprint 01 version source parity evidence

## Claims boundary

This record closes only `HDNS-T0390`: source propagation, fail-closed input handling, package metadata, ephemeral Manager/Agent binary output, and structural supported-build inputs. It does not prove a built image tag or OCI configuration, a runtime container, an offline-bundle manifest or executable, independent public API/fleet output, browser rendering, stable cross-layer regression, strict RC, production, or GA.

Proof ownership remains:

- `HDNS-T0393`: built images, tags, OCI labels/config, runtime binary identity, bundle `VERSION`/manifest/executable/image inventory;
- `HDNS-T0391`: independent Manager/Agent public output and browser labels;
- `HDNS-T0392`: stable cross-layer regression.

## Implemented source contract

- `scripts/release/product_version.py` reads exactly one newline-terminated root value and rejects missing, blank, multiline, leading-`v`, `+build`, whitespace, path characters, malformed core/prerelease, and conflicts without logging rejected values.
- Manager and Agent direct builds report `development`; supported Make, Docker, and bundle builds inject the root identity with `-X main.buildVersion=...`.
- Manager passes the validated identity into API construction. Agent uses one identity for `version`, enrollment, heartbeat, and diagnostics.
- Console `package.json` equals root. Vite validates package/process/ignored-env inputs, defines one compile-time identity, and all changed labels consume `apiConfig.appVersion`.
- Dockerfiles compare exact root bytes with `printf` plus `cmp`, enforce the same raw grammar, and wire runtime/OCI metadata. Supported image callers pass both image `VERSION` values and the console Vite value.
- Make ignores and unexports caller-supplied version and bundle/work variables, preventing Make-function expansion. Direct scripts are the custom-environment/path boundary.
- Bundle/work deletion is limited to explicit hidden repository scratch roots or a dedicated `/tmp/hexdns-*` bundle root; repository source, `.git`, equal-root, overlap, and symlink escapes fail before Docker or deletion.
- On-prem configure/reset uses the canonical helper; optional image-removal identity is validated before destructive reset steps.
- Local env/TLS material is excluded from repository-root Docker contexts.

## Verification results

| Check | Result | Bounded interpretation |
|---|---|---|
| Strict version checker | PASS: 13 sources, zero known, zero errors | Source/build-input parity only |
| Validator suite | PASS: 44/44 | Includes the former-seven fixture and malformed, stale, missing-argument, dead-token, Make-function, path-deletion, and symlink negatives |
| Manager Dockerized suite | PASS: all packages | Includes injected/direct binary output, conflict resolution, API fan-out, and malformed identities |
| Agent Dockerized suite | PASS: all packages | Includes injected/direct binary output, enrollment, heartbeat, diagnostics, and malformed identities |
| Supported Make builds | PASS: Manager and Agent | Canonical linker input reached the pinned Go build commands |
| Console build | PASS | Exact package-derived identity compiled successfully |
| Console malformed/conflict builds | Expected nonzero | Leading-`v` and conflicting values stopped before compilation without echoing values |
| Console lint | PASS with 21 pre-existing warnings and zero errors | No new lint error; warnings are not recast as a clean lint baseline |
| Shell syntax / diff check | PASS / PASS | Changed shell scripts parse; no whitespace defect |
| Secret scan | PASS | No high-confidence repository secret; errors do not print rejected inputs |
| Independent review | ACCEPT from code, QA, and security reviewers | Accepted only for the T0390 boundary above |

The negative suite also proves that comments/dead strings cannot substitute for the actual Make linker command, Docker Go build, Vite define block, Manager API seam, Agent protocol payload, per-binary bundle command, or per-image build argument.

## Unsuccessful image attempt

A direct Manager image build was attempted with `VERSION=0.22.0-rc3`. It stopped before Dockerfile execution while resolving the external `alpine:3.20` manifest from Docker Hub (`DeadlineExceeded`). No image was produced, tagged, run, or inspected. This is neither a Dockerfile defect verdict nor artifact proof; T0393 must execute from an available/pinned image supply.

## Recovery and disposition

No database, certificate, provider, DNS configuration, or serving state changed. Source rollback would require rebuilding the previously accepted artifact set; relabeling a mismatched artifact or reverting DNS to an older generation is forbidden.

The seven historical source deviations are retained as a negative regression fixture but removed from the active allowlist. `HDNS-T0390` is Done, `HDNS-T0393` is selected next, and product/GA remains **NO-GO / UNVERIFIED**.
