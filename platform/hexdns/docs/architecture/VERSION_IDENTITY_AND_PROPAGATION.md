---
title: HexDNS V1 Version Identity and Propagation Contract
status: active
scope: HexDNS Version 1 release identity at dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Release Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [BRD-BIZ-007, PRD-AC-001, NFR-MAINT-002, TRD-API-001, TRD-COMP-001, TRD-COMP-010, GA-CONTRACT-001]
related_adrs: [ADR-0027]
---

# HexDNS V1 Version Identity and Propagation Contract

## 1. Claims boundary

This document defines the release-version identity, propagation rules, compatibility boundaries, and executable proof required by Sprint 01. `HDNS-T0390` satisfies the bounded source/unit/build-input portion, and `HDNS-T0393` supplies one reviewed-worktree `linux/arm64` Manager-image, console-image, and offline-bundle artifact proof.

This is not a release pass. Bounded local T0391 evidence proves public Manager/fleet output and affected browser labels over an explicitly non-mTLS path. T0392 now adds a current-reviewed-worktree image/bundle/API/Agent/browser regression at that same local boundary. Clean-candidate provenance, signing, multi-architecture output, cold-cache air-gap supply, strict RC validation, and production/GA readiness remain unproven under later release work.

## 2. Current verified state

Root `VERSION` contains `0.22.0-rc3`. The strict checker now reports `13` source/packaging projections, zero known deviations, and zero errors; `docs/planning/KNOWN_STATIC_DEVIATIONS.json` has an empty `version_mismatches` map.

| Projection | Verified `HDNS-T0390` behavior | Remaining proof |
|---|---|---|
| Manager | Direct source builds report `development`; supported builds inject root identity; runtime override must be absent or exactly equal; built image tag/label/config/file and independently unmasked embedded output equal root | Bounded local public endpoint/runtime QA is recorded under `HDNS-T0391`; the current-worktree rebuilt-artifact regression is recorded under T0392 |
| Agent | Supported builds inject root identity; `version`, enrollment, heartbeat, diagnostics, and the executed offline-bundle binary share it | Bounded local Manager/fleet/public-output QA is recorded under `HDNS-T0391`; no Agent image exists |
| Console | `package.json` equals root; Vite defines one package-derived identity; sidebar, login, and top bar consume the shared value; process and ignored `.env*` conflicts fail before build | Bounded local browser rendering is recorded under `HDNS-T0391`; the rebuilt-image/API/mock regression is recorded under T0392 |
| Docker inputs/artifacts | Both Dockerfiles require exact root bytes/grammar; actual Manager/console tags, OCI labels, config/files, Manager output, console package, and client/server compiled projection passed on `linux/arm64` | Registry digest/signature and multi-architecture proof remain release work |
| Make/on-prem/bundles | Supported commands read the fail-closed helper; output deletion is confined; the actual bundle passed exact inventory/checksum/version/image-list and sandboxed Manager/Agent execution | Stable local regression is recorded under T0392; signing, immutable third-party inventory, and cold-cache offline build remain open |
| OpenAPI | `info.version` and `x-hexdns-contract.version` equal root; API protocol remains separately `v1` | Broader response/body/frontend contract work remains open |

Focused Manager and Agent suites, validator cases, console build/lint, shell syntax, secret scan, artifact construction, and independent reviews pass at their recorded boundaries. The bounded Manager image, console image, and offline bundle agree on `0.22.0-rc3`. Exact artifact counts, hashes, task disposition, and review results are maintained in external planning and release-evidence records; those volatile attestations are intentionally excluded from the bundle they describe.

## 3. Authoritative identity contract

1. Root `VERSION` is the canonical HexDNS product/release identity.
2. Its value is raw `MAJOR.MINOR.PATCH[-PRERELEASE]` text such as `0.22.0-rc3`, without a leading `v`, build metadata, whitespace, or numeric prerelease leading zeroes. Excluding `+build` keeps the same raw value valid as a Docker tag.
3. Git tags may add `v`; product/release identity values in application output, API responses, image labels, manifests, and package metadata must not. This rule does not alter the separate API protocol identifier `apiVersion: v1`.
4. A release build reads root `VERSION` once and propagates that exact value. Missing, blank, malformed, or conflicting release input fails closed.
5. Source-development fallbacks must be explicit development identities or exact generated projections; a stale prior release must never be a silent fallback.
6. Product version and API-contract version remain equal for HexDNS V1 until a separately accepted compatibility decision introduces independent versioning.

## 4. Required propagation

| Consumer | Required behavior | Required proof owner |
|---|---|---|
| Manager binary | Embed or otherwise package the root identity; `/api/v1/version` and all Manager-produced metadata report it | `HDNS-T0390` Dev, `HDNS-T0391` QA |
| Manager production image | Carry an explicit root-derived runtime version source and matching OCI version metadata; an image tag alone is insufficient | `HDNS-T0393` Ops |
| Agent binary | Embed the root identity; `version`, enrollment, heartbeat, fleet, and diagnostics report it | `HDNS-T0390` Dev, `HDNS-T0391` QA |
| Console | Receive the root identity at Vite build time; package metadata is the exact build projection; sidebar, login, top bar, and settings use one shared console value | `HDNS-T0390` Dev, `HDNS-T0391` QA |
| OpenAPI | Both version fields equal root `VERSION`; API shape remains unchanged | strict version checker |
| Console/package metadata | Package/build metadata equals root identity where the packaging format supports a version | `HDNS-T0390` Dev |
| Manager and console images | Tags and `org.opencontainers.image.version` equal root identity; digest/signature are separate release gates | `HDNS-T0393` Ops |
| Offline/RC bundle | Bundle `VERSION`, manifest product/bundle versions, image metadata, and executable binary outputs agree | `HDNS-T0393` Ops, `HDNS-T0392` Regression |

## 5. Compatibility policy

- Preserve `HEXDNS_MANAGER_VERSION` for explicit development and test compatibility while defining release-mode mismatch behavior. Do not silently allow a production override to disagree with the embedded/packaged identity.
- Vite environment values are compile-time inputs. Changing a running container environment does not change an already-built console bundle.
- Console components add the visual `v` prefix when rendering. The shared value itself must not contain `v`, preventing `vv0.22.0-rc3`.
- Agent version changes are expected to appear in enrollment, heartbeat, fleet, and support evidence; this is diagnostic metadata, not permission to change desired-state protocol compatibility.
- A version-string correction makes no database or DNS serving-state migration. It must not trigger rollback to an older DNS generation, schema, or protocol.
- Existing historical documents and evidence retain the version they actually tested. They are not rewritten as current proof.

## 6. Static checker coverage and gaps

The checker validates the canonical file grammar/bytes, 12 named projections plus the production Manager-image runtime-source gate, Manager/Agent fan-out seams, console package/shared labels/Vite definition, command-specific Make and bundle linker wiring, Docker arguments/guards/labels, on-prem helper use, and sensitive Docker-context exclusions. Mutation tests reject stale labels/packages, comments and dead tokens, missing per-binary/per-image arguments, malformed values, Make-function injection, and unsafe output roots.

Zero static deviations alone do not prove a release artifact. T0393 adds a bounded artifact gate, but the source checker still does not:

- prove browser rendering or independent public API/fleet output;
- by itself provide the stable cross-layer regression required for future changes; T0392 supplies that separate local runtime gate;
- prove clean signed registry artifacts, immutable third-party image inventory, or multi-architecture/cold-cache offline output.

The bounded local public/fleet/browser subset is recorded under `HDNS-T0391`, and the current-worktree integrated regression is recorded under `HDNS-T0392`. Remaining provenance, signing, multi-architecture, cold-cache, RC, and production gaps belong to later release work. They must not be hidden by inflating the bounded T0390/T0391/T0392/T0393 evidence.

## 7. Test-first acceptance plan

1. Completed in T0390: preserve a negative fixture for the former seven deviations.
2. Completed in T0390: require every supported source projection and final-stage Manager version source.
3. Completed in T0390: execute ephemeral Manager/Agent binaries and protect all source fan-out seams.
4. Completed in T0390/T0391: build the console from one package-derived identity, structurally protect all changed labels, and exercise them in bounded local API/mock browser QA.
5. Completed in T0390: validate concrete image/bundle inputs structurally.
6. Completed in T0390: strict source checker with zero allowlisted entries, focused tests, full Manager/Agent suites, console build/lint, security and failure cases.
7. Bounded T0393 proof: build and inspect Manager/console images and a semantic offline bundle, including mixed-version, build-conflict, malformed, forbidden, timeout, and cleanup failures.
8. Completed at bounded local scope in T0391/T0392: public/fleet/browser QA followed by a fresh current-worktree image/bundle/API/Agent/browser regression with exact cleanup.

Supported repository commands at this stage are:

```text
python3 scripts/quality/check_version_consistency.py
make contract-check
make contract-check-strict
make version-parity-regression
```

`make contract-check` is an allow-known planning baseline. Only the strict command can prove source parity, and neither command substitutes for built-artifact or browser evidence.

## 8. Failure and recovery

- On any mismatch, stop release promotion and retain the last accepted artifact set.
- Correct the propagation source; do not relabel or retag a mismatched binary/image as a workaround.
- Rebuild all affected artifacts from the same reviewed source identity and rerun binary, image, bundle, and console checks.
- Quarantine mixed-version artifacts and preserve their hashes for diagnosis; do not include secrets or private keys in evidence.
- Version correction rollback is a build/release rollback only. It does not authorize database downgrade, configuration rollback, or an older DNS generation.

## 9. Current disposition

The documentation, source, historical bounded-artifact, local public-output/browser, and current-worktree stable-regression portions have executable evidence at their recorded boundaries. Current task disposition is maintained in external planning/evidence records rather than embedded into an artifact.

The version allowlist is empty, strict source consistency passes, and bounded local public/browser QA plus T0392's fresh local artifact regression agree. That unsigned local set is regression evidence, not a signed release candidate. Until the remaining provenance, supply, hardening, recovery, RC, production, and GA gates pass, product/GA remains **NO-GO / UNVERIFIED**.
