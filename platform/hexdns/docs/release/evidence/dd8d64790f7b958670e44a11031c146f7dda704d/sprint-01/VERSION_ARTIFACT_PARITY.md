---
title: HexDNS Sprint 01 version artifact parity evidence
status: verified-ops
scope: HDNS-T0393 reviewed worktree at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Platform Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [BRD-BIZ-007, PRD-AC-001, NFR-MAINT-002, TRD-COMP-001, TRD-COMP-002, GA-CONTRACT-001]
related_adrs: [ADR-0027]
---

# Sprint 01 version artifact parity evidence

## Claims boundary

This record closes only `HDNS-T0393`: one Docker-first Manager image, console image, and offline bundle built from the reviewed worktree and verified for exact `0.22.0-rc3` artifact identity. It does not prove a public Manager or fleet response, browser rendering, stable cross-layer regression, registry provenance, signed artifacts, multi-architecture output, cold-cache offline reproducibility, strict RC, production, or GA. Those remain `HDNS-T0391`, `HDNS-T0392`, and later release tasks.

## False-green found and corrected

Two preserved ignored bundles declared `0.22.0-rc3` in `VERSION`, `productVersion`, and `bundleVersion`; their checksum and secret verifier passed, but independent hardened execution reported Manager and Agent `0.22.0-rc1`. The prior verifier proved only that stale bytes matched a stale manifest. It did not prove what those bytes identified as.

The corrected operational gate now:

- validates canonical paths, regular-file and symlink boundaries, exact file/manifest/checksum inventories, size, mode, SHA-256, signature metadata, bundle `VERSION`, manifest product/bundle versions, and version-qualified Manager/console inventory entries;
- performs integrity and secret checks before executing either bundled binary;
- resolves the neutral runner to an immutable local image ID, mounts only one executable read-only, removes `HEXDNS_MANAGER_VERSION`, and uses a deep temporary working directory so neither image environment nor a nearby `VERSION` file can mask the Manager embedded identity;
- applies `--pull never`, no network, read-only root, no capabilities, no-new-privileges, non-root UID/GID, PID/memory/CPU bounds, bounded output, hard timeout, unique container name/label, and exact cleanup confirmation;
- verifies exact image tags, OCI labels, Manager runtime environment, `/app/VERSION`, Manager embedded output, console package metadata, and an exact compiled `appVersion` projection in both client and server output.

The bundle builder no longer bind-mounts the repository read-write. It resolves the already-local Go builder tag to image ID `sha256:1699c10032ca2582ec89a24a1312d986a3f094aed3d5c1147b19880afe40e052`, runs that ID with each service tree read-only, exposes only the dedicated binary output directory for writes, and records the builder and release-image identities in the manifest.

A later final-documentation audit rejected the otherwise self-consistent 313-artifact candidate because it embedded an earlier `docs/planning` snapshot and release-evidence claims about itself. The corrected builder excludes `docs/planning/**` and `docs/release/evidence/**`; bundled architecture and release text also avoids self-referential counts, hashes, review outcomes, and task disposition. A stricter scan superseded one intermediate candidate after finding a remaining “Completed in T0393” phrase. Those external attestations can now describe the immutable final candidate without changing or contradicting it.

## Positive artifact results

| Artifact/check | Result | Interpretation |
|---|---|---|
| Manager image | PASS: `hexdns-t0393/manager-api:0.22.0-rc3`, local ID `sha256:4c541adbb7dfa4d434ec9f0fd4432db2698f0d4c4fae647ef177a6ef2283237f`, `linux/arm64` | Exact tag, OCI label, `HEXDNS_MANAGER_VERSION`, `/app/VERSION`, and independently unmasked embedded output equal root |
| Console image | PASS: `hexdns-t0393/console:0.22.0-rc3`, local ID `sha256:d94044dd48df78b8cb3c25149a47257e5b33da831ba5d0e7659f9f0888557546`, `linux/arm64` | Exact tag, OCI label, `/app/VERSION`, `package.json`, and client/server compiled `appVersion` equal root |
| Offline bundle | PASS: 305 manifest artifacts | `VERSION`, product/bundle versions, release-image inventory, checksums, modes, Manager output, and Agent JSON output agree at `0.22.0-rc3`; volatile planning/evidence paths are absent |
| Reproducibility rerun | PASS within this bounded worktree/platform | Two consecutive builds produced Manager SHA-256 `aafc7c6cc3c4e2cca03cad82ecd737a02736ff62d8c908cd3543f085b7794694` and Agent SHA-256 `70226622fdfdd42b1c5402a6a75b31bc7305ca58029512f5597f81398f0b0e25` |
| Source mutation guard | PASS | Reviewed-worktree fingerprint was `74cad13fe00d74d6b0a740b8c9d2e4b33f3f613f8187cdc0a10761de944756e8` before and after the final corrected build |
| Cleanup | PASS | Exact evidence-label inventory returned zero containers after image and bundle probes |

The final corrected generated manifest SHA-256 is `60b243e52d5ab13d19844383c95194c16bedc933d3fa951d2f41b3efb3361e69`. Trusted-source and bundled copies of `verify-artifact-versions.py` both hash to `03596e4188378bec4885a49b5b586caaa4311a984ab6dd88639b58948ed1a8be`; both `verify-bundle.sh` copies hash to `7f307e2062dc2515bda4d91912e450885d2f61dbf99b89e11194cbbfa1a44ca3`. The manifest records the immutable local builder ID, `linux/arm64`, the exact local release-image references, source shorthand `dd8d647`, and `dirty: true`. The dirty flag is truthful: this is reviewed-worktree operational evidence, not a clean committed release candidate.

## Negative and failure results

| Scenario | Result |
|---|---|
| Preserved mixed-version bundles | REJECTED; independent hardened execution exposed their `rc1` executables despite `rc3` metadata |
| Manager Docker build with `VERSION=0.22.0-rc2` against root `rc3` | Expected nonzero at exact-byte comparison; negative image tag absent |
| Console build with image `rc3` and Vite `rc2` | Expected nonzero before Vite compilation; negative image tag absent |
| Manager blank, leading-`v`, and conflicting runtime override | Expected exit `2` with controlled invalid/conflict errors |
| Missing/stale tag, OCI label, Manager environment, image file, package, manifest value, binary output, or compiled projection | Rejected by focused verifier tests |
| Missing artifact, duplicate/conflicting identity, malformed version, symlink escape, unsafe output path, binary mismatch, nonzero probe, or timeout | Rejected; timeout path performs exact named-container cleanup |
| Former seven source deviations | Still rejected by the retained source regression fixture |

The validator suite passes `52/52`. Strict source consistency remains `13` projections, zero known deviations, and zero errors. The negative image builds produced no candidate tags.

## Security and provenance boundary

The generated bundle is unsigned: the verifier prints `authenticity NOT VERIFIED`, and the manifest records `enabled: false`. The artifact inventory still contains mutable third-party `latest` references and no Agent image because no Agent Dockerfile exists. The Go builder tag is resolved to and executed by immutable local ID for this run, but dependency downloads occurred; a pinned, mirrored, cold-cache offline build is not proven. Local image IDs are not registry digests, signatures, SBOM attestations, or multi-architecture evidence.

No database, certificate, provider, DNS configuration, or serving state changed. Recovery is to quarantine a mismatched artifact set, retain its hashes, rebuild from the reviewed source, and rerun the semantic gate. Retagging stale bytes or reverting DNS to an older generation is forbidden.

## Disposition

Independent code, QA, and security re-reviews accepted the corrected 305-artifact candidate at this bounded local `linux/arm64` scope. `HDNS-T0393` is Done; `HDNS-T0391` owns public API/fleet/browser output and `HDNS-T0392` owns stable integrated regression. Product/GA remains **NO-GO / UNVERIFIED**.
