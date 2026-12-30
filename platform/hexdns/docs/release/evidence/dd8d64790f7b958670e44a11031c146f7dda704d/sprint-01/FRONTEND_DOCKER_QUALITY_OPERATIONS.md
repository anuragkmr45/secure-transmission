---
title: HexDNS Sprint 01 frontend-quality artifact operations checkpoint
status: blocked-clean-daemon-qualification
scope: HDNS-T0398 five-image prebuilt artifact transfer and clean-daemon frontend-quality execution
owner_role: Platform Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [GA-INSTALL-002, NFR-AIR-001, PRD-AC-001, PRD-AC-002, TRD-TEST-002, TRD-TEST-003]
related_adrs: [ADR-0027]
---

# Frontend-quality artifact operations checkpoint

## Disposition and claim boundary

`HDNS-T0398` is **Blocked**, not Done. The implementation provides a bounded transfer contract for the exact `linux/arm64` Bun, Playwright, quality-runner, Manager-fixture, and PostgreSQL-fixture images. It exports ID-only archives, verifies them without Docker from an independently supplied manifest SHA-256, restricts target operations to an explicitly selected local-Unix-socket clean daemon, creates target-local runtime approvals, and runs the existing aggregate only after externally issued public-egress-denial evidence is verified. Source export/self-verification and same-daemon aggregate execution passed; clean-target import, execution, and cleanup did not run.

No live clean Docker daemon or VM was available for this checkpoint. The implementation has therefore not executed the one-shot import and aggregate in its required target environment. It does not prove an offline dependency rebuild, local-mirror completeness, signatures, SBOM or provenance, multiple architectures, broad browser UAT, a full offline product topology, strict RC, production, or GA. Those broader release outcomes remain under Sprint 11, including `HDNS-T0427`.

## Implemented operator boundary

The supported source-side acquisition remains explicit:

```text
make frontend-quality-image
make frontend-quality-image-bundle-export
```

`frontend-quality-image` may build or acquire inputs through a download-capable environment. The export target then writes an absent private bundle beneath `.hexdns-airgap-work`, selects `linux/arm64`, saves each of the five approved images by source-local ID without a repository tag in the archive, derives the runnable platform-manifest and config digests, records the archive hashes and reviewed source/context/lock identity, verifies the completed candidate, and publishes it without replacement.

The manifest SHA-256 printed by export must be carried through a separate trusted channel. Verification does not trust a digest stored beside the candidate:

```text
HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256=<independently-supplied-sha256> \
  make frontend-quality-image-bundle-verify
```

The target-side import requires an explicit Docker context and daemon ID. Ambient `DOCKER_HOST` or `DOCKER_CONTEXT` selection is rejected. The context descriptor must select a local Unix socket on the disposable host with TLS-skip disabled; TCP/SSH contexts are outside this checkpoint contract. The target must initially contain zero images, containers, volumes, or user-defined networks. Verification completes before the first image load:

```text
HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256=<independently-supplied-sha256> \
HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT=<clean-target-context> \
HEXDNS_FRONTEND_QUALITY_DAEMON_ID=<clean-target-daemon-id> \
  make frontend-quality-image-bundle-import
```

Source Docker `.Id` values are local store identities, not portable provenance. The bundle binds each selected platform-manifest digest, config digest, root filesystem identity, label set, and archive SHA-256. Import records the target-local image IDs separately and creates the three approvals consumed by the existing quality, Manager, and PostgreSQL runtime path only after those portable descriptors match.

The one-shot qualification additionally requires canonical `hexdns.external-egress-denial/v1` evidence issued outside the candidate, plus that evidence's independently supplied SHA-256 and a unique run ID. The implementation binds it to the daemon identity, local context descriptor, image manifest, run ID, and active validity window:

```text
HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256=<independently-supplied-sha256> \
HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT=<clean-target-context> \
HEXDNS_FRONTEND_QUALITY_DAEMON_ID=<clean-target-daemon-id> \
HEXDNS_FRONTEND_QUALITY_RUN_ID=<unique-lowercase-run-id> \
HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION=<external-egress-evidence.json> \
HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION_SHA256=<independently-supplied-sha256> \
  make frontend-quality-offline-qualify
```

The repository does not create or self-assert the network-control attestation. An operator or controlled environment must establish that boundary. The supported target is a disposable VM or host that runs the repository locally and exposes its initially empty daemon through a local Unix socket; remote Docker contexts are rejected.

## Source and static evidence

The focused 27/27 source/static tests cover:

- an exact five-role, `linux/arm64`, canonical manifest and ID-only archive inventory;
- archive, manifest, platform/config/rootfs/label, source fingerprint, context, and Bun-lock binding;
- an out-of-band manifest digest and pure verification that invokes no Docker command;
- duplicate, unknown, missing, extra, tampered, linked, traversal/unsafe, unreferenced, stale, and substituted inputs;
- explicit local-Unix-socket context and daemon identity, context/daemon drift detection, and rejection of ambient selection, host-root execution, pre-existing approvals, and a non-clean target;
- verification before load, one new target image per load, daemon/inventory drift detection, target-local runtime-config inspection, substitution rejection, and approval no-clobber publication;
- externally issued egress-evidence identity, digest, target/context/manifest/run binding, bounded validity window, and recheck before final evidence publication;
- exact import-receipt and inner-evidence schema/value binding, all output-path preflight, and qualification process-group extinction.

These tests are source/static and simulated-boundary evidence. They do not establish that a real target imported or executed the archives, nor do they replace the missing clean-daemon runtime.

## Executed source-side export evidence

The current source-side `make frontend-quality-image-bundle-export` completed against fingerprint `1739f984072fc3670f4d4e35fffa508a6efaa674b0fa990d20b7b27523a6899e` and self-verified all five `linux/arm64` archives. The retained local bundle is `.hexdns-airgap-work/frontend-quality-image-bundle`; its canonical manifest SHA-256 is `6ff103331eafa328f370a1b6eb13ebcf6a7f89565d549ca919209e794741bce9`. The quality platform-manifest/image ID is `sha256:a8393f670a7607b02f109b4d570e950814a8adbb80262e89d9d1c3efd83e7b81`; the Manager source ID is `sha256:b1539aed9605a6a821a2ffb7188a57a72ad92afbc405021a0b98f2eda15cc919`.

The real PostgreSQL archive also passed complete verification of its containerd `docker image save` layout: the runnable manifest has 11 layers and nonempty runtime configuration, and auxiliary SBOM/provenance entries are safely recognized rather than mistaken for a second runnable image. This proves source-side save/parse compatibility for that archive; it does not verify provenance authenticity and does not prove a target load.

## Supporting same-daemon run

The separately authorized current-HEAD run `t0395-7bd5ac61-85663` passed the existing preloaded-image aggregate at source fingerprint `1739f984072fc3670f4d4e35fffa508a6efaa674b0fa990d20b7b27523a6899e`: build; lint across 155 files with zero errors and 21 warnings; Bun 1.3.5, Playwright 1.60.0 and Chromium revision 1223 preparation; 30/30 exact API/mock contracts with zero skipped, flaky, or unexpected results; unchanged source; artifact scans; and exact cleanup with zero containers, volumes, user networks, or runner containers. Its retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-7bd5ac61-85663.json`, SHA-256 `cb8b88b32d9657d8219db490427caef7e65bd227c4a0cc3a1fbcc7f9827bbe57`.

That run used a populated shared Docker Desktop daemon and an explicit network-capable image-build/acquisition phase. It proves current-HEAD preloaded normal execution only. It is not clean-daemon artifact-import or public-egress-denial evidence.

## External blocker and remediation

Live closure requires an initially unpopulated disposable local-Unix-socket Docker daemon or VM, with public egress denied, into which the independently verified five-image artifact set can be imported before running the existing aggregate. The available shared Docker Desktop daemon is already populated. Existing authorization for `make frontend-quality-image` and `make frontend-quality-all` does not authorize privileged Docker-in-Docker, VM or firewall reconfiguration, daemon-wide cleanup, or treating a source export or same-daemon preloaded-image pass as clean acquisition proof.

To resume, provide or authorize a disposable VM/daemon running the repository locally through a Unix socket; supply the manifest SHA-256 independently from the bundle; verify before any image load; import exactly the five recorded images; supply independently hashed egress-denial evidence bound to that daemon, context descriptor, manifest, run ID, and active validity window; run `make frontend-quality-offline-qualify`; retain the inner, import, and outer evidence hashes; and independently verify the target's post-run runtime-resource inventory.

## Recovery and retained state

Candidate verification fails before import where possible. Import refuses a non-empty daemon, changed daemon identity, substituted archive or image, and pre-existing approval destination. The one-shot implementation is designed and source/static-tested to own and remove its containers, volumes, user networks, and transient run root while retaining and reporting the five imported images and target-local approvals for operator inspection. That clean-target cleanup/retention behavior has not run. No global prune, shared-daemon cleanup, source deletion, database mutation, certificate rotation, DNS-provider mutation, or DNS serving-generation change is authorized.

OpenAPI, database schema, migration, certificate, provider, and DNS-state synchronization are reasoned `N/A`. Product/GA remains **NO-GO / UNVERIFIED**.
