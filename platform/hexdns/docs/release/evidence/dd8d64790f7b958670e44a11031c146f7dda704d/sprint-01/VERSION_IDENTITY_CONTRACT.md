---
title: HexDNS Sprint 01 version identity contract evidence
status: verified-static
scope: HDNS-T0394 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Technical Writer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [BRD-BIZ-007, PRD-AC-001, NFR-MAINT-002, TRD-API-001, TRD-COMP-001, TRD-COMP-010, GA-CONTRACT-001]
related_adrs: [ADR-0027]
---

# Sprint 01 version identity contract evidence

## Claims boundary

This evidence closes only the documentation prerequisite for version parity. It proves that the authoritative source, seven tracked checker deviations, target propagation, compatibility rules, test ownership, and failure/recovery policy are explicit and synchronized. It does not claim executable version parity, complete package metadata, a built or inspected image, browser UAT, bundle/binary parity, a strict RC pass, or production readiness.

## Re-verified baseline

Root `VERSION` is `0.22.0-rc3`. The allow-known checker reports exactly seven allowlisted checker deviations and zero unexpected errors:

```text
manager_default='0.22.0-rc1'
agent_binary='0.22.0-rc1'
console_fallback='0.22.0'
console_sidebar_label='0.22.0'
console_login_offline_label='0.22.0'
console_login_footer_label='0.22.0'
manager_image_version_source='missing'
```

The strict checker fails on that exact set. This count is not an exhaustive artifact claim: the console package currently has no version field, and built-image OCI metadata plus bundle/binary/browser output remain outside the checker. Fixed route/method parity remains separately green at 179/179.

## Documentation outcome

`docs/architecture/VERSION_IDENTITY_AND_PROPAGATION.md` now defines:

- root `VERSION` as the raw SemVer-compatible authority;
- build/package/runtime propagation for Manager, Agent, console, OpenAPI, images, packages, and offline bundles;
- the distinction between image tags and application runtime identity;
- compatibility rules for Manager overrides, Vite build-time values, Agent reporting, and the visual `v` prefix;
- current checker coverage and its binary/image/package/bundle/browser gaps;
- the test-first acceptance plan and ownership across `HDNS-T0390` through `HDNS-T0393`;
- release failure, quarantine, rebuild, and non-DNS rollback boundaries.

Canonical NFR, TRD, GA, RTM, as-built, Docker-first, release-checklist, limitation, risk, sprint, tracker, progress, and execution-state claims retain the seven tracked deviations and the unproven package/image/bundle boundary while pointing to the target contract.

## Independent review findings incorporated

- The production Manager image can be tagged rc3 while reporting rc1 because it contains neither `/app/VERSION` nor `HEXDNS_MANAGER_VERSION`.
- Bundle metadata can be rc3 while the Agent binary reports rc1 because current Go bundle builds inject no release identity.
- Default bundle creation reads root `VERSION`, but standalone product/RC overrides and the offline hard-coded fallback are not conflict-checked; only `rc-validate.sh` rejects an RC override mismatch.
- A Docker `ARG`, image tag, comment, or build-stage-only file does not prove runtime propagation.
- Vite values are build-time; console labels must share one configured value and avoid a doubled `v` prefix.
- The current checker does not validate root SemVer/override conflicts, execute binaries, inspect built OCI metadata or image tags, validate package version, or inspect bundle/browser output; a zero static result must not be inflated into release proof.
- Historical rc1/rc2 evidence remains historical and is not rewritten.

## Verification disposition

```text
allow-known version baseline -> PASS with exactly seven known deviations
strict version checker       -> expected FAIL with exactly seven deviations
fixed route checker          -> PASS 179/179
documentation validation     -> PASS 38 documents / 12 ADRs
tracker/traceability         -> PASS 521 rows / 51 Done / T0390 In Progress / 386 of 386
validator guard suite        -> PASS 31 of 31
secret scan / diff check     -> PASS / PASS
```

UAT is N/A for this documentation-only prerequisite. Recovery is N/A because it changes no binary, image, package, database, certificate, provider, or DNS serving state. Security review is documentation-only and confirms that version/provenance metadata contains no secret values.

Two independent re-reviews accepted the corrected documentation-only scope after canonical-validator coverage, factual bundle/Agent/checker wording, deviation policy, and requirement/path mappings were repaired. `HDNS-T0394` is Done only for this contract; executable correction belongs to selected dependent Dev task `HDNS-T0390`. Product/GA remains **NO-GO / UNVERIFIED**.

## Subsequent execution note

The seven-deviation results above remain the historical baseline proved by this documentation-only task. They were later corrected under `HDNS-T0390`; the active source allowlist is now empty and strict source consistency passes. See `VERSION_SOURCE_PARITY.md` for that separate Dev evidence and its explicit T0391/T0393/T0392 exclusions. This note does not rewrite the T0394 baseline as runtime or artifact proof.
