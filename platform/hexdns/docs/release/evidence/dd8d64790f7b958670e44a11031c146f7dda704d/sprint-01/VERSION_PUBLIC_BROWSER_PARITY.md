---
title: HexDNS Sprint 01 public and browser version parity evidence
status: verified-qa
scope: HDNS-T0391 isolated local Manager, Agent fleet, API, and browser QA at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [BRD-BIZ-007, PRD-AC-001, NFR-MAINT-002, TRD-COMP-001, TRD-COMP-002, GA-CONTRACT-001]
related_adrs: [ADR-0027]
---

# Sprint 01 public and browser version parity evidence

## Claims boundary

This record covers only `HDNS-T0391`: one isolated local lab run proving that root `VERSION`, public and authenticated Manager output, an enrolled Agent heartbeat/fleet projection, console package identity, and the affected browser labels agree at `0.22.0-rc3`. It does not prove mTLS, production session security, signed Agent version attestation, release provenance, stable cross-layer regression, strict RC, production, or GA.

The lab Agent receives a dev-local certificate and verifies signed desired state, but its Manager transport in this workflow is loopback/bridge HTTP with bearer/node credentials. That is an explicit local test boundary, not a TLS or mTLS claim.

## Failing baseline and correction

Before this task, both maintained lab Manager Compose services and Agent smoke launchers used plain `go run`; their embedded identity was `development` even though the console rendered package version `0.22.0-rc3`. The Playwright suite had no exact product-version assertion and its fleet test accepted generic Agent text.

The corrected path now:

- validates exact mounted root `VERSION` bytes and product-version grammar before Manager migrate or serve, accepts only fixed launch modes, and injects the value through one quoted Go linker argument;
- validates root `VERSION` through `product_version.py` before Agent launch, injects the same linker identity, and checks that Manager persisted the exact `agentVersion` after enrollment;
- reads root `VERSION` independently in Playwright and asserts both login labels, sidebar, top-bar chip and popover, the unauthenticated `/api/v1/version` envelope, authenticated `/api/v1/ops/status`, the overview Manager label, raw authenticated node inventory, and the exact generated Agent hostname/version in the Fleet table;
- proves mock mode renders the same package-derived labels while making zero `/api/v1/` requests;
- runs through a unique Compose project, a fixed loopback Manager URL, a uniquely named Agent, an immutable local Go image ID, read-only source mounts, bounded/no-privilege Agent execution, private temporary state, sensitive-pattern scanning, worktree fingerprint comparison, and exact project/Agent cleanup.

## Final positive result

| Boundary | Result |
|---|---|
| Canonical identity | PASS: root, package, Vite, Manager linker input, Agent linker input, API values, and UI values were exactly `0.22.0-rc3` |
| Public Manager | PASS: unauthenticated `GET /api/v1/version` returned `apiVersion: v1`, `product: HexDNS Airgap`, `service: manager-api`, and exact raw product version |
| Authenticated Manager | PASS: real login/session plus `GET /api/v1/ops/status` returned exact Manager version; overview rendered `Manager 0.22.0-rc3` |
| Agent/fleet | PASS: generated Agent `version-agent-dd8d6479-3913` enrolled, completed signed desired-state polling and health gate, reported exact version, appeared in raw `/api/v1/nodes`, and rendered in its exact Fleet row |
| Console browser | PASS: both login labels, sidebar label, top-bar chip, and cluster popover rendered the shared package-derived identity with only decorative `v` prefixes |
| Mock isolation | PASS: mock browser labels matched root and the page made zero Manager API requests |
| Playwright | PASS: 2 applicable tests passed; 2 opposite-project cases were skipped by explicit project guards; no retries were required |
| Browser-artifact security scan | PASS: the fail-closed scanner completed with no private-key, lab-password, or bearer-token pattern; isolated negatives detect every pattern and a scanner error without disclosing the canary |
| Source mutation guard | PASS: pre/post worktree fingerprint was exactly `891d5a4891ff280b147eb9c4584d4cd9c74b8a799ba32cf25d9dd6e416da3966` |
| Cleanup | PASS: independent post-run checks found zero Compose-labeled containers, volumes, or networks for `hexdns_version_dd8d6479_25441_11929` and zero Agent evidence containers; the exact enrolled Agent was `version-agent-dd8d6479-3913` |

The supported command was:

```text
make lab-version-parity-e2e
```

## Negative and regression evidence

- The focused Manager launcher test rejects missing, symlinked, non-newline-terminated, extra-line, malformed, and shell-metacharacter version content before Go executes; valid serve/migrate paths preserve the version as one linker argument.
- Existing source/build regressions continue to reject blank, leading-`v`, build-metadata, stale, conflicting, and unpropagated Manager, Agent, Vite, package, image, and bundle identity inputs.
- The isolated wrapper rejects ambient Compose project, Manager URL/host/port/reuse, or expected-Agent overrides before Docker; it never runs against a caller-selected remote HTTP Manager.
- Final security review found that the first artifact scan passed a dash-leading regular expression to `rg` without an explicit pattern operand, so scanner exit 2 was indistinguishable from no match. That candidate was rejected. The supported helper now uses `-e` and `--`, accepts only scanner status 1 as no match, and fails on every other scanner error. Its negative matrix covers private-key, lab-password, and bearer-token canaries without printing their values.
- The first hardened live attempt failed because `/tmp` did not permit execution; it exited nonzero and left zero exact resources. The corrected mount permits execution only in the bounded temporary build filesystem. Later assertion-only failures also left zero exact resources and were corrected without weakening version equality.
- The quality suite passes `55/55`; strict version consistency passes 13 projections with zero known deviations and zero errors; all 10 maintained Compose sets render; console build passes; lint has zero errors and 21 pre-existing warnings.

## Security and recovery boundary

The workflow uses `umask 077`; one-time enrollment material and node keys live only in a private temporary directory; the source mount is read-only; the Agent container uses no added capabilities, no-new-privileges, non-root UID/GID, PID/CPU/memory and wall-clock limits, `--pull never`, an immutable local builder image ID, and exact names/labels. Browser output is scanned by a dedicated fail-closed helper for private-key, lab-password, and bearer patterns and then removed. The wrapper deletes only its generated project and fails if cleanup cannot be confirmed.

The browser session still uses localStorage bearer tokens, and the Agent transport remains local HTTP bearer/node authentication. Certificate issuance in this test does not cure those boundaries. Recovery is teardown of the isolated project and ephemeral state; no production database, certificate, provider, DNS configuration, or serving generation is changed.

The accepted T0393 image/bundle set predates these lab-launcher, UI-selector, and QA-orchestration changes. It remains valid only as its recorded bounded artifact evidence; it is not a current release candidate for this later worktree. T0392 must rebuild or otherwise re-establish exact post-T0391 artifact and stable cross-layer parity before any release promotion.

The local Go runners may download dependencies during this QA path. This is not cold-cache or mirrored air-gap build proof.

## Disposition

Independent code, QA, and security reviews accepted the scan-corrected implementation and superseding live result at this bounded local scope. `HDNS-T0391` is Done and dependent stable regression task `HDNS-T0392` is selected In Progress. Product/GA remains **NO-GO / UNVERIFIED**.
