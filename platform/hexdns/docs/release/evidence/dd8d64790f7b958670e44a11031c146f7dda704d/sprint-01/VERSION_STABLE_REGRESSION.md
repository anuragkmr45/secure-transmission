---
title: HexDNS Sprint 01 stable version regression evidence
status: verified-regression
scope: HDNS-T0392 isolated current-worktree artifact, runtime, API, Agent, and browser regression at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: [BRD-BIZ-007, PRD-AC-001, NFR-MAINT-002, TRD-COMP-001, TRD-COMP-002, GA-CONTRACT-001]
related_adrs: [ADR-0027]
---

# Sprint 01 stable version regression evidence

## Claims boundary

This record closes only `HDNS-T0392`: a repeatable local gate rebuilt the current reviewed worktree, proved exact root/Manager/Agent/console/package/image/bundle/public/fleet/browser identity at `0.22.0-rc3`, ran the impacted API and browser contract regression, scanned run-owned browser output, preserved the source fingerprint, and removed its exact resources.

It is not release-candidate, production, or GA proof. The run used the local `linux/arm64` Docker platform, fixed loopback ports, local HTTP bearer and browser localStorage authentication, a dev-local Agent certificate, a local immutable builder image ID, and an unsigned bundle. It does not prove mTLS transport, registry provenance, multi-architecture artifacts, a cold-cache mirrored air-gap supply, signed artifacts, strict runtime hardening, strict RC validation, recovery/PITR, production, or GA.

## Stable regression contract

`make version-parity-regression` now provides one bounded fail-closed gate that:

- rejects ambient Compose, E2E, artifact-output, release-image, signing, Docker, PKI, identity, backup, PowerDNS, and MFA overrides without printing their values;
- obtains a fixed lock, checks exact generated names/paths/tags and fixed TCP/UDP ports, resolves the local builder tag once to its immutable image ID, and checks that binding before and after artifact work;
- runs strict source/Compose parity, the complete validator negative matrix, and Manager/Agent suites in bounded containers with read-only source and explicit resource/time limits;
- force-builds unique Manager and console image tags from the current worktree, verifies their tag, OCI label, runtime file/environment, embedded binary, package, client, and server projections, then creates and externally verifies a fresh 305-artifact bundle;
- records the manifest and executable hashes before teardown;
- starts one unique Compose project and Agent, verifies signed desired-state handling and health-gated reporting, then runs the 41-case API/mock browser regression with all output routed below its unique work directory;
- scans run-owned browser output on success and failure, compares the pre/post source fingerprint, and removes only the exact project, Agent, image tags, bundle, work directory, and lock.

Generated public bundle metadata is explicitly mode `0644`; it is not caller-umask-dependent. Browser output directories are supplied explicitly to Playwright and the route crawler, so pre-existing ignored report/output paths are not treated as evidence or deleted by the gate.

## Product regression exposed by the gate

The first complete browser execution found a real API-mode topology UI regression: `_app.topology.tsx` returned an API read-only view before rendering the existing Validate, replication-check, and TSIG-plan controls. The Manager endpoints were still registered, but API users could not reach them.

The correction uses one shared guarded topology header in API and mock views. Validate is always available to an authorized reader; replication requires a real zone plus distinct DC1 source and DC2 target nodes; TSIG planning requires real key metadata. The browser test provisions a unique Manager-owned zone, DC1 primary, DC2 secondary, and TSIG key through authenticated real APIs before requiring all three UI-originated calls and their idempotency keys. No hard-coded replication endpoints, mock TSIG identifier, conditional skip, or relaxed request assertion was introduced.

## Final positive result

| Boundary | Result |
|---|---|
| Run identity | PASS: `t0392-dd8d6479-52809-f62e9724b772`; project `hexdns_version_dd8d6479_t0392-dd8d6479-52809-f62e9724b772`; Agent `version-agent-dd8d6479-t0392-dd8d6479-52809-f62e9724b772` |
| Strict source and Compose | PASS: 179/179 fixed routes, 13 version projections with zero errors, 10/10 Compose renders; 341 strict runtime-hardening findings remain open |
| Validator matrix | PASS: 58/58 positive and fail-closed negative tests, including canonical artifact-root escape rejection with a preserved destructive canary |
| Manager and Agent suites | PASS: all Go packages; packages without tests remain reported as such |
| Fresh image set | PASS: Manager `sha256:3f36eced76f3825a76bca381271ea9f616d62f1b7dd4f6138cca0d1876b14acc`; console `sha256:bdc0ebdce4a6e888148c8eceb4dd3f13c02b5c1ece786ebbbdb7288efcaf7f61`; local runner `sha256:1699c10032ca2582ec89a24a1312d986a3f094aed3d5c1147b19880afe40e052` |
| Fresh offline bundle | PASS: 305 exact artifacts; internal, external-trust, and composite semantic verification; secret scan PASS; signature disabled and authenticity NOT VERIFIED |
| Bundle evidence | PASS: manifest `b365d0eb6d75c981b14d20125afa881acc48ea085f54b9d72991a2ec5c7718e4`; Manager binary `aafc7c6cc3c4e2cca03cad82ecd737a02736ff62d8c908cd3543f085b7794694`; Agent binary `70226622fdfdd42b1c5402a6a75b31bc7305ca58029512f5597f81398f0b0e25` |
| Agent runtime | PASS: canonical-version Agent enrolled, verified signed desired state, passed the health gate, and reported its exact version; transport was local HTTP bearer, not mTLS proof |
| Browser/API regression | PASS: 39 applicable tests; 2 opposite-mode exact-version cases skipped by explicit project guards; no retry required |
| Mutation regression | PASS: zones, workflow, backup, support, restore, audit, compliance, acceptance, topology, replication, TSIG, DNSSEC, and secure-DNS UI actions emitted their required Manager calls and idempotency keys without 5xx traffic |
| Browser artifact scan | PASS: run-owned output contained no configured private-key, password, bearer/session/node/enrollment credential, or token pattern; scanner errors fail closed |
| Source mutation guard | PASS: exact pre/post fingerprint `58ce28400a5d9adc4873d863cfcc6449eb5b5f5d9723b64ddb0ab4b179565d83` |
| Cleanup | PASS: the canonical verifier found zero project containers, volumes, or networks; independent checks found zero run-labeled containers, exact image tags, bundle/work paths, or lock |

## Controlled failures and corrections

No failed candidate below is treated as pass evidence:

1. A transient Docker Desktop tag-inspection failure stopped before artifacts. Exact cleanup was confirmed, and the wrapper was changed to resolve one exact local tag through the Docker image inventory and bind it to the immutable ID.
2. A candidate refused pre-existing ignored browser artifacts. It stopped safely and preserved them. Regression mode was changed to use only its unique work directory while the focused T0391 path retained its documented default outputs.
3. The first fresh bundle under wrapper `umask 077` exposed that `checksums.sha256` was created as `0600` while its manifest promised `0644`. Verification failed. Generated public metadata now receives deterministic explicit `0644`; the validator matrix covers this producer contract.
4. The first full browser candidate reported 38 pass, 2 guarded skips, and 1 failure because API topology actions were unreachable. The product path and real fixture setup were corrected; the final candidate passed 39/2 with the same strict endpoint assertions.

Each controlled failure used the same exact cleanup boundary. Independent inventories found no candidate-specific containers, volumes, networks, image tags, bundle/work paths, or lock after termination.

Final security review then found that direct regression-mode artifact-root validation used a lexical prefix. Although the canonical wrapper had supplied a safe generated path, a crafted `..` input could have redirected child cleanup outside the approved work root. The harness now resolves the value through the shared approved-output resolver before constructing or deleting child paths. A destructive-canary negative proves the canonical escape fails before cleanup and preserves the canary. The final positive result above is the post-fix live run; the earlier pre-fix success is superseded and is not closure evidence.

## Security, rollback, and recovery

The wrapper uses private generated environment/state files, avoids printing rejected environment values, mounts source read-only, drops capabilities, enables no-new-privileges, bounds processes/resources/time, forwards termination to process groups, and kills resistant descendants after a grace period. Browser fixtures retain one-time enrollment tokens, node credentials, and the TSIG secret response only in process memory; they do not log or persist those raw values. The final artifact scan and repository secret scan pass.

The regression changes no production database, certificate, provider, DNS serving generation, or external system. Recovery is exact teardown of its local project and ephemeral artifacts. Source rollback must rebuild and re-verify the prior artifact set; it must not retag mismatched images or activate an older DNS generation.

## Disposition

The stable local regression is verified for `HDNS-T0392`. Bundle authenticity remains explicitly unverified, strict runtime hardening retains 341 findings, broader browser UAT outside this bounded version/contract suite remains open, and product/GA remains **NO-GO / UNVERIFIED**.
