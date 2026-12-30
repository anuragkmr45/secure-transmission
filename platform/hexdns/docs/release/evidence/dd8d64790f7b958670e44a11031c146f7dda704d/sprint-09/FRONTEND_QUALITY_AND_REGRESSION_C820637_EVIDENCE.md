---
title: HexDNS current frontend quality and stable regression evidence
status: bounded-candidate
scope: Current HEAD c820637 same-daemon Docker quality and regression qualification
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-18
supersedes: []
related_requirements: [TRD-TEST-003, NFR-REL-001]
related_adrs: [ADR-0027]
---

# Current qualification evidence

## Verified test evidence

The authorized current-source Docker run used the repository's pinned quality
workflow:

```text
make frontend-quality-image
make frontend-quality-all
make lab-up
make test-regression
make lab-down
```

`make frontend-quality-image` built the current linux/arm64 Manager fixture
(`sha256:8a3091c8b48584beb32c400dff7066e0d0fa5adafc3bc8cd88946c95a75d684f`)
and frontend quality image
(`sha256:729a11a7018e24b3f82bd63770babe48a137e20b1b228be694022857960f2c9c`).
`make frontend-quality-all` passed the BFF/OIDC server suite 101/101, build,
lint (194 files, zero errors, 16 warnings), artifact/secret scans, and all
144/144 API/mock browser contracts with zero skipped, flaky, or unexpected
tests. Exact project cleanup and source-unchanged checks passed.

Retained frontend evidence:

```text
path=.hexdns-airgap-work/frontend-quality-evidence/t0395-c8206376-60781.json
sha256=6d2a9be3b8603489c5dab0b0e4a6d9b8f9b984c294a6c20aeb854a4cf1130512
source_sha=c820637646cd559af83d3a5549aab33a53f382fb
source_fingerprint=f4c76bdfd10d3691b8107274918e46ad174416766bd4102b2ce7393c9496faca
```

After the lab was started, the complete stable regression passed Manager and
Agent suites, API contracts, PowerDNS/Unbound/dnsdist smoke, workflow smoke,
secure Agent smoke, service-health/restart/idempotency, HA, and durable
workflow-scheduler QA. Scheduler QA passed 61/61 scenarios across 41
migrations. `make lab-down` removed the project containers, networks, and
volumes.

Retained scheduler evidence:

```text
path=.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-c8206376-1784388316-62661.json
sha256=b85ed1c871a9a8bbfd358774ab40ecfc5ae98dadf7352512feeef8ce7851b6c4
```

## Qualification boundary

This is verified same-daemon evidence on the current Docker Desktop host. The
linux/arm64 run uses emulation for the repository's amd64 Unbound fixture. It
does not prove the clean-target import, independently supplied public-egress
denial evidence, broad UAT, production, release, or GA gates required by
`HDNS-T0398`. Those claims remain unverified and the product/release/
production/GA decision remains **NO-GO / UNVERIFIED**.

The frontend result does verify the requested browser security boundary: API
mode uses the same-origin session cookie and does not expose a bearer token or
OAuth token in browser storage. Mock/demo role state remains a non-production
fixture-only path. Keycloak token custody and Manager bearer injection remain
server-side BFF behavior; this run does not claim a live external Keycloak
deployment.

## Certificate ownership reminder

The frontend quality result does not change certificate ownership. HexDNS's
ACME DNS-01 integration manages temporary `_acme-challenge` TXT intent and
verification evidence. Application/workload certificate issuance, renewal,
revocation, and CA rollover remain the approved site trust plane,
SecureCommKit, or HexShield responsibility. Agent node-identity certificates
remain a separate Agent/Manager PKI lifecycle.
