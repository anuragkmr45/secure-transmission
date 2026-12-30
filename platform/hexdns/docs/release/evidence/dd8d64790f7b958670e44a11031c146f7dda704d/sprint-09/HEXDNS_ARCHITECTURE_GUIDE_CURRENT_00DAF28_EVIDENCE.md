---
title: Architecture guide current-source re-review at 00daf28
status: evidence
scope: Revalidation of the current HexDNS architecture/developer guide against the latest committed BFF and frontend evidence
owner_role: Principal Architect
last_reviewed_sha: 00daf28c2a22d71fd5de64d882ee2e3475189ca2
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/HEXDNS_ARCHITECTURE_GUIDE_CURRENT_A708FFF.md
related_requirements: TRD;NFR;GA
related_adrs: ADR-0024;ADR-0029
---

# Architecture guide current-source re-review

The teaching guide remains
`HEXDNS_ARCHITECTURE_GUIDE_CURRENT_A708FFF.md`; this re-review records the
latest executable evidence without rewriting the historical guide checkpoint.

Evidence:

- The current branch is `codex/hexdns-v1-architecture-maturity` at source
  `00daf28c2a22d71fd5de64d882ee2e3475189ca2`.
- `make frontend-quality-image` and `make frontend-quality-all` passed at the
  immediately preceding source-bound runtime candidate `791a209`, including
  144/144 browser/API/mock contracts, 16/16 PostgreSQL BFF custody checks,
  108/108 BFF/OIDC/TLS checks, zero lint errors, artifact scans, and exact
  cleanup. See
  `FRONTEND_QUALITY_CURRENT_791A209_EVIDENCE.md`.
- `make live-oidc-smoke` passed at the current source `4e8b875` before this
  documentation-only commit. It verified Keycloak 26.7.0 confidential
  authorization-code/PKCE-S256, refresh and step-up behavior, encrypted
  server-side session custody, Manager mTLS, zero browser bearer/storage token
  material, and a short-lived `__Host-hexdns_session` cookie. See
  `BFF_LIVE_KEYCLOAK_CURRENT_SOURCE_4E8B875_EVIDENCE.md`.
- The guide's certificate ownership remains unchanged: SecureCommKit/HexShield
  or the approved site CA owns application/workload HTTPS, DoT, and DoH
  issuance and lifecycle; HexDNS only provides the narrow ACME DNS-01 TXT
  challenge API. HexDNS transport bundles are operator-staged and reloaded by
  the documented SIGHUP boundaries.
- The canonical tracker still has 545 rows and zero Ready tasks. No product
  code, schema, or tracker status changed in this re-review.

Limitations:

- This is not production or GA approval. Broad independent UAT, clean-target
  ARM64 `HDNS-T0398`, production PKI/CA rollover, multi-replica/failover,
  independent observed-state, release provenance, and disaster-recovery
  acceptance remain unverified or partial.
