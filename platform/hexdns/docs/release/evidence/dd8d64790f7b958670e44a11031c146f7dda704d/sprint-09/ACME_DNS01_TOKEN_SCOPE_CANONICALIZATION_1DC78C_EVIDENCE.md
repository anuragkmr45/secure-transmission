---
title: ACME DNS-01 token-scope canonicalization evidence
status: current-source evidence
source_sha: 1dc78c85f2a3d7dbbfe5e779eae98ed137f33cb5
scope: Manager ACME DNS-01 API-token scope validation and capability projection
---

# ACME DNS-01 token-scope canonicalization

## Result

The Manager now uses one case-insensitive, canonical parser for ACME DNS-01
zone scopes at both capability projection and API-token creation. Valid scopes
are persisted as `dns01:zone:<canonical-zone>.`; malformed and wildcard scopes
remain rejected, and equivalent scope spellings cannot create duplicate grants.
This preserves the existing role and zone authorization checks.

## Evidence

Evidence:

- `services/manager-api/internal/api/acme_dns01.go:403-417` uses the shared
  canonical parser for token-scope validation.
- `services/manager-api/internal/api/acme_dns01.go:733-764` defines the
  case-insensitive prefix check, zone normalization, and capability projection.
- `services/manager-api/internal/api/server.go:2208-2226` recognizes the same
  scope prefix and suppresses canonical duplicates before persistence.
- `services/manager-api/internal/api/acme_dns01_test.go:118-137` verifies
  helper-level canonicalization and duplicate suppression.
- `services/manager-api/internal/api/server_test.go:436-458` verifies the
  authenticated API-token creation route persists one canonical scope.
- Dockerized `make test-manager` and `make fmt-check` passed at source
  `1dc78c85f2a3d7dbbfe5e779eae98ed137f33cb5`.

## Limits

This is a bounded authorization-contract correction. It does not create the
separated SecureCommKit/cert-manager automation lane, issue or rotate workload
certificates, or qualify production PKI, independent UAT, failover, release,
GA, or clean-target `HDNS-T0398`.
