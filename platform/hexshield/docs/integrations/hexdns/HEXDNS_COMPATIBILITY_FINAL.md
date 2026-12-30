# HexDNS Compatibility Final Verification

Status: HISTORICAL_COMPATIBILITY_INPUT
Last updated: 2026-06-18
Current classification date: 2026-07-27

This file is retained as historical HexDNS DNS-01 compatibility input from the original handoff. It is not the current live HexDNS readiness authority and must not be used to claim live HexDNS evidence, Agent DNS-01 publication proof, automated application-record deployment, QA_FULL, or production readiness.

Current HexShield authority:

1. `docs/integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md`
2. `docs/runbooks/LIVE_HEXDNS_QA.md`
3. `evidence/features/CP7G-001.json`
4. `evidence/features/API-001.json`
5. `evidence/features/DOCS-001.json`

Current live HexDNS status remains `BLOCKED_EXTERNAL` until endpoint, scoped credentials, trust material, safe domains, gateway target, and Agent-publication evidence are available and the prepared live QA commands have executed. The current dedicated application-record contract authority is `docs/integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md`.

## Final result

```text
FINAL_COMPATIBILITY_VERDICT: COMPATIBLE WITH ADAPTER
READY_FOR_HEXSHIELD_ADAPTER: true
```

This means HexShield can now implement the HexDNS DNS-01 adapter against the Manager API contract.

## Verified implementation summary

HexDNS added and verified:

| Area | Result |
|---|---|
| Integration point | Manager API only |
| Direct PowerDNS access | Not used and prohibited |
| Direct PostgreSQL or zone-file access | Not used and prohibited |
| DNS-01 routes | Present, check, cleanup, cleanup-stale, capabilities |
| RBAC | Narrow DNS-01 scopes exist |
| Zone scoping | `dns01:zone:<zone-name>` enforced |
| Record restriction | TXT only |
| Name restriction | `_acme-challenge.*` only |
| TTL restriction | 30-300 seconds |
| Idempotency | Required for mutations |
| Audit | Explicit `challenge_fqdn` metadata added |
| Secret safety | Raw TXT values, Authorization headers, and tokens redacted |
| Stale cleanup | Tested to preserve fresh/manual/non-ACME/non-TXT values |
| Production transport | Docs require HTTPS or mTLS; lab HTTP is not production posture |

## HexDNS routes

```text
GET  /api/v1/integrations/acme-dns01/capabilities
POST /api/v1/integrations/acme-dns01/present
POST /api/v1/integrations/acme-dns01/check
POST /api/v1/integrations/acme-dns01/cleanup
POST /api/v1/integrations/acme-dns01/cleanup-stale
```

## Required scopes

```text
dns01:read
dns01:present
dns01:cleanup
dns01:check
dns01:zone:<zone-name>
```

Do not grant HexShield:

```text
records:write
zones:write
dns:apply
*
```

## Evidence supplied by HexDNS verification

Key evidence paths from the verified HexDNS repo:

```text
services/manager-api/internal/api/server.go:434-438
services/manager-api/internal/api/acme_dns01.go
services/manager-api/internal/rbac/rbac.go:14-17
services/manager-api/internal/api/acme_dns01_test.go
services/manager-api/openapi/openapi.yaml:919-993
docs/integrations/HEXSHIELD_ACME_DNS01.md
docs/integrations/HEXSHIELD_ADAPTER_CONTRACT.md
```

Verification commands passed:

```text
make fmt
make test
make lint
make build-manager build-agent
make api-contract-smoke
make secret-scan
git diff --check
make lab-up
make lab-dns-smoke
make lab-down
```

## Release hygiene requirement

Before HexShield consumes the contract in production, the HexDNS team must commit and tag the verified code, OpenAPI, and integration docs.

Suggested minimum contract tag:

```text
hexdns-acme-dns01-v1
```
