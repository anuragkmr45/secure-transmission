# HexDNS Cloud Name Service Readiness Report

Date: 2026-07-04

Repository: `/Users/anuragkumar/Desktop/airgap_dns`

Product/version observed: HexDNS Airgap, `0.22.0-rc3` in `VERSION` and `services/manager-api/openapi/openapi.yaml:3-5`.

Scope: repository-only readiness review for using this DNS product as the private cloud platform Name Service. This report is evidence-driven; `unknown` means no code, config, docs, or tests proving the capability were found in this repository. It does not mean the upstream DNS engine cannot do it.

Verification note: `make test` passed during this review. The target runs Manager API and Agent Go tests through Docker using `golang:1.22-alpine` (`Makefile:1`, `Makefile:28-34`). The run pulled the Go image and Go modules, so it is useful repository test evidence but not an air-gapped validation proof.

## 1. Executive Verdict

Verdict: **partial**.

HexDNS can become the platform Name Service foundation, but it is not yet production-ready as a full cloud-provider-style DNS service for Apache CloudStack, RKE2, Backstage, Database Fabric, object storage, and GitOps automation without an adapter and several hardening changes.

The strongest fit is as the authoritative internal DNS control plane and DNS data plane. The architecture already follows the right split: Manager UI/API, PostgreSQL control-plane storage, Node Agent, PowerDNS Authoritative, Unbound, and dnsdist (`docs/product/README.md:25-34`). The Manager API exposes REST endpoints for zones, records, workflow, DNS provider plan/apply/export, DNSSEC, secure DNS planning, ACME DNS-01, audit, backup/restore, topology, and operations (`services/manager-api/internal/api/server.go:385-540`). PowerDNS integration exists through a provider abstraction (`services/manager-api/internal/dns/dns.go:16-30`) and a concrete PowerDNS provider (`services/manager-api/internal/dns/powerdns.go:48-80`, `services/manager-api/internal/dns/powerdns.go:86-193`).

The main blocker is not DNS protocol capability. The main blocker is cloud integration safety. General record CRUD is protected by global permissions such as `records:write`, but there is no proven general zone/project/team-scoped RBAC model (`services/manager-api/internal/rbac/rbac.go:8-21`, `services/manager-api/internal/rbac/rbac.go:232-271`). Record metadata is limited to owner metadata today (`services/manager-api/internal/store/postgres.go:792-803`, `services/manager-api/internal/store/postgres.go:889-898`), not the cloud metadata needed for project, team, environment, source system, expiry, lifecycle state, and ownership policy. Direct dynamic update paths such as RFC2136/ExternalDNS are not implemented in the repo; TSIG exists for zone-transfer replication, not as an RFC2136 dynamic-update surface.

The recommended production pattern is **Option 3: build a dns-adapter service**. The adapter should expose platform-safe cloud DNS APIs, enforce zone/project/team RBAC and idempotency, map cloud intent into HexDNS Manager API workflows, and keep PowerDNS, PostgreSQL, and zone files private. This matches existing integration guidance: integrations must use Manager API only and must not call PowerDNS, PostgreSQL, or zone files directly (`deploy/onprem/README.md:181-195`, `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:24-35`).

Biggest blockers:

- No general project/team/environment metadata or lifecycle/expiry model for cloud-created records (`services/manager-api/internal/models/models.go:71-80`, `services/manager-api/internal/store/postgres.go:792-803`).
- No general zone/project/team-scoped RBAC for record APIs; only ACME DNS-01 has narrow zone-scoped token scopes (`services/manager-api/internal/api/acme_dns01.go:418-429`, `services/manager-api/internal/api/acme_dns01.go:657-669`).
- No implemented ExternalDNS provider, RFC2136 dynamic update, Kubernetes, CloudStack, Backstage, CloudCore, Database Fabric, or object endpoint integration found by repository search.
- Production identity is foundation-level only: local auth remains default, LDAP/OIDC/MFA are disabled or future work (`docs/operations/IDENTITY_INTEGRATION.md:5-28`, `docs/release/PRODUCTION_GAP_REGISTER.md:11-12`).
- Restore execution, production HA orchestration, installer execution, WORM audit anchoring, DNSSEC production signing/rollover, and secure DNS live proof are not yet production-proven (`docs/release/KNOWN_LIMITATIONS.md:11-48`, `docs/release/PRODUCTION_GAP_REGISTER.md:9-23`).

Biggest strengths:

- Clean Manager API boundary with REST/OpenAPI, auth, RBAC primitives, audit, workflow, provider plan/apply, backup, ops, and topology endpoints (`services/manager-api/openapi/openapi.yaml:1-20`, `services/manager-api/internal/api/server.go:395-516`).
- Strong ACME DNS-01 automation path with narrow scopes, `_acme-challenge` restriction, TTL bounds, idempotency key requirement, provider sync, stale cleanup, and redacted audit (`services/manager-api/internal/api/acme_dns01.go:87-104`, `services/manager-api/internal/api/acme_dns01.go:107-198`, `services/manager-api/internal/api/acme_dns01.go:306-368`, `services/manager-api/internal/api/acme_dns01.go:560-595`).
- Append-only audit table and audit integrity/export/anchor API foundations (`services/manager-api/migrations/001_control_plane_foundation.sql:185-219`, `services/manager-api/openapi/openapi.yaml:228-258`).
- PostgreSQL data model already supports multiple zones, record sets, record values, TTLs, and common internal DNS record types (`services/manager-api/migrations/001_control_plane_foundation.sql:80-140`).
- Air-gap direction is explicit, with offline bundle, image/package mirror foundations, local observability assets, and no SaaS telemetry requirement (`scripts/airgap/README.md:1-32`, `scripts/airgap/README.md:53`).

## 2. Architecture Summary

### Repository And Architecture Discovery

| Area | Finding | Evidence | Readiness impact |
|---|---|---|---|
| Programming languages, frameworks, dependencies | Manager API is Go 1.22 with `pgx` and `x/crypto`; Agent is Go 1.22; console is React 19, TanStack Router/Start/Query, Vite, Tailwind, Radix, Playwright, zod, lucide. | `services/manager-api/go.mod:1-8`, `services/agent/go.mod:1-3`, `hexdns-console/package.json:1-103` | Good fit for an internal platform service; dependency mirroring is required for air-gap builds. |
| Main services/processes/binaries | Manager API, Agent, Admin Console, PostgreSQL Manager DB, PowerDNS Authoritative, PowerDNS PostgreSQL DB, Unbound, dnsdist. | Architecture in `docs/product/README.md:25-34`; lab services in `deploy/lab/docker-compose.yml:1-96` and Manager API in `deploy/lab/docker-compose.yml:273-327`. | Clear control-plane/data-plane split. |
| Data storage backend | PostgreSQL for Manager control plane; PowerDNS uses its own PostgreSQL backend in lab/compose. | Manager store opens PostgreSQL with pgx at `services/manager-api/internal/store/postgres.go:25-40`; lab has `manager-db` and `pdns-db` in `deploy/lab/docker-compose.yml:1-40`. | Suitable for HA with external PostgreSQL design, but production HA proof remains partial. |
| Zone storage model | `zones` table has unique lower-case FQDN, kind `primary/secondary/stub/reverse`, status, default TTL, SOA fields, DNSSEC flag, owner team. | `services/manager-api/migrations/001_control_plane_foundation.sql:80-107`; model in `services/manager-api/internal/models/models.go:56-69`. | Supports multiple authoritative/reverse zones and owner metadata at zone level. |
| Record storage model | `record_sets` keyed by `(zone_id, name, record_type)` with TTL/status; `record_values` contains content, priority/weight/port, disabled flag, and JSON metadata. | `services/manager-api/migrations/001_control_plane_foundation.sql:109-147`. | Good DNS data model foundation, but cloud lifecycle metadata is missing. |
| API surface: REST | REST API exists and is documented in OpenAPI. Routes include auth, zones, records, workflows, provider plan/apply/export, ACME DNS-01, DNSSEC, secure DNS, backup/restore, ops, topology, and deployments. | `services/manager-api/openapi/openapi.yaml:1-20`, `services/manager-api/internal/api/server.go:395-540`. | Manager API should be the integration boundary. |
| API surface: gRPC | No `.proto` files or gRPC service definitions were found in repository scan. | No gRPC evidence found under repo file list; API contract is OpenAPI REST. | REST JSON should be used for v1 adapter. |
| API surface: CLI | Binaries/scripts exist for Manager/Agent and operational smoke/installer tasks; no user-facing cloud DNS CLI implementation was found. | Make targets run Go binaries and scripts (`Makefile:44-57`, `Makefile:68-180`). | CLI is not an integration boundary today. |
| API surface: UI | React console exists with Playwright suites and API/mutation/no-secret tests. | `hexdns-console/package.json:7-25`. Known UI limitations in `docs/release/KNOWN_LIMITATIONS.md:5-9`. | Useful for operators, not enough for cloud automation. |
| API surface: internal libraries | Provider interface and PowerDNS provider library exist. | `services/manager-api/internal/dns/dns.go:16-30`, `services/manager-api/internal/dns/powerdns.go:86-193`. | Useful for Manager internal execution only. Do not expose provider internals to platform services. |
| API surface: database-only/manual operations | PostgreSQL schema makes manual DB mutation technically possible, but docs explicitly forbid direct PostgreSQL/PowerDNS/zone-file integration. | `deploy/onprem/README.md:181-195`, `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:16-35`. | Direct DB/manual operations must be treated as break-glass only, not cloud integration. |
| Authentication model | Local username/password using bcrypt; bearer sessions; API tokens; node/enrollment credentials; token hashes are stored. | `services/manager-api/internal/auth/auth.go:15-27`, `services/manager-api/internal/auth/auth.go:66-135`; API token table in `services/manager-api/migrations/002_auth_rbac_audit.sql:14-36`. | Adequate foundation; enterprise identity is incomplete for production. |
| Authorization/RBAC model | Global roles and permissions; scopes can restrict API tokens to listed permissions; no general per-zone/project/team record authorization model. | Permissions in `services/manager-api/internal/rbac/rbac.go:8-86`, default roles in `services/manager-api/internal/rbac/rbac.go:102-213`, scope behavior in `services/manager-api/internal/rbac/rbac.go:232-271`. | Needs adapter-side and/or Manager-side scoped authorization before platform self-service. |
| Service account/API token model | API tokens have hash, prefix, owner user, scopes, expiry/revocation/last-used metadata. Raw token returned once. | Store model in `services/manager-api/internal/store/store.go:395-425`; OpenAPI token lifecycle in `services/manager-api/openapi/openapi.yaml:87-152`; tests in `services/manager-api/internal/api/security_test.go:84-131`. | Good basis for service accounts. Need service-account identity separate from human owner for platform integration. |
| Audit logging model | Append-only audit table, idempotency key field, before/after JSON, actor/source metadata; integrity/export/anchor APIs. | `services/manager-api/migrations/001_control_plane_foundation.sql:185-219`, `services/manager-api/migrations/002_auth_rbac_audit.sql:59-68`, `services/manager-api/openapi/openapi.yaml:228-258`. | Strong foundation; WORM/offline external anchoring is still missing. |
| Config format/loading | Environment-variable configuration loaded in Go. Defaults keep direct DNS apply, workflow execution, restore, DNSSEC, secure DNS, LDAP, OIDC, MFA disabled. | `services/manager-api/internal/config/config.go:12-122`, `services/manager-api/internal/config/config.go:124-220`. | Good for containers/VMs; production config management and secret custody need hardening. |
| Deployment model | Docker Compose lab and four-VM on-prem templates exist. No Helm chart, Kubernetes manifests, or systemd units were found in repo scan. | Lab compose in `deploy/lab/docker-compose.yml:1-338`; four-VM README in `deploy/onprem/README.md:1-18`; limitations in `deploy/onprem/README.md:6-8`. | Bare metal/VM/container path exists; Kubernetes-native deployment is not present. |
| High availability model | HA lab profiles, topology/TSIG/replication planning, and smoke targets exist, but production orchestration is intentionally not implemented. | HA profile services in `deploy/lab/docker-compose.yml:98-254`; `docs/release/KNOWN_LIMITATIONS.md:19-23`; `docs/release/PRODUCTION_GAP_REGISTER.md:15`. | Partial HA readiness. Needs failover and deployment execution proof. |
| Backup and restore model | Backup archives/manifests/checksum/encryption exist; restore planning exists; restore execution is disabled by default and enabled mode is non-destructive rehearsal-only. | Backup code in `services/manager-api/internal/api/backup.go`; restore plan/rehearsal code in `services/manager-api/internal/backup/backup.go`; restore API in `services/manager-api/internal/api/backup.go`. | Backup partial, restore not production operational. |
| Upgrade/migration model | SQL migrations exist; offline installer/upgrade scripts are dry-run foundations. | Migrations under `services/manager-api/migrations/`; offline scripts in `scripts/airgap/README.md:5-15`; installer limitations in `docs/release/KNOWN_LIMITATIONS.md:44-48`. | Schema migrations are present; production upgrade execution is not proven. |
| Test coverage and structure | Go unit/API tests, provider tests, validation/security/audit tests, backup tests, topology/TSIG tests, and Playwright scripts exist. `make test` runs Manager API and Agent tests via Docker. | `Makefile:28-34`; ACME tests in `services/manager-api/internal/api/acme_dns01_test.go:27-260`; security tests in `services/manager-api/internal/api/security_test.go:21-220`; provider tests in `services/manager-api/internal/dns/powerdns_test.go:16-220`. | Good unit/API base, but missing full cloud integration and air-gapped install/upgrade proof. |
| Current documentation quality | Strong product, operations, release-gap, integration, air-gap, and topology docs exist; docs honestly mark limitations. | `docs/release/KNOWN_LIMITATIONS.md:1-53`, `docs/release/PRODUCTION_GAP_REGISTER.md:1-23`, `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:1-35`. | Documentation is useful and candid, but some areas remain future/planning. |
| Security-sensitive areas | Auth/token lifecycle, PowerDNS API key, direct apply flags, ACME DNS-01 TXT handling, audit integrity, backup encryption/key custody, TSIG secrets, restore, topology apply. | Direct apply defaults in `services/manager-api/internal/config/config.go:135-145`; PowerDNS API key validation in `services/manager-api/internal/dns/powerdns.go:48-80`; ACME redaction in `services/manager-api/internal/api/acme_dns01.go:560-595`; backup custody docs in `docs/operations/BACKUP_ENCRYPTION.md:24-36`. | These need threat-model review before production cloud automation. |

## 3. Capability Matrix

| # | Capability | Supported now | Evidence | Risk | Recommended action | Complexity |
|---:|---|---|---|---|---|---|
| 1 | Authoritative internal DNS zones | yes | PowerDNS Authoritative architecture in `docs/product/README.md:25-34`; zone provider create/list in `services/manager-api/internal/dns/powerdns.go:86-153`; zone table in `services/manager-api/migrations/001_control_plane_foundation.sql:80-99`. | low | Use HexDNS as authoritative internal DNS control plane. | small |
| 2 | Multiple internal zones | yes | `zones.name` is unique, not singleton (`services/manager-api/migrations/001_control_plane_foundation.sql:80-103`); REST list/create zones in `services/manager-api/internal/api/server.go:446-450`. | low | Define zone catalog and ownership model for cloud zones. | small |
| 3 | Wildcard records | partial | Record-label validation allows `*` (`services/manager-api/internal/validation/validation.go:29-32`, `services/manager-api/internal/validation/validation.go:61-99`); workflow risk handling exists in `services/manager-api/internal/workflow/workflow.go`. No cloud wildcard governance found. | medium | Permit wildcard only through adapter policy and audit, with restricted zones. | medium |
| 4 | A records | yes | Model constants include A (`services/manager-api/internal/models/models.go:3-16`); schema allows A (`services/manager-api/migrations/001_control_plane_foundation.sql:109-114`); validation supports IPv4 (`services/manager-api/internal/validation/validation.go:147-156`). | low | Expose through adapter with ownership metadata. | small |
| 5 | AAAA records | yes | Model/schema/validation support AAAA (`services/manager-api/internal/models/models.go:6-8`, `services/manager-api/migrations/001_control_plane_foundation.sql:113`, `services/manager-api/internal/validation/validation.go:153-158`). | low | Expose through adapter. | small |
| 6 | CNAME records | yes | Model/schema support CNAME; validation and conflict helper exist (`services/manager-api/internal/validation/validation.go:158-160`, `services/manager-api/internal/validation/validation.go:179-190`); store enforces CNAME conflicts (`services/manager-api/internal/store/postgres.go:780-783`, `services/manager-api/internal/store/postgres.go:1586-1608`). | low | Expose through adapter with conflict messages. | small |
| 7 | TXT records | yes | Model/schema/validation support TXT (`services/manager-api/internal/models/models.go:9`, `services/manager-api/migrations/001_control_plane_foundation.sql:113`, `services/manager-api/internal/validation/validation.go:161-165`); PowerDNS TXT quoting test in `services/manager-api/internal/dns/powerdns_test.go:135-178`. | low | Expose through adapter; reserve ACME TXT restrictions. | small |
| 8 | SRV records | yes | Model/schema/validation support SRV (`services/manager-api/internal/models/models.go:11`, `services/manager-api/migrations/001_control_plane_foundation.sql:113`, `services/manager-api/internal/validation/validation.go:168-169`, `services/manager-api/internal/validation/validation.go:231-253`). | low | Expose through adapter for service discovery where needed. | small |
| 9 | MX records | yes | Model/schema/validation support MX (`services/manager-api/internal/models/models.go:10`, `services/manager-api/migrations/001_control_plane_foundation.sql:113`, `services/manager-api/internal/validation/validation.go:166-168`, `services/manager-api/internal/validation/validation.go:218-229`). | low | Expose only to approved mail/infra zones. | small |
| 10 | PTR/reverse DNS records | yes | Model supports PTR and reverse zone type (`services/manager-api/internal/models/models.go:12`, `services/manager-api/internal/models/models.go:18-25`); schema allows `reverse` zone and PTR records (`services/manager-api/migrations/001_control_plane_foundation.sql:83`, `services/manager-api/migrations/001_control_plane_foundation.sql:113`). | medium | Add adapter logic for reverse-zone mapping from IP pools. | medium |
| 11 | TTL control per record | yes | Record create/patch has TTL (`services/manager-api/internal/models/models.go:108-123`); schema stores TTL (`services/manager-api/migrations/001_control_plane_foundation.sql:113-115`); validation has range (`services/manager-api/internal/validation/validation.go:133-145`). | low | Define cloud TTL policy by environment and endpoint class. | small |
| 12 | Bulk import/export | partial | Provider zone export exists (`services/manager-api/internal/dns/powerdns.go:193-227`; route `services/manager-api/internal/api/server.go:495`); no bulk Manager-state import/export API found. | medium | Add adapter bulk import/export with dry-run and validation. | medium |
| 13 | Zone delegation | partial | NS record and secondary zone types exist (`services/manager-api/internal/models/models.go:14`, `services/manager-api/internal/models/models.go:21-24`); no dedicated delegation workflow or child-zone policy found. | medium | Add delegation workflow, NS/glue validation, and approval policy. | medium |
| 14 | Split-horizon/private views | unknown | No view/split-horizon model found in `zones`, `record_sets`, provider interface, or API routes. | high | Decide whether views are required; if yes, model views in adapter and/or HexDNS. | large |
| 15 | DNSSEC support | partial | DNSSEC routes exist (`services/manager-api/internal/api/server.go:451-456`); provider status/enable/disable exists (`services/manager-api/internal/dns/powerdns.go:230-360`); disabled by default and production signing/rollover gap documented (`docs/release/PRODUCTION_GAP_REGISTER.md:13`). | medium | Do not claim production DNSSEC until signing, custody, rollover, trust-anchor drills pass. | large |
| 16 | API-based create/update/delete records | partial | REST CRUD routes exist (`services/manager-api/internal/api/server.go:468-472`); store CRUD exists (`services/manager-api/internal/store/postgres.go:770-919`); provider execution is separated/gated (`services/manager-api/internal/config/config.go:135-145`). | medium | Use adapter to call workflows or Manager APIs; prove desired-state to provider sync. | medium |
| 17 | API idempotency | partial | Mutating OpenAPI routes require idempotency keys in many places (`services/manager-api/openapi/openapi.yaml:719-773`); audit table stores `idempotency_key` (`services/manager-api/migrations/001_control_plane_foundation.sql:185-205`); full replay cache is a documented gap (`docs/release/PRODUCTION_GAP_REGISTER.md:18`). | medium | Implement adapter replay cache and later Manager-wide response cache. | medium |
| 18 | API dry-run/validation mode | partial | DNS provider supports `ApplyOptions.DryRun` (`services/manager-api/internal/dns/dns.go:32-36`); PowerDNS dry-runs return planned results (`services/manager-api/internal/dns/powerdns.go:86-91`, `services/manager-api/internal/dns/powerdns.go:155-161`); workflow planning validates changes (`services/manager-api/internal/workflow/workflow.go:58-74`). | low | Expose adapter dry-run for every endpoint. | small |
| 19 | Record ownership metadata | partial | Record model has `Owner` (`services/manager-api/internal/models/models.go:71-80`); store writes owner into JSON metadata (`services/manager-api/internal/store/postgres.go:792-803`). | medium | Expand metadata schema for cloud owner identity and ownership policy. | medium |
| 20 | Project/team/environment metadata | no | Only zone `owner_team` and record owner metadata found (`services/manager-api/migrations/001_control_plane_foundation.sql:93-103`, `services/manager-api/internal/store/postgres.go:792-803`). | high | Add metadata fields/tables for project, team, environment, source, lifecycle. | medium |
| 21 | Record expiry/cleanup for temporary environments | partial | ACME DNS-01 stale cleanup exists only for automation-owned challenge TXT (`services/manager-api/internal/api/acme_dns01.go:306-368`); no generic expiry field in record schema. | high | Add `expires_at`, cleanup controller, and adapter policies for preview/dev records. | medium |
| 22 | RBAC per zone | partial | General RBAC is global; ACME DNS-01 enforces `dns01:zone:<zone>` for API tokens (`services/manager-api/internal/api/acme_dns01.go:418-429`, `services/manager-api/internal/api/acme_dns01.go:657-669`). | high | Implement zone-scoped authorization for general record APIs in adapter and eventually Manager. | large |
| 23 | RBAC per project/team | no | No project/team RBAC model found beyond `owner_team`; roles are global (`services/manager-api/internal/rbac/rbac.go:94-213`). | high | Add project/team policy integration with Keycloak/LDAP groups. | large |
| 24 | Service-account access | partial | API token lifecycle exists (`services/manager-api/openapi/openapi.yaml:87-152`); tokens have scopes/expiry (`services/manager-api/migrations/002_auth_rbac_audit.sql:14-32`). No first-class service-account object found. | medium | Treat adapter clients as service accounts; add explicit service account identity model. | medium |
| 25 | Secure dynamic updates or API equivalent | partial | Manager API CRUD/workflow/provider apply can serve as API equivalent; direct apply disabled by default (`services/manager-api/internal/config/config.go:135-145`). | medium | Use adapter plus Manager workflows instead of DNS protocol dynamic updates. | medium |
| 26 | RFC2136 support | no | No RFC2136/nsupdate implementation found; TSIG docs/code are for transfer/replication, not dynamic update. | high | Do not expose RFC2136 for production unless deliberately implemented and policy-guarded. | large |
| 27 | TSIG support, if applicable | partial | Topology permissions include TSIG (`services/manager-api/internal/rbac/rbac.go:53-58`); migrations include TSIG replication support; release docs say AXFR TSIG smokes exist (`docs/release/KNOWN_LIMITATIONS.md:19-23`). | medium | Use TSIG only for AXFR/IXFR replication until dynamic update support is explicitly added. | medium |
| 28 | ExternalDNS compatibility | no | No ExternalDNS provider/webhook implementation found; only product/future docs mention Kubernetes/external-dns style integration. | high | Build ExternalDNS webhook/provider against dns-adapter if needed. | medium |
| 29 | Kubernetes Ingress DNS integration | no | No Kubernetes controller/ExternalDNS implementation found; only generic docs and DNS query exposure for Kubernetes nodes (`deploy/onprem/README.md:38`). | high | Integrate RKE2 through dns-adapter or ExternalDNS webhook. | medium |
| 30 | Kubernetes Service DNS integration | no | No Kubernetes Service watcher/controller or headless/service DNS bridge found. | high | Prefer Ingress/Gateway DNS first; add Service integration only for explicit LoadBalancer/private service patterns. | medium |
| 31 | Backstage/service-catalog integration path | no | No Backstage plugin/provider integration found in repository search. | medium | Use dns-adapter APIs from Backstage scaffolder/actions and catalog annotations. | medium |
| 32 | CloudStack VM DNS record integration path | no | No CloudStack integration found in repository search. | high | Add CloudStack event/provisioning hook through CloudCore/dns-adapter. | medium |
| 33 | Database endpoint DNS support | no | Generic DNS records can model endpoints, but no Database Fabric integration, lifecycle, or metadata found. | high | Add adapter endpoint type `/v1/endpoints/databases`. | medium |
| 34 | Object-storage endpoint DNS support | no | Generic DNS records can model RGW/object endpoints, but no object storage integration path found. | medium | Add adapter endpoint type `/v1/endpoints/objects` and naming policy. | medium |
| 35 | TLS certificate DNS challenge support | partial/yes | ACME DNS-01 endpoints/capabilities exist (`services/manager-api/internal/api/server.go:463-467`, `services/manager-api/internal/api/acme_dns01.go:87-104`); docs cover SecureCommKit/cert-manager webhook (`docs/integrations/SECURECOMMKIT_ACME_DNS01.md:9-15`, `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:186-231`). | low | Use current ACME DNS-01 path with HTTPS/mTLS and zone-scoped tokens. | small |
| 36 | Audit logs for all DNS changes | partial | Store CRUD appends audit events and audit table is append-only (`services/manager-api/migrations/001_control_plane_foundation.sql:185-219`, `services/manager-api/internal/store/postgres.go:1060`); ACME DNS-01 audit is explicit (`services/manager-api/internal/api/acme_dns01.go:560-595`). Need prove all provider/apply paths are covered. | medium | Add adapter audit event schema and tests for every cloud DNS action. | medium |
| 37 | High availability deployment | partial | Lab HA profiles and topology routes exist; four-VM templates are not a full HA implementation (`deploy/onprem/README.md:6-8`, `deploy/lab/docker-compose.yml:98-254`). | high | Prove production HA: multi-node Manager, DB HA, PowerDNS replication, dnsdist failover. | large |
| 38 | Backup/restore of all DNS data | partial | Backup archive/manifest exists (`services/manager-api/internal/api/backup.go`); provider zone export exists (`services/manager-api/internal/dns/powerdns.go`); restore execution is rehearsal-only (`services/manager-api/internal/backup/backup.go`). | high | Implement and drill full restore for Manager DB and PowerDNS DB. | large |
| 39 | Air-gapped install | partial | Offline bundle scripts exist and must not assume public registries/repos (`scripts/airgap/README.md:1-15`, `scripts/airgap/README.md:53`); installer is dry-run first (`docs/release/KNOWN_LIMITATIONS.md:44-48`). | high | Complete signed offline installer and image/package mirror workflow. | large |
| 40 | Air-gapped upgrade | partial | Offline upgrade/rollback scripts exist as foundations (`scripts/airgap/README.md:11-15`, `scripts/airgap/README.md:34-49`); production upgrade execution not proven. | high | Add offline upgrade execution, rollback, acceptance, and migration rehearsals. | large |
| 41 | Offline dependency management | partial | Bundle script builds with Docker Go image and copies placeholders/assets (`scripts/airgap/create-offline-bundle.sh:4-37`, `scripts/airgap/create-offline-bundle.sh:120-128`, `scripts/airgap/create-offline-bundle.sh:213-217`); package/image mirroring remains future (`scripts/airgap/README.md:28`). | high | Mirror Go modules, npm packages, images, OS packages, SBOM, signatures in Harbor/artifact repo. | large |
| 42 | Monitoring metrics | partial/yes | `/metrics` route exists (`services/manager-api/internal/api/server.go:388-393`); observability docs list Manager/Agent metrics and Prometheus assets (`docs/operations/OBSERVABILITY.md:1-13`). | medium | Wire to Prometheus/Grafana in private cloud with retention policy. | small |
| 43 | Health endpoints | yes | `/healthz` and `/readyz` routes (`services/manager-api/internal/api/server.go:385-386`); OpenAPI documents them (`services/manager-api/openapi/openapi.yaml:28-40`). | low | Use in LB and Kubernetes/VM health checks. | small |
| 44 | Alerting integration | partial | Alert endpoints/routes exist (`services/manager-api/internal/api/server.go:512-516`); release notes say retention/Alertmanager operation is deployment responsibility (`docs/release/KNOWN_LIMITATIONS.md:38-42`). | medium | Install local Alertmanager/Loki/OpenSearch/Wazuh routing; add runbooks. | medium |
| 45 | Disaster recovery readiness | partial | Backup/restore planning exists, `lab-dr-drill` exists, and enabled restore is non-destructive archive/artifact rehearsal-only (`services/manager-api/internal/api/backup.go`). | high | Prove full DR restore and DNS failover in air-gapped environment. | large |

## 4. Integration Recommendation

Production private-cloud integration should use HexDNS as the DNS authority and data-plane system, but platform services should not call HexDNS internals. The recommended integration boundary is:

`Backstage / CloudCore / RKE2 / Argo CD / CloudStack / Database Fabric / object storage / certificate automation -> dns-adapter -> HexDNS Manager API -> HexDNS provider boundary -> PowerDNS`

Direct PowerDNS API, PostgreSQL, and zone-file integration should be explicitly rejected for platform automation. This is already the stated rule in on-prem docs and SecureCommKit integration docs (`deploy/onprem/README.md:181-195`, `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:16-35`).

### Private Cloud Component Integration

| Component | Recommended integration | Notes |
|---|---|---|
| Backstage developer portal | Backstage scaffolder actions and catalog processors call dns-adapter, not HexDNS directly. | Backstage should request/reserve names, create app endpoints, show ownership/audit status, and never receive broad DNS admin tokens. |
| CloudCore platform API | CloudCore owns platform intent and calls dns-adapter for DNS. | CloudCore should pass project/team/environment/source identity and an idempotency key for every lifecycle action. |
| Kubernetes/RKE2 | Start with wildcard app zones for bootstrap; then use dns-adapter webhook/controller for Ingress/Gateway and selected Service LoadBalancer endpoints. | Avoid giving cluster controllers direct HexDNS `records:write`. |
| Argo CD | Argo CD applies app manifests; DNS automation should be event-driven through CloudCore/dns-adapter, not embedded broad DNS secrets in Git. | Git can carry desired app endpoint intent, not raw HexDNS tokens. |
| CloudStack VM provisioning | CloudStack events or CloudCore provisioning flows call dns-adapter for VM A/AAAA/PTR/CNAME lifecycle. | Include VM ID, project, network, environment, and expiry/lifecycle. |
| Database Fabric | Database operators/controllers call dns-adapter to create stable CNAME/A/SRV endpoints. | Use endpoint-specific naming and avoid exposing database host internals where a service alias is safer. |
| Object storage | RGW/object platform calls dns-adapter for gateway, bucket, and tenant endpoints. | Prefer wildcard bucket endpoints only in constrained object zones. |
| SecureCommKit/certificate automation | Use existing ACME DNS-01 Manager API path or call it through dns-adapter as a policy facade. | This is the strongest current automation capability due to narrow zone scopes and redacted audit. |
| OpenBao/cert-manager | Use cert-manager DNS01 webhook against HexDNS DNS-01 APIs only if existing certificate systems cannot provide required automation. | OpenBao should only store adapter/HexDNS service credentials if existing internal secrets systems are insufficient. |
| Monitoring/observability | Scrape Manager/Agent metrics locally, import provided dashboards/alerts, and route alerts through local Alertmanager/Wazuh/Grafana stack. | No SaaS dependency. |
| Audit/compliance | Adapter emits cloud audit events and calls HexDNS audited APIs; HexDNS audit export/anchor feeds compliance storage. | Add WORM/offline signed anchor before regulated production use. |

### Option Evaluation

| Option | Feasibility | Required changes | Security risks | Operational risks | Recommended use case | Production suitability |
|---|---|---|---|---|---|---|
| Option 1: wildcard DNS records only at first | High for bootstrap. HexDNS can create wildcard records because record labels allow `*` (`services/manager-api/internal/validation/validation.go:29-32`). | Create constrained wildcard records such as `*.dev.apps.example.internal.` or `*.preview.apps.example.internal.` through Manager workflow. Add policy docs and monitoring. | Wildcard misuse can mask typos, allow hostname squatting, and broaden certificate issuance blast radius. | Stale apps can continue resolving; debugging ownership is hard. | MVP app ingress, dev/preview environments, initial RKE2 ingress routing. | Suitable only as a constrained bootstrap/MVP pattern, not as the long-term production model. |
| Option 2: ExternalDNS/RFC2136/TSIG | Low for direct use. No ExternalDNS provider or RFC2136 dynamic update implementation found; TSIG is for AXFR/IXFR replication, not dynamic updates. | Build ExternalDNS webhook/provider if needed; implement RFC2136 only if deliberately required. Do not reuse transfer TSIG as a dynamic-update security model. | Direct dynamic updates can bypass HexDNS workflow, audit, zone ownership, and lifecycle metadata. | Controller retries can cause drift without robust idempotency/reconciliation. | Cert-manager DNS01 webhook is acceptable through the narrow ACME API. ExternalDNS only through adapter. | Not directly production-suitable today. |
| Option 3: dns-adapter service | High and recommended. It aligns with existing Manager API integration rules and keeps product internals private. | Add adapter service, metadata model, idempotency replay cache, zone/project/team RBAC, lifecycle cleanup, conflict detection, audit schema, and integrations. | Adapter becomes a privileged boundary and must be hardened, monitored, and tested. | Adapter/HexDNS workflow mismatch can create stuck pending states if not reconciled. | Production cloud DNS automation for Backstage, CloudCore, RKE2, CloudStack, DB/object endpoints, and certificates. | Suitable for production after required hardening and tests. |

## 5. Proposed dns-adapter Design

### API Style

Use REST JSON v1 for the first production adapter. HexDNS already has OpenAPI/REST; REST integrates cleanly with Backstage scaffolder actions, CloudCore, CloudStack hooks, RKE2 webhooks/controllers, and air-gapped API gateways. gRPC can be added later for high-throughput internal callers, but it should not be required for v1.

Base path: `/v1`

Required headers for mutating requests:

- `Authorization: Bearer <Keycloak/OIDC workload token or internal service token>`
- `Idempotency-Key: <stable unique operation key>`
- `X-Request-ID: <trace/correlation id>`

Core endpoints:

- `POST /v1/records`
- `PUT /v1/records/{id}`
- `DELETE /v1/records/{id}`
- `GET /v1/records`
- `POST /v1/records:validate`
- `POST /v1/hostnames:reserve`
- `POST /v1/hostnames:release`
- `POST /v1/wildcards`
- `POST /v1/endpoints/apps`
- `POST /v1/endpoints/vms`
- `POST /v1/endpoints/databases`
- `POST /v1/endpoints/objects`
- `POST /v1/changes:dry-run`
- `POST /v1/changes/{id}:rollback`
- `GET /v1/audit`

### Example: Create DNS Record

```http
POST /v1/records
Authorization: Bearer <redacted>
Idempotency-Key: cloudcore-vm-12345-dns-create-v1
Content-Type: application/json
```

```json
{
  "zone": "compute.example.internal.",
  "name": "vm-042.payments.compute",
  "type": "A",
  "values": ["10.40.12.55"],
  "ttl": 300,
  "owner": {
    "project": "payments",
    "team": "payments-platform",
    "environment": "prod",
    "user": "cloudcore"
  },
  "source": {
    "system": "cloudstack",
    "resourceType": "vm",
    "resourceId": "vm-12345"
  },
  "lifecycle": {
    "state": "active",
    "expiresAt": null
  },
  "dryRun": false
}
```

```json
{
  "id": "dnsrec_01JZ1K9KQ0C0Z7Q9T6NW8R2A9K",
  "status": "applied",
  "zone": "compute.example.internal.",
  "fqdn": "vm-042.payments.compute.example.internal.",
  "type": "A",
  "values": ["10.40.12.55"],
  "ttl": 300,
  "changeId": "chg_01JZ1K9M7S2Q6JZ8ZV9H27",
  "hexDNS": {
    "zoneId": "hexdns-zone-id",
    "recordId": "hexdns-record-id",
    "workflowId": "hexdns-change-request-id"
  },
  "auditId": "aud_01JZ1K9N7E4YQ9",
  "idempotentReplay": false
}
```

### Example: Validate Record

```json
{
  "zone": "apps.example.internal.",
  "name": "api.prod.apps",
  "type": "CNAME",
  "values": ["ingress.prod.apps.example.internal."],
  "ttl": 300,
  "owner": {
    "project": "payments",
    "team": "payments-platform",
    "environment": "prod"
  }
}
```

```json
{
  "valid": true,
  "normalized": {
    "fqdn": "api.prod.apps.example.internal.",
    "type": "CNAME",
    "ttl": 300
  },
  "warnings": [],
  "conflicts": []
}
```

### Example: Reserve Hostname

```json
{
  "hostname": "api.prod.apps.example.internal.",
  "owner": {
    "project": "payments",
    "team": "payments-platform",
    "environment": "prod"
  },
  "source": {
    "system": "backstage",
    "resourceType": "component",
    "resourceId": "component:payments/api"
  },
  "ttlSeconds": 3600
}
```

```json
{
  "reservationId": "res_01JZ1KAX3M7YWNCYWR5A4P",
  "hostname": "api.prod.apps.example.internal.",
  "status": "reserved",
  "expiresAt": "2026-07-04T18:00:00Z"
}
```

### Example: Create App Endpoint

```json
{
  "app": "checkout",
  "environment": "prod",
  "project": "payments",
  "team": "payments-platform",
  "zone": "apps.example.internal.",
  "target": {
    "kind": "cname",
    "value": "ingress.prod.apps.example.internal."
  },
  "ttl": 300
}
```

Response:

```json
{
  "endpointId": "appep_01JZ1KBJHGC1TAD61ZP1F2",
  "fqdn": "checkout.prod.apps.example.internal.",
  "record": {
    "type": "CNAME",
    "values": ["ingress.prod.apps.example.internal."],
    "ttl": 300
  },
  "status": "applied"
}
```

### Auth Model

- Human callers authenticate through Keycloak/OIDC where available.
- Platform services use service accounts mapped to project/team/environment policies.
- The adapter holds narrowly scoped HexDNS Manager API tokens in the internal secret system. It never passes HexDNS tokens to Backstage, clusters, CloudStack, or app teams.
- Production transport is HTTPS or mTLS. Plain HTTP is only for isolated developer/lab use, consistent with ACME DNS-01 production guidance (`docs/integrations/SECURECOMMKIT_ACME_DNS01.md:210-231`).

### RBAC Model

Policies should evaluate:

- Caller identity and service account.
- Project/team/environment claims.
- Zone ownership and allowed suffixes.
- Record type and endpoint kind.
- Environment risk: dev/preview can auto-apply; prod requires workflow/approval.
- Protected names such as `ns`, `soa`, `ldap`, `idp`, `vault`, `registry`, `argocd`, `api`, `cloudstack`, `ceph`, `backup`, and `monitoring`.

The adapter must not rely only on current HexDNS global `records:write`. It should enforce zone/project/team authorization before calling HexDNS and should map high-risk requests to HexDNS change-request workflows.

### Idempotency Rules

- Every mutating request requires `Idempotency-Key`.
- Cache key: `(tenant/platform, actor/service-account, method, path, idempotency-key)`.
- Cache body hash and normalized intent.
- Same key + same intent returns the original response with `idempotentReplay=true`.
- Same key + different intent returns `409 IDEMPOTENCY_CONFLICT`.
- Retention: at least 72 hours for cloud lifecycle operations; longer for prod change operations.
- Adapter must persist replay state in PostgreSQL, not only memory.

### Conflict Detection

The adapter checks conflicts before calling HexDNS:

- CNAME exclusivity, matching Manager validation (`services/manager-api/internal/validation/validation.go:179-190`).
- Duplicate record values.
- Hostname reservation conflicts.
- Protected hostname and protected zone conflicts.
- Wildcard overlap with explicit records.
- Reverse PTR collision for IP addresses.
- Ownership conflict: existing record owned by another project/team/source.
- Lifecycle conflict: attempt to mutate a record managed by a different system.

### Zone Ownership Model

Minimum zones:

- `apps.example.internal.` owned by platform application routing.
- `api.example.internal.` owned by platform APIs.
- `compute.example.internal.` owned by CloudStack/CloudCore.
- `db.example.internal.` owned by Database Fabric.
- `object.example.internal.` owned by object storage.
- `infra.example.internal.` owned by infrastructure platform team.
- `ops.example.internal.` owned by operations/observability.
- Reverse zones owned by network/IPAM/platform.

Each zone has allowed teams/projects, allowed record types, wildcard policy, TTL policy, and approval policy.

### Naming Conventions

The adapter should normalize names to lower-case FQDNs with trailing dots before calling HexDNS, matching HexDNS validation/storage (`services/manager-api/internal/validation/validation.go:35-59`, `services/manager-api/migrations/001_control_plane_foundation.sql:97-99`).

Do not use repo seed `corp.internal` as the platform-wide naming example. Use `example.internal` in neutral docs and replace with the real internal root at deployment time.

### TTL Policy

- Production stable app endpoints: 300 seconds.
- VM A/AAAA/PTR records: 300 seconds.
- Database stable aliases: 300 seconds.
- Object gateway/bucket aliases: 300 to 900 seconds.
- Preview/dev temporary records: 60 to 300 seconds.
- ACME DNS-01 TXT: keep existing 30 to 300 second policy (`services/manager-api/internal/api/acme_dns01.go:19-24`, `services/manager-api/internal/api/acme_dns01.go:123-130`).
- Protected infrastructure records: 300 to 3600 seconds, with approval.

### Expiry/Cleanup Model

Add lifecycle fields:

- `lifecycle.state`: `reserved`, `active`, `pending_delete`, `deleted`, `expired`.
- `expiresAt`: nullable timestamp.
- `deleteAfter`: timestamp for delayed cleanup.
- `source.lastSeenAt`: last reconciliation timestamp.

Cleanup controller behavior:

- Preview records expire automatically unless renewed by source system.
- Prod records never auto-delete without explicit owner/source confirmation.
- Every cleanup emits adapter audit and HexDNS audit.
- Cleanup must re-check ownership and source identity immediately before deletion.

### Audit Event Schema

```json
{
  "eventType": "dns_adapter.record.change",
  "action": "create|update|delete|reserve|release|dry_run|rollback",
  "result": "success|failure|denied|noop",
  "actor": {
    "type": "user|service_account",
    "id": "svc-cloudcore",
    "displayName": "CloudCore"
  },
  "authorization": {
    "project": "payments",
    "team": "payments-platform",
    "environment": "prod",
    "zone": "apps.example.internal."
  },
  "object": {
    "fqdn": "checkout.prod.apps.example.internal.",
    "type": "CNAME",
    "zone": "apps.example.internal."
  },
  "source": {
    "system": "backstage",
    "resourceType": "component",
    "resourceId": "component:payments/checkout"
  },
  "idempotencyKey": "backstage-checkout-prod-dns-v1",
  "requestId": "req-123",
  "hexDNS": {
    "recordId": "hexdns-record-id",
    "changeRequestId": "hexdns-change-id"
  },
  "before": null,
  "after": {
    "ttl": 300,
    "values": ["ingress.prod.apps.example.internal."]
  }
}
```

### Error Handling

Use stable error codes:

- `AUTHENTICATION_REQUIRED`
- `AUTHORIZATION_DENIED`
- `ZONE_NOT_ALLOWED`
- `ZONE_NOT_FOUND`
- `RECORD_INVALID`
- `HOSTNAME_RESERVED`
- `RECORD_CONFLICT`
- `OWNERSHIP_CONFLICT`
- `IDEMPOTENCY_CONFLICT`
- `PROTECTED_NAME`
- `WILDCARD_NOT_ALLOWED`
- `HEXDNS_UNAVAILABLE`
- `HEXDNS_VALIDATION_FAILED`
- `HEXDNS_WORKFLOW_REQUIRED`
- `HEXDNS_PROVIDER_SYNC_FAILED`
- `RATE_LIMITED`

Return `400` for validation, `401` for missing auth, `403` for RBAC, `404` for missing owned object, `409` for conflicts, `422` for valid JSON but invalid cloud policy, `429` for rate limits, and `503` for upstream HexDNS/DB unavailability.

### Retry Behavior

- Retry only idempotent operations or operations with idempotency keys.
- Retry transient HexDNS `5xx` and network timeouts with exponential backoff and jitter.
- Do not retry authorization, validation, protected-name, ownership, or idempotency conflict errors.
- Reconcile pending operations by reading HexDNS state and adapter desired state before retrying provider apply.

### Rate Limiting

- Per service account and per project.
- Separate stricter limit for wildcard and prod-zone changes.
- Burst protection for cluster controllers.
- Exempt read-only audit/list endpoints only with bounded pagination.

### Concurrency/Locking

- Lock by normalized FQDN and record type for record operations.
- Lock by zone for wildcard, delegation, DNSSEC, and NS/SOA changes.
- Use PostgreSQL advisory locks or row locks in adapter DB.
- Never allow parallel conflicting operations to call HexDNS provider apply.

### Integration Models

- Kubernetes/RKE2: adapter webhook/controller watches Ingress/Gateway and selected Service LoadBalancer objects. It maps annotations such as `dns.platform.example/project`, `team`, `environment`, and `hostname` to adapter API calls. For bootstrap, use constrained wildcards.
- Backstage: scaffolder action reserves hostname, creates app endpoint, and writes returned FQDN to catalog annotations. Catalog processor can display DNS state and audit links.
- CloudStack: provisioning hook calls `/v1/endpoints/vms` on VM create/update/delete and creates A/AAAA/PTR records from assigned IPs. VM deletion transitions records to `pending_delete` before cleanup.
- Database Fabric: DB operators call `/v1/endpoints/databases` to create stable CNAME/SRV aliases for primary/read endpoints and TTL policies for failover.
- Object storage: RGW/object service calls `/v1/endpoints/objects` for gateway and bucket endpoints. Wildcard bucket names require stricter policy.

## 6. Required Code Changes

- Add production `dns-adapter` service with zone/project/team RBAC, idempotency replay cache, ownership policy, conflict detection, lifecycle cleanup, and HexDNS Manager API client.
- Add HexDNS record metadata fields or a related metadata table for project, team, environment, owner, source system, source resource ID, expiry, lifecycle state, and external correlation IDs.
- Add general zone-scoped and project-scoped authorization for record APIs, either in HexDNS Manager or enforced in adapter with later Manager parity.
- Add bulk import/export beyond provider zone export, including dry-run, validation, conflict report, and audit trail.
- Add ExternalDNS-compatible webhook/provider only through the adapter if Kubernetes teams need ExternalDNS behavior.
- Add full server-side idempotency replay cache and conflict semantics for all mutating Manager APIs, closing the gap noted in `docs/release/PRODUCTION_GAP_REGISTER.md:18`.
- Add production LDAP/OIDC/MFA, including LDAP bind/search, OIDC authorization code flow, group-role mapping, MFA enrollment/challenge/recovery, and service-account identity.
- Add WORM/offline signed audit anchoring and verification tooling, improving on local anchor foundation (`services/manager-api/openapi/openapi.yaml:255-258`).
- Add restore execution proof for Manager DB and PowerDNS DB, including encrypted restore and key custody.
- Add production DNSSEC signing, key custody, trust-anchor publication, rollover drills, and validation.
- Add secure DNS live proof for DoT/DoH if required; keep DoQ unsupported until runtime validation is complete.

## 7. Required Configuration And Deployment Changes

- Ship a production dns-adapter deployment profile with internal TLS/mTLS, service accounts, DB, metrics, logs, and health checks.
- Add Helm/Kubernetes manifests only if HexDNS or adapter must run on RKE2; no Helm/Kubernetes manifests were found today.
- Complete signed offline installer and upgrade flow. Current offline bundle scripts are foundations and dry-run first (`scripts/airgap/README.md:1-32`, `docs/release/KNOWN_LIMITATIONS.md:44-48`).
- Mirror all container images into Harbor and all Go/npm/OS/package dependencies into internal artifact repositories. Current bundle script uses `golang:1.22-alpine` for builds (`scripts/airgap/create-offline-bundle.sh:4-37`).
- Define production secrets custody for HexDNS API tokens, PowerDNS API key, TSIG secrets, backup encryption keys, TLS private keys, and adapter database credentials.
- Configure local Prometheus/Grafana/Alertmanager/Loki/OpenSearch/Wazuh integration. Metrics exist, but retention/alert routing are deployment responsibilities (`docs/release/KNOWN_LIMITATIONS.md:38-42`).
- Add DB HA, PowerDNS primary/secondary, dnsdist failover/anycast/VRRP, and runbooks with acceptance tests.
- Ensure all production integrations use Manager API or dns-adapter over HTTPS/mTLS, matching existing production transport guidance (`docs/integrations/SECURECOMMKIT_ACME_DNS01.md:210-231`).

## 8. Security Review

| Risk | Risk description | Existing mitigation found | Missing mitigation | Recommended fix | Priority |
|---|---|---|---|---|---|
| DNS hijacking | Unauthorized caller creates/updates records to point names at attacker-controlled IPs. | Auth/RBAC on REST routes (`services/manager-api/internal/api/server.go:446-494`); global permissions (`services/manager-api/internal/rbac/rbac.go:8-21`). | No project/team/zone scoped general record RBAC. | Enforce adapter zone/project/team ownership, high-risk approval, and Manager parity. | P0 |
| Unauthorized record creation | Service account or user creates records outside their ownership boundary. | API token scopes restrict permission names (`services/manager-api/internal/rbac/rbac.go:232-271`). | Scopes do not express general zones/projects; `records:write` is broad. | Add zone/project-scoped policies and token claims. | P0 |
| Wildcard misuse | Wildcards can catch unintended names or enable broad certificate/control-plane abuse. | Validation can represent wildcard labels; workflow risk assessment exists. | No wildcard-specific cloud governance found. | Allow wildcards only in approved zones with explicit owner, expiry, audit, and approval. | P0 |
| Zone takeover | Broad `zones:write` can create/delete/modify platform zones. | Zones routes require `zones:write` (`services/manager-api/internal/api/server.go:446-450`). | No delegated zone admin constraints. | Separate zone administration from record automation; require platform-admin approval for zone changes. | P0 |
| Stale records | Deleted VMs/apps/databases leave records pointing to old/reused IPs. | ACME-only stale cleanup exists (`services/manager-api/internal/api/acme_dns01.go:306-368`). | No generic expiry/lifecycle cleanup. | Add lifecycle state, expiry, reconciliation, and stale-record reports. | P0 |
| Temporary environment cleanup failure | Preview env DNS persists after app deletion. | None found for generic records. | No `expires_at`, renewal, or controller. | Adapter-managed TTL/expiry with mandatory cleanup and owner notifications. | P0 |
| Audit log tampering | Malicious admin changes audit history. | Append-only trigger (`services/manager-api/migrations/001_control_plane_foundation.sql:208-219`); integrity/export/anchor APIs (`services/manager-api/openapi/openapi.yaml:228-258`). | Local anchor only; no WORM/offline signed external anchor. | Add signed anchor export to WORM/offline compliance store and verification jobs. | P1 |
| API token leakage | Tokens in logs, support bundles, manifests, or Git can grant DNS access. | Tokens hashed (`services/manager-api/internal/auth/auth.go:108-135`); tests check redaction (`services/manager-api/internal/api/security_test.go:84-187`); ACME docs warn against logging tokens (`docs/integrations/SECURECOMMKIT_ACME_DNS01.md:223`). | No enterprise secrets integration proof. | Store tokens in internal secret store/OpenBao only if required; rotate and audit; use mTLS where possible. | P0 |
| RBAC bypass | Direct PowerDNS/PostgreSQL/zone-file access bypasses Manager controls. | Docs forbid direct integration (`deploy/onprem/README.md:181-195`, `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:24-35`). | Enforcement depends on network/firewall and operator discipline. | Firewall PowerDNS API/DB to Manager only; monitor access; remove app-team access. | P0 |
| Unsafe dynamic updates | RFC2136/TSIG updates could bypass workflow/audit if later enabled poorly. | No RFC2136 implementation found; TSIG appears scoped to transfer. | No explicit dynamic update threat model. | Keep RFC2136 disabled/unsupported unless implemented behind adapter policy and audit. | P1 |
| DNS poisoning risks | Resolver/forwarding mistakes or exposed admin APIs could poison internal resolution. | dnsdist/Unbound architecture; firewall guidance limits exposed ports (`deploy/onprem/README.md:29-43`). | Need production resolver ACL proof, cache policy, and DNSSEC decision. | Lock resolver ACLs, separate recursive/authoritative roles, monitor unexpected answers. | P1 |
| Backup exposure | Backup archives contain DNS, users, tokens metadata, topology, possibly secrets. | Backup files mode `0600`; optional AES-256-GCM encryption (`services/manager-api/internal/backup/backup.go:42-115`, `services/manager-api/internal/backup/backup.go:150-174`). | Encryption disabled by default; KMS/HSM and rotation future (`docs/operations/BACKUP_ENCRYPTION.md:34-36`). | Require encryption in production and define offline key escrow/restore ceremony. | P0 |
| Split-horizon mistakes | Wrong view leaks internal records or fails clients. | No split-horizon model found. | No view model or test plan. | Do not claim split-horizon; add explicit view support only with tests. | P2 |
| Privilege escalation through DNS automation | App team creates records for IdP, registry, CA, or admin endpoints. | Global RBAC only; protected names may be assessed by workflow risk but no cloud policy found. | No protected-name policy in generic API. | Adapter protected-name denylist/allowlist, approval for infra names, audit alerts. | P0 |
| Certificate issuance abuse through DNS challenges | Caller creates `_acme-challenge` TXT for names they do not own. | Strong ACME DNS-01 scoping: specific scopes, `_acme-challenge` restriction, TTL bounds, redacted audit (`services/manager-api/internal/api/acme_dns01.go:87-104`, `services/manager-api/internal/api/acme_dns01.go:389-429`). | Need integration with certificate ownership policy and CA issuance constraints. | Keep DNS-01 route narrow; map cert request ownership to zone/project policy; monitor issuance. | P0 |

## 9. Operational Readiness Review

| Area | Readiness | Evidence | Gaps | Recommendation |
|---|---|---|---|---|
| HA readiness | partial | HA lab profiles and topology planning exist (`deploy/lab/docker-compose.yml:98-254`, `docs/release/KNOWN_LIMITATIONS.md:19-23`). | Production remote orchestration, anycast/VRRP, DB HA proof, failover proof. | Run two-site HA drill with real VMs and document RTO/RPO. |
| Backup/restore readiness | partial | Backup archives, manifests, verify, encryption support and restore rehearsal (`services/manager-api/internal/api/backup.go`, `services/manager-api/internal/backup/backup.go`). | Restore execution is disabled by default and enabled mode is rehearsal-only. | Add full restore execution and quarterly restore drills. |
| Disaster recovery readiness | partial | DR drill target exists (`Makefile:164-165`). | No proof of full Manager DB + PowerDNS DB recovery. | Build air-gapped DR runbook and acceptance criteria. |
| Upgrade readiness | partial | Migrations and offline upgrade foundations exist. | Installer/upgrade execution is dry-run first (`docs/release/KNOWN_LIMITATIONS.md:44-48`). | Add offline upgrade rehearsals with rollback. |
| Monitoring readiness | partial | `/metrics`, ops endpoints, Prometheus/Grafana assets (`services/manager-api/internal/api/server.go:388-393`, `docs/operations/OBSERVABILITY.md:1-13`). | Retention, Alertmanager, capacity dashboards not complete. | Integrate with platform observability and alert routing. |
| Logging readiness | partial | JSON log config and redaction config defaults (`services/manager-api/internal/config/config.go:174-176`). | Need centralized Loki/OpenSearch/Wazuh pipeline and tamper controls. | Define log retention, redaction tests, and SIEM forwarding. |
| Capacity planning readiness | unknown/partial | No scale/soak/chaos evidence found; gap register flags it (`docs/release/PRODUCTION_GAP_REGISTER.md:22`). | QPS, zone count, record count, DB growth, provider latency limits unknown. | Add benchmark/load tests and capacity guide. |
| Air-gapped deployment readiness | partial | Offline bundle foundations exist and scripts must not assume public repos/registries at runtime (`scripts/airgap/README.md:53`). | Builds/tests still pull images/modules unless mirrored. | Prove install in disconnected lab using only Harbor/artifact mirrors. |
| Air-gapped dependency readiness | partial | Image/package placeholders and bundle manifest exist (`scripts/airgap/create-offline-bundle.sh:120-128`, `scripts/airgap/create-offline-bundle.sh:175-218`). | Real SBOM, source-offer, image/package mirrors future (`scripts/airgap/README.md:28`). | Build signed dependency mirror process. |
| Support/runbook readiness | partial | On-prem README, integration docs, offline scripts, known limitations, gap register. | Production incident runbooks and acceptance evidence incomplete. | Add runbooks for DNS outage, DB failover, token compromise, bad record rollback, restore. |

## 10. Test Plan

Preserve and continue running existing tests:

- `make test` for Manager API and Agent Go test suites (`Makefile:28-34`).
- API route/contract tests in `services/manager-api/internal/api`.
- Workflow tests in `services/manager-api/internal/workflow`.
- ACME DNS-01 tests for present/check/cleanup, scoped tokens, unsafe inputs, manual TXT preservation, stale cleanup, and redaction (`services/manager-api/internal/api/acme_dns01_test.go:27-260`).
- Security/audit tests including password policy, login lockout, API token rotation/redaction, audit integrity, identity foundations (`services/manager-api/internal/api/security_test.go:21-220`).
- Backup tests and restore-plan smokes.
- PowerDNS provider tests, including TXT quoting/escaping and DELETE/UPSERT payloads (`services/manager-api/internal/dns/powerdns_test.go:16-220`).
- Topology/TSIG/replication tests and smoke targets.
- Playwright API, mutation, role, mock, route crawler, and no-secret suites (`hexdns-console/package.json:11-23`).

Add tests for cloud readiness:

1. Unit tests
   - Adapter normalization for zones/names/record types.
   - TTL policy by endpoint kind and environment.
   - Protected-name policy.
   - Source ownership parsing.
   - Expiry/lifecycle state transitions.

2. API tests
   - `POST/PUT/DELETE/GET /v1/records`.
   - `POST /v1/records:validate`.
   - `POST /v1/hostnames:reserve` and release.
   - `POST /v1/endpoints/apps`, `/vms`, `/databases`, `/objects`.
   - `POST /v1/changes:dry-run`, rollback, and audit lookup.

3. RBAC tests
   - Zone-level allow/deny.
   - Project/team allow/deny.
   - Environment restrictions for prod.
   - Service-account scopes and human roles.
   - Attempts to modify records owned by another project.

4. Audit tests
   - Every create/update/delete/reserve/release/dry-run/rollback emits adapter and HexDNS audit.
   - Raw tokens, DNS-01 challenge values, API keys, and DB passwords never appear in audit or logs.
   - WORM/offline anchor export and verification.

5. Wildcard DNS tests
   - Allowed wildcard in dev/preview zone.
   - Denied wildcard in prod unless explicitly approved.
   - Wildcard overlap with protected explicit names.
   - Wildcard certificate abuse attempts.

6. Record conflict tests
   - CNAME with existing A/AAAA/TXT.
   - Duplicate values.
   - PTR collision.
   - Existing record owned by another source.
   - Reserved hostname conflict.

7. Kubernetes Ingress DNS tests
   - RKE2 Ingress/Gateway create/update/delete.
   - Idempotent controller retries.
   - Denied unauthorized namespace/project annotation.
   - Argo CD sync and rollback behavior.

8. Kubernetes Service DNS tests
   - LoadBalancer service DNS create/update/delete.
   - Service IP change reconciliation.
   - Headless/ClusterIP not exposed unless explicitly allowed.

9. CloudStack VM DNS tests
   - VM create -> A/AAAA/PTR.
   - VM rename -> CNAME or record update.
   - VM stop/delete -> pending_delete -> cleanup.
   - IP reuse protection.

10. Database endpoint DNS tests
   - Primary/read endpoint creation.
   - Failover target update within TTL policy.
   - SRV record support for database endpoints where required.
   - Ownership and protected database zone policy.

11. Object endpoint DNS tests
   - Object gateway alias.
   - Bucket endpoint alias.
   - Wildcard bucket endpoint restriction.
   - Tenant ownership enforcement.

12. Temporary environment cleanup tests
   - Preview endpoint expiry.
   - Renewal before expiry.
   - Cleanup with source missing.
   - Prod records cannot expire automatically.

13. Backup/restore tests
   - Full Manager DB and PowerDNS DB backup.
   - Encrypted backup and key custody test.
   - Restore into clean environment.
   - Post-restore DNS query and audit verification.

14. HA/failover tests
   - PowerDNS primary/secondary AXFR/IXFR with TSIG.
   - dnsdist failover.
   - Manager API restart during adapter operation.
   - PostgreSQL failover.
   - Site partition and recovery.

15. Air-gapped install tests
   - Install from Harbor/internal artifact repository only.
   - No public DNS or public registry access.
   - Offline image/package verification.
   - Acceptance checks after install.

16. Air-gapped upgrade tests
   - Upgrade with mirrored dependencies only.
   - Migration rollback rehearsal.
   - Adapter and HexDNS version compatibility.
   - No internet access during test.

17. Negative/security tests
   - DNS hijacking attempt.
   - Unauthorized record creation.
   - Wildcard misuse.
   - Stale record takeover.
   - Token leakage in logs/audit/support bundles.
   - RBAC bypass via direct PowerDNS/PostgreSQL blocked by firewall.
   - Unsafe RFC2136/nsupdate attempts rejected.
   - DNS challenge abuse for unowned names.
   - Audit tampering detected.

## 11. Roadmap

### Phase 1: Minimum Viable Cloud DNS Integration

- Keep HexDNS as authoritative internal DNS.
- Create bootstrap zones: `apps.example.internal.`, `api.example.internal.`, `compute.example.internal.`, `db.example.internal.`, `object.example.internal.`, `infra.example.internal.`, reverse zones.
- Use constrained wildcard records for dev/preview app ingress only.
- Use existing ACME DNS-01 APIs for SecureCommKit/cert-manager private certificate automation.
- Build initial dns-adapter with create/list/delete records, validate, reserve/release hostname, app endpoint, VM endpoint, idempotency cache, and audit.
- Run `make test`, ACME DNS-01 tests, adapter unit/API tests, and lab DNS smoke tests.

### Phase 2: Production-Ready DNS Automation

- Add adapter project/team/environment RBAC, Keycloak/LDAP group mapping, lifecycle/expiry cleanup, protected-name policy, and rollback.
- Add HexDNS metadata migration and Manager API support for cloud metadata.
- Add CloudStack, RKE2 Ingress/Gateway, Backstage, Database Fabric, and object storage integrations through adapter.
- Complete production restore, HA failover, offline installer, upgrade, WORM audit anchoring, image/package/module mirroring, and local observability/alerting.
- Prove air-gapped install/upgrade with no internet, public DNS, public CA, GitHub, npm, pip, Maven, public registries, or SaaS.

### Phase 3: Advanced Cloud-Provider-Style DNS Service

- Add self-service DNS catalog in Backstage.
- Add ExternalDNS-compatible webhook/provider through adapter if Kubernetes users need that workflow.
- Add bulk import/export, delegated zone workflows, DNSSEC production signing/rollover if required, and split-horizon/private views if the platform needs them.
- Add capacity/scale/chaos tests, SLOs, DR drills, and policy-as-code validation for DNS changes.
- Add optional gRPC/event stream for high-volume internal reconciliation after REST v1 stabilizes.

## 12. Final Modified Private-Cloud Plan

HexDNS should remain in the private-cloud platform as the authoritative DNS and resolver foundation:

- PowerDNS Authoritative serves internal authoritative zones.
- Unbound and dnsdist provide recursive/cache and DNS edge/load-balancing roles.
- PostgreSQL stores Manager desired state and PowerDNS data.
- Manager API remains the authoritative product API for DNS state, audit, workflow, provider plan/apply/export, ACME DNS-01, backup, topology, and operations.
- Admin Console remains the operator UI.

The private-cloud platform should add dns-adapter as the cloud integration facade:

- Backstage, CloudCore, RKE2 controllers, Argo CD workflows, CloudStack hooks, Database Fabric operators, object storage automation, and certificate automation call dns-adapter.
- dns-adapter enforces cloud-specific RBAC, metadata, idempotency, naming, TTL, expiry, conflict detection, and audit before calling HexDNS Manager API.
- dns-adapter uses HexDNS change-request workflows for production/high-risk changes and direct Manager CRUD only where policy allows.
- No platform component except HexDNS Manager should call PowerDNS API, PostgreSQL, or zone files.

The initial production plan should avoid replacing HexDNS. The product already has the right foundation and a strong ACME DNS-01 path. The gaps are integration, metadata, scoped authorization, air-gapped operational proof, HA/DR proof, and production hardening. Those are best solved with an adapter and targeted Manager enhancements, not by replacing the DNS product.

## Appendix: Naming Standards For The Private Cloud

Use the real internal root in production; examples below use `example.internal`.

| Domain area | Pattern | Examples |
|---|---|---|
| CloudStack management | `<service>.<env>.cloud.example.internal` | `cloudstack.prod.cloud.example.internal`, `cloudcore.prod.cloud.example.internal` |
| KVM compute hosts | `<host>.<site>.compute.example.internal` | `kvm-001.dc1.compute.example.internal`, `kvm-042.dc2.compute.example.internal` |
| Kubernetes control plane | `<cluster>-cp-<n>.<env>.k8s.example.internal` | `rke2-prod-cp-1.prod.k8s.example.internal` |
| Kubernetes worker nodes | `<cluster>-w-<n>.<env>.k8s.example.internal` | `rke2-prod-w-12.prod.k8s.example.internal` |
| Kubernetes apps | `<app>.<env>.apps.example.internal` | `checkout.prod.apps.example.internal`, `preview-123.dev.apps.example.internal` |
| Internal APIs | `<api>.<env>.api.example.internal` | `cloudcore.prod.api.example.internal`, `dns-adapter.prod.api.example.internal` |
| Databases | `<db-name>.<env>.db.example.internal` | `orders.prod.db.example.internal`, `identity.stage.db.example.internal` |
| Valkey/cache endpoints | `<cache-name>.<env>.cache.example.internal` | `sessions.prod.cache.example.internal` |
| Object buckets/gateway | `<bucket>.object.example.internal`, `<gateway>.<env>.object.example.internal` | `artifacts.object.example.internal`, `rgw.prod.object.example.internal` |
| Storage systems | `<service>.<env>.storage.example.internal` | `ceph-mon-1.prod.storage.example.internal`, `ceph-rgw.prod.storage.example.internal` |
| Registry | `<service>.<env>.registry.example.internal` | `harbor.prod.registry.example.internal` |
| Git service | `<service>.<env>.git.example.internal` | `git.prod.git.example.internal`, `gitea.stage.git.example.internal` |
| Backstage portal | `backstage.<env>.portal.example.internal` | `backstage.prod.portal.example.internal` |
| SecureCommKit/Trust Center | `<service>.<env>.trust.example.internal` | `trust-center.prod.trust.example.internal`, `ca.prod.trust.example.internal` |
| Monitoring/logging | `<service>.<env>.ops.example.internal` | `grafana.prod.ops.example.internal`, `prometheus.prod.ops.example.internal`, `loki.prod.ops.example.internal` |
| Backup systems | `<service>.<env>.backup.example.internal` | `backup-api.prod.backup.example.internal`, `repository.prod.backup.example.internal` |
| Admin/jump hosts | `<host>.<site>.admin.example.internal` | `jump-1.dc1.admin.example.internal` |
| Temporary preview environments | `<app>-<pr-or-id>.preview.apps.example.internal` | `checkout-pr-1842.preview.apps.example.internal` |
| VM records | `<vm-name>.<project>.compute.example.internal` | `vm-042.payments.compute.example.internal`, `api-1.identity.compute.example.internal` |
