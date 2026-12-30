# FRD Research And Template

Purpose: define how to write the HexDNS Airgap Functional Requirements Document.

## 1. FRD Purpose

The Functional Requirements Document (FRD) describes exact product behavior. It is more detailed than the PRD and more product-facing than the TRD.

For HexDNS, the FRD must define:

- User action and role.
- Required input fields.
- Validation rules.
- API endpoint and method.
- Request and response shape expectations.
- UI states.
- Backend state transitions.
- RBAC and audit behavior.
- Idempotency key use.
- Error handling.
- Test and UAT proof.

## 2. PRD vs FRD Boundary

| PRD | FRD |
|---|---|
| "DNS Admins can create DNS records through a controlled workflow." | Exact fields, validation, API path, idempotency key, audit event, statuses, UI states, errors, and tests. |
| "Auditors can review audit integrity." | Exact read-only screens, endpoints, export behavior, anchor action, forbidden mutation behavior, redaction expectations. |
| "Secure DNS is a foundation capability." | Exact status page behavior, listener plan fields, validation action, unsupported states, and no-key exposure rule. |

## 3. FRD Requirement ID Scheme

| Prefix | Area |
|---|---|
| `FRD-AUTH` | Login, sessions, tokens, local auth, identity foundations. |
| `FRD-DNS` | Zones, records, search, provider actions. |
| `FRD-WF` | Change requests, approval, schedule, execute, rollback. |
| `FRD-NODE` | Agent enrollment, nodes, health, desired state. |
| `FRD-HA` | Topology, sites, pools, failover planning. |
| `FRD-TSIG` | TSIG keys, replication, AXFR/IXFR checks. |
| `FRD-BACKUP` | Backup, restore plan, support bundle. |
| `FRD-OPS` | Observability, metrics, alerts, diagnostics, acceptance. |
| `FRD-SEC` | Security policies, audit, compliance, secret scanning. |
| `FRD-DNSSEC` | DNSSEC plan/status/validate/trust-anchor foundation. |
| `FRD-SDNS` | Secure DNS policy/listener/status foundation. |
| `FRD-IDENTITY` | LDAP/OIDC/MFA foundation behavior. |
| `FRD-UI` | Admin Console states, role visibility, source badges. |
| `FRD-API` | Cross-cutting API behavior, error handling, idempotency. |

## 4. FRD Table Of Contents

1. Document control
2. Purpose and scope
3. Product basis and release target
4. Role and permission model
5. Cross-cutting functional rules
6. Authentication and session requirements
7. DNS zone and record requirements
8. Workflow approval and rollback requirements
9. Node and agent requirements
10. HA topology requirements
11. TSIG and replication requirements
12. Backup, restore plan, and support bundle requirements
13. Observability and operations requirements
14. Security, compliance, audit, and identity requirements
15. DNSSEC foundation requirements
16. Secure DNS foundation requirements
17. Admin Console requirements
18. Manager API behavior requirements
19. Error handling and state requirements
20. Audit, RBAC, idempotency, and redaction requirements
21. Acceptance and evidence mapping
22. Open functional questions

## 5. Detailed Functional Requirement Template

| Attribute | Required content |
|---|---|
| ID | `FRD-AREA-###` |
| Title | Short functional behavior name |
| Role(s) | Allowed and read-only roles |
| User action | What the user does |
| Inputs | Required and optional fields |
| Validation | Field, business, safety, conflict rules |
| API endpoint | Method and path |
| Request body | Required payload shape at a functional level |
| Response body | Expected response fields at a functional level |
| UI states | Loading, empty, success, error, forbidden, conflict, disabled |
| Backend behavior | Persistence, state transition, side effects |
| RBAC | Required permission and forbidden behavior |
| Audit | Required audit event and redaction |
| Idempotency | Required for POST/PATCH/DELETE where applicable |
| Error states | 400/401/403/409/422/5xx/timeout behavior |
| Test evidence | Unit, smoke, E2E, UAT proof |
| Current status | DONE, PARTIAL, FOUNDATION, etc. |
| Production gap | Remaining gap if not GA-ready |

## 6. Example Functional Requirements

### FRD-AUTH-001: Login

| Attribute | Requirement |
|---|---|
| Role(s) | All authenticated users |
| User action | User submits username and password on Login page. |
| Inputs | `username`, `password`. |
| Validation | Both fields required; failed login returns safe error. |
| API endpoint | `POST /api/v1/auth/login`; then `GET /api/v1/auth/me`. |
| UI states | Loading, success redirect, invalid credential error, Manager unavailable error. |
| RBAC | Role derived from authenticated actor in API mode. |
| Audit | Login success/failure recorded without password. |
| Idempotency | Not required for login. |
| Evidence | `make fullstack-smoke`; Playwright login tests. |

### FRD-DNS-001: Create DNS Record

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin; App Owner through workflow only. |
| User action | User adds a record in a selected zone where UI exposes direct lab-safe action. |
| Inputs | Zone ID, record name, type, TTL, values, owner/reason where configured. |
| Validation | Valid zone, supported type, TTL range, value syntax, CNAME conflict handling. |
| API endpoint | `POST /api/v1/zones/{id}/records`. |
| UI states | Form validation, loading, success refresh, conflict, forbidden, error. |
| RBAC | Backend permission required; frontend hides high-risk actions where role disallows. |
| Audit | Record creation event with no secrets. |
| Idempotency | Required. |
| Evidence | `make lab-dns-smoke`; mutation E2E. |

### FRD-WF-001: Submit Change Request

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin, DNS Operator, App Owner where permitted. |
| Inputs | Title, description/reason, zone, operation type, record payload, ticket reference if required. |
| API endpoint | `POST /api/v1/change-requests`; optional submit endpoint. |
| Behavior | Creates draft/submitted request and returns request ID/status. |
| Audit | Request creation/submission event. |
| Idempotency | Required for create/submit mutations. |
| Evidence | Workflow E2E; `make lab-workflow-smoke`. |

### FRD-WF-002: Approve Request

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin where permitted. |
| Inputs | Request ID, approval comment if present. |
| API endpoint | `POST /api/v1/change-requests/{id}/approve`. |
| Behavior | Adds approval and updates quorum state. |
| Errors | 403 for unauthorized, 409 for invalid state, 422 for validation issue. |
| Audit | Approval event. |
| Idempotency | Required. |
| Evidence | Workflow smoke and E2E. |

### FRD-WF-003: Execute DNS Change

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin where environment allows. |
| Preconditions | Approved request, current diff not stale, execution enabled in lab/dev. |
| API endpoint | `POST /api/v1/change-requests/{id}/execute`. |
| Behavior | Applies change through controlled workflow path; does not bypass safety gates. |
| Errors | Guarded/disabled execution must return safe blocked state. |
| Audit | Execution attempt/result event. |
| Idempotency | Required. |
| Evidence | `make lab-workflow-smoke`; mutation E2E. |

### FRD-WF-004: Rollback DNS Change

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin where enabled. |
| Preconditions | Completed change with rollback information. |
| API endpoint | `POST /api/v1/change-requests/{id}/rollback`. |
| Behavior | Creates/applies rollback in enabled lab/dev path or reports guarded state. |
| Audit | Rollback attempt/result event. |
| Idempotency | Required. |
| Evidence | `make lab-rollback-smoke`; rollback E2E guard tests. |

### FRD-NODE-001: Enroll Node Agent

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin where permitted. |
| Inputs | Allowed roles, site, expiry, optional node metadata. |
| API endpoint | `POST /api/v1/nodes/enrollment-tokens`. |
| Behavior | Creates one-time enrollment token and displays it once. |
| Audit | Token creation event; token not logged. |
| Idempotency | Required. |
| Evidence | `make lab-agent-smoke`; fleet E2E. |

### FRD-TSIG-001: Verify TSIG Replication

| Attribute | Requirement |
|---|---|
| Role(s) | DNS Admin, DNS Operator, Security Reviewer read-only. |
| Inputs | Zone, source, target, replication policy. |
| API endpoint | `GET /api/v1/topology/replication-status`; check action where exposed. |
| Behavior | Shows source/target serials, match state, transfer mode, TSIG required/validated state. |
| Redaction | Raw TSIG secret never visible. |
| Evidence | `make lab-tsig-transfer-smoke`; `make lab-zone-replication-smoke`. |

### FRD-BACKUP-001: Create Backup

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin where permitted. |
| Inputs | Backup type/options if exposed. |
| API endpoint | `POST /api/v1/backups`. |
| Behavior | Creates backup, records checksum and encryption metadata. |
| Audit | Backup create event. |
| Idempotency | Required. |
| Evidence | `make backup-smoke`; encrypted backup smoke. |

### FRD-BACKUP-002: Create Support Bundle

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin where permitted; Auditor read-only evidence. |
| API endpoint | `POST /api/v1/support-bundles`. |
| Behavior | Creates sanitized support bundle. |
| Redaction | No raw secrets, keys, tokens, TSIG secrets, or DB passwords. |
| Idempotency | Required. |
| Evidence | `make support-bundle-smoke`; secret scans. |

### FRD-SEC-001: Run Compliance Report

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, Security Reviewer; Auditor read-only. |
| API endpoint | `POST /api/v1/security/compliance/report`; summary via `GET /api/v1/security/compliance/summary`. |
| Behavior | Reports security/compliance state and known gaps. |
| Audit | Report generation event. |
| Idempotency | Required for report generation. |
| Evidence | `make compliance-smoke`. |

### FRD-OPS-001: Run Acceptance Check

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin where permitted. |
| API endpoint | `POST /api/v1/ops/acceptance/run`. |
| Behavior | Runs local acceptance check and records result. |
| Audit | Acceptance run event. |
| Idempotency | Required. |
| Evidence | `make acceptance-smoke`; E2E ops tests. |

### FRD-DNSSEC-001: DNSSEC Plan/Validate

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin; Auditor read-only. |
| API endpoint | `/api/v1/zones/{id}/dnssec`, `/plan`, `/validate`, `/trust-anchor`. |
| Behavior | Shows disabled/foundation status and safe plan/validate/trust-anchor behavior. |
| Redaction | No private DNSSEC key material exposed. |
| Evidence | `make lab-dnssec-smoke`; DNSSEC E2E. |

### FRD-SDNS-001: Secure DNS Listener Plan

| Attribute | Requirement |
|---|---|
| Role(s) | Platform Admin, DNS Admin; Auditor read-only. |
| API endpoint | `/api/v1/secure-dns/status`, `/policies`, `/listeners`, listener validate. |
| Behavior | Shows disabled/foundation state and validates planned listener config. |
| Redaction | No private certificate key material exposed. |
| Evidence | `make lab-secure-dns-smoke`; secure DNS E2E. |

