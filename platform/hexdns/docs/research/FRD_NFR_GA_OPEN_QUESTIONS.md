# FRD / NFR / Production GA Open Questions

Purpose: capture detailed stakeholder questions that must be answered before final FRD, NFR, and Production GA Requirements documents are locked.

## 1. Product Owner

### FRD

- Which workflows are mandatory for UAT, pilot, and GA?
- Which advanced frontend editors must exist before pilot?
- Which DNS record types are required for GA?
- Which user journeys are primary: App Owner requests, DNS Admin operations, Auditor evidence, or Platform Admin control?

### NFR

- What availability target is acceptable for Manager API and DNS service?
- What user-facing performance budgets are acceptable?
- What scale targets define a realistic customer deployment?

### GA

- Is the next release UAT-only, pilot, or GA?
- Which production gaps are GA blockers versus future roadmap?
- Is single-site production acceptable or must two-site HA be GA?

## 2. DNS Admin

### FRD

- What exact DNS record fields are mandatory?
- Are owner, reason, and ticket references mandatory for all changes?
- Which validation rules are required for CNAME, wildcard, MX, SRV, PTR, and CAA?
- Should direct record edit be allowed, or must all changes go through workflow?
- What rollback details must be visible to approve execution?

### NFR

- What DNS query latency SLO is acceptable?
- What replication lag SLO is acceptable?
- What SOA serial mismatch duration should alert?

### GA

- Is DNSSEC production signing required for GA?
- Is live DoT/DoH required for GA?
- Is manual HA failover acceptable, or must product-driven orchestration exist?

## 3. DNS Operator

### FRD

- Which actions should DNS Operators be allowed to execute?
- Should DNS Operators approve changes or only execute already-approved changes?
- What node health and service health details are required on screen?
- What runbook links must be visible from alerts?

### NFR

- What alert response time is expected?
- What service reload timeout is acceptable?
- What health probe frequency is acceptable?

### GA

- Must production reload be fully product-driven?
- What failure modes must be drilled before production?
- Which alerts are paging alerts versus dashboard-only?

## 4. Platform Admin

### FRD

- What platform settings are required before pilot?
- Which break-glass controls must be exposed?
- What user/session/token administration must be in the UI?
- What release/UAT evidence should be visible in product?

### NFR

- What admin audit retention is required?
- What Admin Console browser support and accessibility level is required?
- What API timeout/retry behavior is acceptable?

### GA

- What is the supported deployment model?
- What OS/container/runtime is officially supported?
- What production acceptance checklist must pass?

## 5. Security

### FRD

- Is local auth acceptable for pilot or GA?
- Must LDAP, AD, OIDC, and MFA be runtime features before GA?
- What group-to-role mapping behavior is required?
- What security actions must be hidden from non-admin roles?

### NFR

- What password, lockout, session, and token policies are mandatory?
- What redaction policy is required for logs/support/API/UI/metrics?
- What vulnerability severity blocks release?

### GA

- What is the production key custody model?
- Is KMS/HSM required, or is file-key custody acceptable?
- Is WORM/notary audit anchoring required?
- What penetration test or security review is mandatory?

## 6. SRE / Infrastructure

### FRD

- What installer inputs are required?
- What node enrollment metadata is required?
- What service controller modes must be supported?
- What topology fields must be mandatory?

### NFR

- What DNS/API throughput and latency targets are required?
- What backup RPO/RTO is required?
- What HA failover time is acceptable?
- What resource sizing targets are needed?

### GA

- Is Docker Compose supported for production, or only packages/systemd?
- What production-like environment is required for certification?
- What chaos/failure tests are mandatory?
- What upgrade and rollback paths must be supported?

## 7. Release / Installer Owner

### FRD

- What installer states and errors must be user-visible?
- What bundle metadata must be shown in UI/docs?
- What release version fields must be visible?

### NFR

- What checksum/signature policy is mandatory?
- What offline bundle size/resource constraints apply?
- What install resumability target is required?

### GA

- What release signing model is required?
- What package/image mirror process is required?
- What installation rollback evidence is required?
- What supported upgrade paths are official?

## 8. Compliance / Legal

### FRD

- What compliance report fields are mandatory?
- What audit export fields are required?
- What support bundle metadata is allowed?

### NFR

- What retention periods are required?
- What privacy/secrecy redaction standards apply?
- What legal audit evidence must be immutable?

### GA

- What SBOM format is mandatory?
- What OSS license obligations must be documented?
- Is source-offer or attribution text required?
- What legal sign-off blocks GA?

## 9. Support

### FRD

- What support bundle creation options are required?
- What diagnostics should be included/excluded?
- What customer-facing error IDs or request IDs are required?

### NFR

- What support bundle generation time is acceptable?
- What diagnostic retention is required?
- What support escalation SLO is required?

### GA

- What support runbook is required?
- Who receives support bundles?
- How are support bundles stored, redacted, and destroyed?
- What customer documentation must be complete?

## 10. App Owner

### FRD

- What fields are required to request a DNS record?
- Should App Owners request only owned zones or any internal zone?
- What request status details are needed?
- What rejection feedback is useful?

### NFR

- What UI response time is acceptable?
- What notification or status update delay is acceptable?
- What usability/accessibility needs are mandatory?

### GA

- Are App Owner workflows required for GA, or can DNS Admin-only workflows ship first?
- Is integration with ticketing or app ownership systems required?
- What audit evidence should show requester identity and approval path?

