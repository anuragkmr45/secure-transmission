# 08 - Requirements Traceability Matrix

Product: HexShield
Last updated: 2026-06-18

## 1. Purpose

This matrix maps business requirements to product features, functional requirements, non-functional requirements, technical design areas, and verification evidence. It should become a living artifact in the repository and be updated when requirements, features, or tests change.

| Business req | Product feature | Functional req | NFR | Technical mapping | Verification |
|---|---|---|---|---|---|
| BR-001 | PRD-F-001, PRD-F-002 | FR-CONFIG-001, FR-PROFILE-001 | NFR-USAB-001 | TRD-2/4 | Integration test across API/device/DB |
| BR-002 | PRD-F-004, PRD-F-012 | FR-PACKAGE-001, FR-CA-001 | NFR-OPS-001 | TRD-7/9 | Offline install and private CA test |
| BR-003 | PRD-F-005, PRD-F-006 | FR-DNS-001, FR-DNS-002, FR-DNS-003 | NFR-SEC-005 | TRD-3 | DNS adapter conformance test |
| BR-004 | Open-source composition | FR-PACKAGE-001 | NFR-SUPPLY-001 | TRD-7 | Dependency/license review |
| BR-005 | PRD-F-011 | FR-AUDIT-001, FR-CLI-004 | NFR-SEC-001, NFR-SEC-003 | TRD-6 | Audit fails insecure fixtures |
| BR-006 | PRD-F-004 | FR-CA-002 | NFR-REL-001 | TRD-2/9 | Renewal simulation |
| BR-007 | PRD-F-003, PRD-F-008 | FR-CLI-001, FR-SDK-001 | NFR-USAB-001 | TRD-2/5 | Developer onboarding exercise |
| BR-008 | PRD-F-007 | FR-PROXY-003 | NFR-SEC-003 | TRD-4/6 | Legacy sidecar test |
| BR-009 | PRD-F-011 | FR-AUDIT-001, FR-AUDIT-002 | NFR-AUDIT-001 | TRD-6 | Audit report review |
| BR-010 | PRD-F-012 | FR-PQC-001 | NFR-PQC-001 | TRD-4/8 | PQ lab profile test |

## 2. Traceability rules

- Every P0 business requirement must map to at least one P0 functional requirement and one GA acceptance test.
- Every security NFR must map to an audit rule, test, or runbook.
- Every generated configuration must have a golden test and runtime smoke test.
- Every approved exception must have an owner, expiry date, and compensating control.
- Requirements that cannot be verified must be rewritten or removed.

## 3. Recommended verification evidence repository layout

```text
/tests
  /schema
  /policy
  /renderers
  /runtime
  /dns-adapter
  /ca-integration
  /protocols
  /audit-fixtures
/evidence
  /ga-readiness
  /pilot-signage
  /threat-model
  /perf-benchmarks
  /dr-tests
```
