# Traceability Model v2

> **Research terminology notice.** `v2` denotes a traceability-model revision only, not a separate HexDNS product version. Current delivery scope remains HexDNS Version 1.

Purpose: define how HexDNS requirements trace from business goals to production evidence.

## 1. Traceability Chain

Every major requirement should trace through:

```text
BRD
  -> PRD
      -> FRD
      -> NFR
          -> TRD
              -> Production GA Requirement
                  -> Test / smoke / E2E / UAT / production evidence
```

Not every BRD requirement maps to every document, but every GA claim should trace back to business need and forward to evidence.

## 2. ID Relationships

| Source ID | Target ID examples |
|---|---|
| `BRD-BIZ-001` | `PRD-FUNC-010`, `NFR-REL-001`, `GA-DNS-002` |
| `PRD-FUNC-010` | `FRD-DNS-001`, `TRD-API-030`, `TRD-DNS-005` |
| `FRD-DNS-001` | `TRD-API-031`, Playwright mutation test, lab DNS smoke |
| `NFR-SEC-001` | `TRD-SEC-010`, secret scan, support bundle smoke |
| `GA-RESTORE-001` | Restore drill, backup policy, support runbook |

## 3. Example Trace Chains

### Chain A: Safe DNS Change

```text
BRD-BIZ-001: Reduce unsafe manual DNS changes
  -> PRD-FUNC-010: Users can request and review DNS changes
  -> FRD-WF-001: Submit change request
  -> FRD-WF-002: Approve request
  -> FRD-WF-003: Execute DNS change
  -> NFR-REL-001: Workflow shall not bypass approval gates
  -> TRD-API-030: Change request API endpoints and state transitions
  -> Evidence: lab-workflow-smoke, Playwright workflow tests
  -> GA-DNS-003: DNS rollback production proof
```

### Chain B: Secret Redaction

```text
BRD-COMP-001: Protect sensitive operational data
  -> PRD-SAFE-004: Users must not see raw secrets
  -> FRD-SEC-010: UI/API/support redaction behavior
  -> NFR-SEC-001: Raw secrets shall not appear in UI/logs/support/metrics
  -> TRD-SEC-020: Redaction implementation and scanner integration
  -> Evidence: secret-scan, bundle-secret-scan, support-bundle-smoke, E2E no-secret rendering
  -> GA-SEC-002: Production redaction gate
```

### Chain C: Air-Gapped Deployment

```text
BRD-BIZ-020: Support air-gapped customer deployment
  -> PRD-FUNC-090: Release/UAT and offline bundle visibility
  -> NFR-AIR-001: Runtime shall not require SaaS/public cloud dependency
  -> TRD-OPS-040: Offline bundle and installer architecture
  -> Evidence: rc-bundle, verify offline bundle, installer dry-run smokes
  -> GA-INSTALL-001: Production installer execution
```

## 4. Test Evidence Types

| Evidence type | Meaning |
|---|---|
| Unit | Function/package-level proof. |
| Integration | Multiple components tested together. |
| Smoke | Scripted proof of a critical path. |
| Playwright E2E | Browser-level user journey and API network proof. |
| Manual UAT | Human role-based scenario evidence. |
| Security scan | Secret, vulnerability, auth, redaction, or policy proof. |
| Performance test | Latency, throughput, resource, capacity proof. |
| Chaos test | Failure injection and recovery proof. |
| Release validation | Bundle, manifest, checksum, signature, RC validation. |
| Production drill | Production-like install/upgrade/restore/failover proof. |

## 5. Evidence Maturity Levels

| Level | Meaning |
|---|---|
| Source only | Code/docs exist but no runtime proof. |
| Unit-tested | Unit tests pass. |
| Integration-tested | Components tested together. |
| Lab-proven | Lab smoke proves behavior. |
| Browser-proven | Playwright proves browser/API behavior. |
| UAT-proven | UAT participant evidence captured and accepted. |
| Production-pilot-proven | Customer-like or pilot environment proof exists. |
| GA-ready | Production evidence, docs, support, legal, security, and owner approval complete. |

## 6. RTM Row Template

| Column | Description |
|---|---|
| Business ID | BRD requirement ID |
| Product ID | PRD requirement ID |
| Functional ID | FRD requirement ID |
| NFR ID | NFR requirement ID if applicable |
| Technical ID | TRD requirement ID |
| GA ID | Production GA gate ID if applicable |
| Evidence | Test/doc/source artifact |
| Evidence maturity | Source/unit/lab/browser/UAT/pilot/GA |
| Current status | DONE/PARTIAL/FOUNDATION/LAB_ONLY/DRY_RUN/UAT_READY/PRODUCTION_GAP |
| Owner | Accountable role |
| Gap | Remaining work |
| Last reviewed | Date |

## 7. Updating Traceability After UAT Feedback

1. Record UAT feedback with role, page, workflow, severity, and evidence.
2. Map the feedback to an existing requirement ID if possible.
3. If no requirement exists, create a candidate PRD/FRD/NFR requirement.
4. Update status and gap fields in the RTM.
5. Link any new bug, design task, or development slice.
6. Re-run affected smoke/E2E tests after fixes.
7. Update UAT readiness and production readiness labels only when evidence changes.
