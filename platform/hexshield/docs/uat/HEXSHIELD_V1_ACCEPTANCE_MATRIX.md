# HexShield V1 Acceptance Matrix

Status: `PENDING_HUMAN_APPROVAL`

This matrix maps UAT expectations to current local evidence and remaining gates. It does not claim human UAT or production approval.

| Journey | Required behavior | Current local evidence | UAT status | Remaining gate |
| --- | --- | --- | --- | --- |
| Application onboarding | Register, configure, activate, and observe lifecycle state. | CP3, CP4, CP5, CP7 local/API/runtime evidence. | `PENDING_HUMAN_APPROVAL` | Human UAT and live HexDNS if required. |
| DNS-01 | Fixture/manual/live modes are distinct; live waits for authoritative observation. | HXV1-M1 pin, CP7 live preflight, fixture/manual evidence. | `PENDING_HUMAN_APPROVAL` | Live HexDNS endpoint, credentials, trust, safe domain, Agent publication. |
| Application record | Dedicated HexDNS application-record contract, not generic CRUD. | HS-M4-002 and HXV1-M1 compatibility evidence. | `PENDING_HUMAN_APPROVAL` | Live application-record execution. |
| Certificate issuance | Local step-ca issuance through HexDNS fixture. | CP2 and CP5 evidence. | `PENDING_HUMAN_APPROVAL` | Live HexDNS plus production custody where required. |
| Certificate rotation | Renewed SDS served serial changes and bad material is NACKed. | CP5H and HXV1-M2-019 evidence. | `PENDING_HUMAN_APPROVAL` | Independent QA and production custody. |
| Envoy routing | Exact SNI, exact Host or `:authority`, no default route. | CP3 public-interface evidence. | `PENDING_HUMAN_APPROVAL` | Independent QA. |
| Backend mTLS | Backend identity validated; direct backend access blocked. | CP3D evidence. | `PENDING_HUMAN_APPROVAL` | Production SPIFFE/SPIRE if required. |
| Authentication | Keycloak/OIDC/BFF/session behavior is verified locally. | CP4A, CP4H, CP4J evidence. | `PENDING_HUMAN_APPROVAL` | Production Keycloak realm/TLS/HA/governance. |
| Authorization | OPA decisions fail closed and enforce role/MFA/device posture. | CP4B, CP4C, CP4D, CP4I, CP4L evidence. | `PENDING_HUMAN_APPROVAL` | Production OPA distribution/HA/signing custody. |
| Dashboard | Nontechnical status is readable and technical detail is secondary. | CP3F, CP4E, CP4F, GA-005 evidence. | `PENDING_HUMAN_APPROVAL` | Human UX and accessibility review. |
| Backup and restore | Backup restores safely; restore blocks until forward recovery. | CP6E, SP-M2, HS-M3, HXV1-M2-010, HXV1-M2-021 evidence. | `PENDING_HUMAN_APPROVAL` | Production DR/PITR and custody approval. |
| Observability | Metrics, alerting, traces, and logs are safe and useful. | CP6A through CP6J evidence. | `PENDING_HUMAN_APPROVAL` | Production telemetry retention and paging approval. |
| HA/outage | Local multi-instance and outage behaviors are verified. | CP3 outage, CP6F, SP-M2 evidence. | `PENDING_HUMAN_APPROVAL` | Production topology failover. |
| Air-gap release | Offline verification, anti-rollback, and release evidence are local. | CP6G, CP6H, CP6K evidence. | `PENDING_HUMAN_APPROVAL` | Production release signing/provenance approval. |
| CLI | CLI supports administration and diagnostics; it is not the whole product. | HXV1-M0 and CLI tests. | `PENDING_HUMAN_APPROVAL` | Human operator acceptance. |

## Decision Rules

- A local fixture result may support development confidence but cannot satisfy live HexDNS, production custody, human QA, or UAT.
- A browser automation pass may support automated QA but cannot satisfy human UAT.
- An issued certificate is not active until deployment, ACK, served-serial or route evidence, and probe evidence align for that path.
- A signed lab artifact is not production release-signing approval.
- A software key store is not production HSM approval.

## Required Signoff Fields

The UAT decision requires:

- product-owner decision;
- operations decision;
- security decision;
- accessibility decision;
- release-owner decision;
- limitations;
- defect list;
- retest list;
- evidence bundle reference.
