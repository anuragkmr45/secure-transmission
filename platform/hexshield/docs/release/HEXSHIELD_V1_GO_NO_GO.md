# HexShield V1 Go/No-Go

Status: M4 go/no-go template prepared; final decision pending.

## Current Decision State

| Field | Value |
| --- | --- |
| Decision | NO_GO_PENDING_RELEASE_CANDIDATE_AND_APPROVALS |
| Release candidate created | false |
| Production approved | false |
| QA status | QA_PENDING |
| Product/SRE performance approval | PENDING_HUMAN_APPROVAL |
| Security approval | PENDING_HUMAN_APPROVAL |
| Independent QA approval | PENDING_HUMAN_APPROVAL |
| UAT approval | PENDING_HUMAN_APPROVAL |
| Operations approval | PENDING_HUMAN_APPROVAL |
| Custody approval | PENDING_HUMAN_APPROVAL |
| Release approval | PENDING_HUMAN_APPROVAL |

## No-Go Items

| ID | Gate | Current status | Required closure |
| --- | --- | --- | --- |
| M4-NG-001 | Release candidate artifact | BLOCKED_EXTERNAL_OR_HUMAN | Create reproducible `1.0.0-rc.N` candidate only after automated, external, and human approval gates pass |
| M4-NG-002 | Production-like topology | BLOCKED_EXTERNAL | Attach approved production-like topology evidence and pass restart, outage, HA, restore, anti-replay, and forward-recovery cases |
| M4-NG-003 | Performance qualification | BLOCKED_EXTERNAL | Retain current local core benchmark and full-duration local soak evidence, attach production-topology/database-pool evidence, and obtain Product/SRE approval |
| M4-NG-004 | Supply chain | BLOCKED_EXTERNAL | Retain local SBOM, vulnerability, license, provenance, and signed-checksum evidence; attach external scanner reports, exact release-candidate artifacts, and production signing/provenance approval |
| M4-NG-005 | Live HexDNS | BLOCKED_EXTERNAL | Attach live DNS-01, Agent publication, application-record, authoritative observation, cleanup, and activation evidence |
| M4-NG-006 | Production custody | PENDING_HUMAN_APPROVAL | Attach approved custody provider evidence for required key classes |
| M4-NG-007 | Independent QA | PENDING_HUMAN_APPROVAL | Attach named independent QA signoff |
| M4-NG-008 | UAT | PENDING_HUMAN_APPROVAL | Attach named product/operations/security/accessibility UAT signoff |
| M4-NG-009 | Security approval | PENDING_HUMAN_APPROVAL | Attach signed security decision and residual-risk disposition |
| M4-NG-010 | Operations approval | PENDING_HUMAN_APPROVAL | Attach operations readiness and DR/PITR decision |
| M4-NG-011 | Release approval | PENDING_HUMAN_APPROVAL | Attach release owner approval and production signing/provenance authority |

## Go Criteria

The decision can become GO only when every no-go row above is closed by evidence or accepted risk with owner, date, expiry or review cadence, mitigation, and a redacted evidence reference.

## Current Outcome

The current decision remains NO-GO. The repository has a prepared M4 package, local core technical gate evidence, an HXV1-M4-003 full-duration local soak pass, HXV1-M4-004 local supply-chain evidence, HXV1-M4-005 external scanner preflight blocker evidence, HXV1-M4-006 production-topology preflight blocker evidence, and HXV1-M4-007 release-decision blocker evidence, but no release candidate, no external scanner reports, no production-topology performance proof, no database-pool saturation proof, no Product/SRE approval, no production approval, no live HexDNS proof, no production signing/provenance approval, and no human approvals.
