# HexShield V1 Release Readiness

Status: M4 release-readiness package prepared; release candidate not created.

HexShield is a Docker-first application-access security control plane with a supported CLI administration and diagnostic interface.

## Scope

This document is the M4 release-readiness packet for creating a future HexShield V1 release candidate. It prepares the evidence structure and commands required for a release review. It does not create a `1.0.0-rc.N` artifact and does not approve production.

## Current Decision

| Field | Value |
| --- | --- |
| Current package version | `0.17.2-s17c` |
| Release candidate version | PENDING_RELEASE_CANDIDATE |
| Release candidate created | false |
| Production approved | false |
| QA status | QA_PENDING |
| Human QA | PENDING_HUMAN_APPROVAL |
| Human UAT | PENDING_HUMAN_APPROVAL |
| Live HexDNS | BLOCKED_EXTERNAL |
| Production custody | PENDING_HUMAN_APPROVAL |
| Release signing approval | PENDING_HUMAN_APPROVAL |

## Required Automated Gates

Before release-candidate creation, the exact candidate commit must pass:

```bash
npm run qa:m3:isolated-public
npm run qa:m4:release-readiness
npm run qa:m4:rc-technical
npm run qa:m4:soak-retest
npm run qa:m4:release-supply-chain
npm run qa:m4:external-scanners
npm run qa:m4:production-topology
npm run qa:m4:release-decision
npm run qa:production:preflight
npm run qa:supply-chain
npm run cp6:release-regression-smoke
npm run cp6:release-integrity-smoke
npm run cp6:backup-restore-smoke
npm run cp6:ha-runtime-smoke
npm run tracker:validate
npm run cp7:evidence-readiness-smoke
npm run docs:architecture
npm run secret-scan
git diff --check
```

## Required Release Artifacts

| Artifact | Current status |
| --- | --- |
| Exact release commit | PENDING_RELEASE_CANDIDATE |
| Image digests | PARTIAL_LOCAL_IMAGE_METADATA_ONLY |
| SBOM | LOCAL_LOCKFILE_SBOM_SUMMARY_PRESENT_RELEASE_CANDIDATE_ARTIFACT_PENDING |
| Vulnerability reports | LOCAL_NPM_AUDIT_PASS_EXTERNAL_SCANNERS_PENDING |
| License inventory | LOCAL_LOCKFILE_LICENSE_INVENTORY_PRESENT |
| Provenance | LOCAL_SOURCE_DIGEST_PRESENT_PRODUCTION_PROVENANCE_PENDING |
| Build metadata | PENDING_RELEASE_CANDIDATE |
| Signed checksums | LOCAL_LAB_SIGNATURE_ONLY_PRODUCTION_SIGNING_APPROVAL_PENDING |
| External scanner qualification | BLOCKED_EXTERNAL_TOOLING_UNAVAILABLE |
| Production topology qualification | BLOCKED_EXTERNAL_INPUT_MISSING |
| Anti-rollback metadata | LOCAL_LAB_EVIDENCE_ONLY |
| Offline import bundle | PENDING_RELEASE_CANDIDATE |
| Offline verification | PENDING_RELEASE_CANDIDATE |
| Clean installation | PENDING_RELEASE_CANDIDATE |
| Upgrade | PENDING_RELEASE_CANDIDATE |
| Forward recovery | LOCAL_DEV_EVIDENCE_PRESENT |
| Uninstall/cleanup behavior | PROJECT_SCOPED_CLEANUP_PRESENT |

## Approval Artifacts

The M4 readiness package requires these approval files to remain pending until real authorized reviewers supply decisions:

- `evidence/approvals/security-signoff.json`
- `evidence/approvals/qa-signoff.json`
- `evidence/approvals/uat-signoff.json`
- `evidence/approvals/operations-signoff.json`
- `evidence/approvals/custody-signoff.json`
- `evidence/approvals/release-signoff.json`
- `evidence/approvals/performance-target-approval.json`

## Security Rules

- Do not set final `1.0.0` or a production-approved status until every mandatory approval is attached to the exact release commit and artifact digests.
- Do not call automated QA independent human QA.
- Do not call local signing production signing or production release-signing approval.
- Do not call fixture/manual DNS live HexDNS proof.
- Do not include raw secrets, bearer tokens, Authorization headers, private keys, session cookies, HSM PINs, or raw DNS-01 TXT values in release evidence.

## Current Outcome

M4 release-readiness structure is prepared, including local HXV1-M4-004 supply-chain evidence, HXV1-M4-005 external scanner preflight blocker evidence, HXV1-M4-006 production-topology preflight blocker evidence, and HXV1-M4-007 release-decision blocker evidence. HexShield remains `IN_PROGRESS_WITH_EXTERNAL_GATES`; it is not a release candidate and is not production approved.
