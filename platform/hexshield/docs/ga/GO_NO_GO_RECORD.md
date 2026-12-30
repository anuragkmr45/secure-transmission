# Go/No-Go Record

Status: S17C dev record complete; final go/no-go owner decision pending.

This file is the current S17C go/no-go record and a reusable template for the
actual production review. It is not a final launch approval.

## Current Decision State

| Field | Value |
| --- | --- |
| Gate | GA-002 Production readiness review |
| Decision | PENDING_OWNER_REVIEW |
| Dev recommendation | NO_GO_UNTIL_GA_BLOCKERS_CLOSE |
| QA status | QA_PENDING |
| Product owner signoff | Pending |
| SRE owner signoff | Pending |
| Security owner signoff | Pending |
| Release owner signoff | Pending |
| Support owner signoff | Pending |

## Required Evidence Before Go

| Evidence ID | Required evidence | Current status |
| --- | --- | --- |
| GNG-001 | Approved threat model and residual-risk register. | OWNER_REVIEW_PENDING |
| GNG-002 | Named operational owners and support path. | OWNER_REVIEW_PENDING |
| GNG-003 | Release signing, provenance, isolated install, and rollback drill evidence. | QA_PENDING |
| GNG-004 | Live HexDNS plus step-ca DNS-01 issue/check/cleanup proof. | QA_PENDING |
| GNG-005 | Production audit evidence with no critical findings. | QA_PENDING |
| GNG-006 | Renewal, expiry alert, and runtime TLS/mTLS proof. | QA_PENDING |
| GNG-007 | Docs QA and adopter walkthrough. | QA_PENDING |
| GNG-008 | UI/client redaction and evidence-display review. | QA_PENDING |

## Decision Template

Fill this section only during an actual owner review:

| Field | Value |
| --- | --- |
| Decision date | Pending |
| Decision owner | Pending |
| Decision | Pending |
| Approved scope | Pending |
| Excluded scope | Pending |
| Accepted risks | Pending |
| Required follow-ups | Pending |
| Expiration or review cadence | Pending |

## No-Go Closure Rules

- A no-go item must not be marked closed without evidence or accepted risk.
- Accepted risk must include owner, date, expiration or review cadence,
  mitigation, and a redacted evidence link.
- Security-critical evidence must not contain raw secrets, tokens, passwords,
  private keys, Authorization header values, or raw ACME DNS-01 TXT values.
- Production paths must preserve HTTPS/TLS or mTLS requirements.
- HexDNS evidence must preserve Manager API-only integration and dns01-only
  scope requirements.
- Any evidence showing direct PowerDNS, HexDNS PostgreSQL, or zone-file access
  is a no-go finding.

## Current Outcome

S17C records a no-go recommendation until owner signoff, live QA, release
integrity, isolated install, rollback, renewal, docs QA, and UI evidence-display
requirements are complete. It does not claim `QA_FULL`.
