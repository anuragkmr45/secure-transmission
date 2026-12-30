# Production Readiness Review

Status: S17C dev review complete; product and SRE owner signoff pending.

This packet prepares the HexShield GA production readiness review. It is a
review artifact, not a production approval and not a claim of `QA_FULL`.

## Scope

In scope:

- production readiness checklist for the S0-S17B baseline
- operational ownership model
- support path and incident-routing expectations
- rollback and no-go handling
- go/no-go evidence requirements
- air-gap and offline install readiness
- security gates that must stay open until evidence exists

Out of scope for S17C:

- actual product, SRE, security, or release owner signoff
- live HexDNS plus step-ca E2E execution
- isolated production install drill
- release signing implementation
- live renewal, alerting, or outage drill
- documentation QA walkthrough
- UI/product dashboard review

## Readiness Checklist

| Check ID | Area | Required production evidence | Current status |
| --- | --- | --- | --- |
| PRR-001 | Ownership | Named product owner, SRE owner, security owner, release owner, and support owner. | OWNER_REVIEW_PENDING |
| PRR-002 | TLS baseline | Production paths require HTTPS/TLS or mTLS; plaintext is limited to explicit dev/lab or loopback legacy boundaries. | DEV_EVIDENCE_PRESENT |
| PRR-003 | DNS-01 boundary | HexDNS integration uses Manager API only with dns01 scopes and zone allow-lists. | DEV_EVIDENCE_PRESENT |
| PRR-004 | Private CA | step-ca private ACME config is validated without live issuance. | QA_PENDING |
| PRR-005 | Certificate lifecycle | Cert material inspection, expiry health, renewal metadata, and targeted denylist exist. | QA_PENDING |
| PRR-006 | Offline install | Offline bundle can be created and verified locally without public network access. | QA_PENDING |
| PRR-007 | Release integrity | Release signing, provenance, and isolated install drill evidence exist. | QA_PENDING |
| PRR-008 | Audit and CI | Audit command, generated-file scan, secret scan, and CI gate evidence exist. | DEV_EVIDENCE_PRESENT |
| PRR-009 | Runtime proof | Live runtime TLS/mTLS, proxy/native config corpus, and renewal alert drills exist. | QA_PENDING |
| PRR-010 | Documentation | Operator, adopter, air-gap, DNS-01, cert lifecycle, audit, and incident docs pass QA. | QA_PENDING |

`DEV_EVIDENCE_PRESENT` means the repository has dev-tested controls. It does
not mean production QA or owner approval is complete.

## Operational Ownership Model

| Role | Production responsibility | Required signoff before GA |
| --- | --- | --- |
| Product owner | Confirm release scope, supported profiles, and no-go disposition. | Pending |
| SRE owner | Own operational runbooks, rollback path, install drill, and alerting expectations. | Pending |
| Security owner | Own threat model, residual-risk acceptance, audit requirements, and exception process. | Pending |
| Release owner | Own offline bundle, checksum/SBOM review, signing, provenance, and distribution. | Pending |
| Support owner | Own escalation queue, severity mapping, and customer/operator response path. | Pending |

Named owners must be supplied by the adopting organization. Do not mark GA ready
with anonymous or implied owners.

## Support Path

| Severity | Example condition | Required response path |
| --- | --- | --- |
| P0 | Production TLS/mTLS outage, private-key exposure, raw DNS-01 value exposure, or broad DNS mutation. | Stop rollout, preserve redacted evidence, page SRE and security owners, open incident record. |
| P1 | Certificate renewal failure, audit gate failure, HexDNS Manager API integration failure, or isolated install failure. | Triage with SRE, security, and release owners; keep affected gate open until evidence is fixed. |
| P2 | Docs ambiguity, non-blocking packaging issue, or dashboard evidence-display gap. | Track through support owner and close only after docs or evidence update. |

Support evidence must not include raw secrets, tokens, passwords, private keys,
Authorization header values, or raw ACME DNS-01 TXT values.

## Rollback Plan

Package rollback is the default rollback path for this baseline:

1. Stop before mutating certificate, DNS, trust-store, or device revocation
   state if package verification, audit, or install validation fails.
2. Restore the previous verified offline bundle path or symlink.
3. Re-run `package verify` and, when signed metadata is present,
   `package verify-signed` on the previous bundle.
4. Re-run the relevant `hexshield validate`, `hexshield audit`, `hexshield
   render`, or `hexshield native` command for the affected workload.
5. Do not clean up DNS-01 records, revoke certificates, rotate trust bundles, or
   change HexDNS scopes as part of package rollback unless a separate
   incident runbook explicitly requires it.

Rollback evidence for GA must include the bundle identifier, checksum status,
audit status, owner approval, and any accepted residual risk. S17C does not
provide that live rollback drill evidence.

## No-Go Items

| No-Go ID | Gate | Condition | Required closure evidence | Status |
| --- | --- | --- | --- | --- |
| NG-001 | GA-001 | Security owner has not approved the threat model and residual-risk register. | Owner signoff or accepted-risk record. | OPEN_OWNER_REVIEW |
| NG-002 | GA-002 | Product/SRE/release/support owners are not named and approved. | PRR owner signoff. | OPEN_OWNER_REVIEW |
| NG-003 | GA-003 | Live HexDNS plus step-ca DNS-01 issue/check/cleanup evidence is missing. | Redacted live lab evidence. | OPEN_QA_PENDING |
| NG-004 | GA-003 | Live token scope, Manager API endpoint, and cleanup audit evidence is missing. | dns01-only capabilities and cleanup proof. | OPEN_QA_PENDING |
| NG-005 | GA-002 | Isolated install, release signing, provenance, and rollback drill evidence is missing. | Release engineering evidence. | OPEN_QA_PENDING |
| NG-006 | GA-002 | Renewal alert and production runtime protocol evidence is missing. | SRE runtime and alert drill evidence. | OPEN_QA_PENDING |
| NG-007 | GA-004 | Docs QA and adopter walkthrough are incomplete. | Docs QA evidence. | OPEN_QA_PENDING |
| NG-008 | GA-005 | UI/client evidence-display redaction review is incomplete. | Product/UI review evidence. | OPEN_QA_PENDING |

No production no-go item is closed in S17C. A no-go item may close only with
evidence or formally accepted risk that has an owner, expiry, and mitigation.

## Security Invariants For PRR

- Production traffic must use HTTPS/TLS or mTLS.
- Plain HTTP is allowed only in explicit dev/lab profile or approved loopback
  legacy boundaries.
- HexDNS integration must use the Manager API only.
- HexShield must not call PowerDNS directly.
- HexShield must not write directly to HexDNS PostgreSQL.
- HexShield must not write zone files or zone-file outputs directly.
- HexDNS DNS-01 automation must use dns01 scopes and zone allow-lists only.
- Raw DNS-01 TXT values, tokens, passwords, Authorization header values, and
  private keys must not appear in logs, docs, tracker rows, or evidence.

## Current Decision

S17C is ready for product and SRE owner review. The current dev recommendation
is no-go for GA until the open no-go items have evidence or accepted-risk
records. This packet does not approve production launch and does not claim
`QA_FULL`.
