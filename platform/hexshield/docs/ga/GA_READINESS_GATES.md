# Production GA Readiness Gates

S17 was split into smaller readiness sub-slices because one `next` run cannot
honestly complete threat review, PRR, live HexDNS plus step-ca E2E evidence,
docs QA, and UI/client review.

## S17 Sub-Slices

| Slice | Scope | Status |
| --- | --- | --- |
| S17A | GA gate framework, redacted evidence template, and validator | DEV verified |
| S17B | Threat model review and residual-risk register | DEV verified; owner signoff pending |
| S17C | Production readiness review and go/no-go checklist | DEV verified; PRR owner signoff pending |
| S17D | Live HexDNS plus step-ca DNS-01 E2E evidence | Blocked; network readiness levels defined |
| S17E | Documentation finalization and adopter walkthrough | DEV verified; human QA signoff pending |
| S17F | Client/UI reflection and dashboard evidence requirements | DEV verified; product owner signoff pending |

`QA_FULL` must not be claimed for any gate until the corresponding QA/e2e/manual
evidence exists.

## Required Gates

| Gate | Required evidence | No-go examples |
| --- | --- | --- |
| GA-001 Threat model review | approved threat model, accepted residual-risk register, P0/P1 security gap review | untracked P0/P1 risk, unclear TLS/mTLS boundary, unclear private-key handling |
| GA-002 Production readiness review | PRR checklist, ownership model, support and rollback plan, go/no-go record | no owner, no rollback path, unsupported air-gap install path |
| GA-003 E2E HexDNS and step-ca proof | dns01-only capabilities, issue/check/cleanup evidence, audit evidence, cleanup proof | direct PowerDNS/PostgreSQL/zone-file access, raw TXT leakage, broad DNS permission, production HTTP |
| GA-004 Docs finalization | requirements traceability, runbook QA, air-gap walkthrough | docs instruct insecure TLS, broad DNS permissions, or raw secret handling |
| GA-005 Client and UI reflection | HexDNS UI impact, HexShield dashboard needs, redacted evidence display requirements | UI displays raw TXT values, tokens, passwords, or private keys |

## Evidence Template

The S17A evidence template is:

```text
evidence/ga-readiness/ga-readiness.template.json
```

Validate it with:

```bash
node scripts/ga-readiness-check.js evidence/ga-readiness/ga-readiness.template.json
```

The validator checks:

- all required GA gates exist
- gate statuses use known values
- `QA_FULL` has evidence files and signoff
- evidence strings do not contain secret-like values
- document-level `QA_FULL` is not claimed
- GA-003 cannot claim `QA_FULL` below `L4`
- localhost and `host.docker.internal` cannot be promoted to production network
  readiness

## GA-003 Network Readiness Levels

| Level | Name | Meaning | GA impact |
| --- | --- | --- | --- |
| L0 | localhost | Developer smoke only | S17D remains `BLOCKED`; no production network claim |
| L1 | lab non-local | Lab network proof only; `host.docker.internal` stops here | S17D can be `DEV_PARTIAL`, but not production/network GA |
| L2 | airgap network | Real non-loopback IP or internal DNS reachable from a separate host, container, or network namespace | Network proof can pass; production secure remains pending |
| L3 | production secure | HTTPS or mTLS internal FQDN proof | Production secure network proof can pass; full certificate E2E remains pending |
| L4 | full E2E | HexShield + HexDNS + step-ca DNS-01 certificate issuance proof | Full S17D E2E can pass subject to QA evidence/signoff |

`127.0.0.1` must never be used as production network readiness. `host.docker.internal`
is lab non-local evidence only and must never be used as production whole-airgap
readiness. L4 requires actual step-ca certificate issuance.

Latest S17D L3 diagnostic, recorded on 2026-06-19, consumed a secure handoff for
`https://hexdns-manager.lab.internal:8443` from a Docker client on `lab_lab`.
HexShield direct Manager API and adapter flows reached HexDNS over
HTTPS/mTLS with the handoff trust bundle and client certificate/key; Node TLS
verified the server certificate/SAN for `hexdns-manager.lab.internal`.
Capabilities, present, check, and cleanup passed with equivalent non-secret
payload fields. L4 remains pending until actual step-ca DNS-01 certificate
issuance exists.

## Security Invariants

- Production traffic must use HTTPS/TLS or mTLS.
- HexDNS integration must use the Manager API only.
- HexShield must never call PowerDNS directly.
- HexShield must never write directly to HexDNS PostgreSQL.
- HexShield must never write zone files directly.
- HexShield must not require broad DNS admin permissions.
- HexDNS DNS-01 adapter must use only dns01 scopes and zone allow-lists.
- Raw ACME DNS-01 TXT values, tokens, passwords, and private keys must not appear
  in logs, errors, docs examples, tracker evidence, or GA evidence.

## Current S17A Limit

S17A creates the readiness framework only. It does not perform live QA, does not
issue a certificate, does not call HexDNS or step-ca, and does not close GA.

## Current S17B Limit

S17B creates the threat model and residual-risk register:

```text
docs/ga/THREAT_MODEL.md
docs/ga/RESIDUAL_RISK_REGISTER.md
evidence/ga-readiness/ga-001-threat-model-review.json
```

S17B does not provide external security owner signoff and does not close
`GA-001` as `QA_FULL`.

## Current S17C Limit

S17C creates the production readiness review packet:

```text
docs/ga/PRODUCTION_READINESS_REVIEW.md
docs/ga/GO_NO_GO_RECORD.md
evidence/ga-readiness/ga-002-production-readiness-review.json
```

S17C does not provide product, SRE, security, release, or support owner signoff.
It does not perform release signing, isolated install, live rollback, renewal,
or live HexDNS plus step-ca E2E drills, and it does not close `GA-002` as
`QA_FULL`.

## Current S17D Limit

S17D currently has handoff validation and lab transport support, but the live
HexDNS Manager API endpoints were not reachable from this workspace and
step-ca is missing. The current network readiness level is `NONE`; `L0` and
`L1` attempts failed, `L2` through `L4` are pending.

## Current S17E Limit

S17E creates the human QA execution runbook:

```text
docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md
evidence/features/GA-004.json
```

S17E does not provide human QA signoff. It defines the execution order,
evidence package, redaction rules, signoff rules, and external gates required
for human QA to proceed. Validate the document shape with:

```bash
npm run qa:human:readiness
```

## Current S17F Limit

S17F creates the client/UI QA reflection:

```text
docs/ga/CLIENT_UI_QA_REFLECTION.md
docs/development/NODE_SDK_DEFERRED_SCOPE.md
evidence/features/GA-005.json
```

S17F does not add a new interactive frontend console and does not provide
product-owner signoff. The current dashboard remains server-rendered by the
API service and includes server-posted operator forms; browser-side JavaScript
does not call internal runtime services directly.
