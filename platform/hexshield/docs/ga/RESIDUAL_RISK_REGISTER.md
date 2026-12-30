# Residual Risk Register

> Historical scope notice (2026-08-03): this register is retained for the S17B
> review. The canonical current register is
> `docs/security/RESIDUAL_RISK_REGISTER.md`, backed by individual
> `evidence/security/findings/HS-SEC-*.json` records. No entry in either register
> is accepted without the authorized-role evidence described below.

Status: S17B dev review complete; security owner acceptance pending.

This register tracks residual risk after the S0-S17A implementation baseline.
It does not approve GA and does not claim `QA_FULL`.

## Risk Status Values

- `OPEN_QA_PENDING`: mitigation exists in design/dev evidence, but QA/e2e/manual evidence is pending.
- `OPEN_OWNER_REVIEW`: requires named owner review before closure.
- `DEFERRED_NON_GA`: explicitly outside GA, isolated from production defaults.
- `ACCEPTED`: allowed only after owner signoff evidence exists.

No risk is currently marked `ACCEPTED`.

## Register

| Risk ID | Severity | Area | Residual risk | Current mitigation | Required closure evidence | Status |
| --- | --- | --- | --- | --- | --- | --- |
| RR-001 | P0 | HexDNS DNS-01 | Live token may be over-scoped or routed outside Manager API if deployed incorrectly. | Adapter and docs require Manager API-only, dns01 scopes, zone allow-list, no PowerDNS/PostgreSQL/zone-file access. | S17D live capabilities evidence showing dns01-only scopes and Manager API endpoints. | OPEN_QA_PENDING |
| RR-002 | P0 | step-ca ACME | Certificate issuance has not been proven end-to-end against live step-ca plus HexDNS. | S8/S9 config and dry-run flow validate shape without issuing certs. | S17D live DNS-01 issue/check/cleanup evidence with redacted audit output. | OPEN_QA_PENDING |
| RR-003 | P0 | Secret handling | Future integrations could bypass redaction and leak raw TXT values or tokens. | Central redaction, secret scan, CLI tests, GA evidence validator. | Security owner review plus continued CI secret-scan gate. | OPEN_OWNER_REVIEW |
| RR-004 | P0 | Private keys | Release does not yet implement OS trust-store install, key generation, or HSM/device enrollment. | S10/S16 inspect/planning avoids reading or printing key material and requires unique private material. | Device enrollment QA and private-key lifecycle review. | OPEN_QA_PENDING |
| RR-005 | P1 | Runtime TLS | Some live proxy/native/runtime paths have not been exercised with real services. | Render/native helpers and audit checks reject unsafe generated config. | S17C/S17D runtime protocol and generated-config corpus evidence. | OPEN_QA_PENDING |
| RR-006 | P1 | Offline install | Offline bundle is locally created and locally signed-verifiable, but isolated install and production release-signing authority approval are not complete. | S14 checksum/SBOM/local verify workflow plus local signed release-attestation verification. | S17C isolated install, production signing approval, rollback, and support evidence. | OPEN_QA_PENDING |
| RR-007 | P1 | Certificate renewal | Renewal metadata exists, but live renewal/failure alert drill is pending. | S10 expiry/renewal health and S15 audit evidence. | S17C/S17D renewal and alert drill evidence. | OPEN_QA_PENDING |
| RR-008 | P1 | Device revocation | Targeted denylist model exists, but live gateway enforcement is not proven. | S16 per-device identity and denylist check. | S17D or later pilot evidence showing one revoked device blocked. | OPEN_QA_PENDING |
| RR-009 | P2 | PQ crypto-agility | PQ TLS is experimental and untested for production interoperability. | PQ profile is isolated from production defaults and requires governance. | Separate experimental lab report before any production use. | DEFERRED_NON_GA |

## P0/P1 Accounting

All P0/P1 risks above are tracked with closure evidence and remain open until
the relevant S17 sub-slice or owner review supplies evidence. The historical
S17B review found no other item in its then-current scope; that statement is not
current accounting. SEC-M1 opened additional items tracked in the canonical
security register and `HS-SEC-*` evidence.

## Acceptance Rules

A risk may move to `ACCEPTED` only when the evidence packet includes:

- named owner
- acceptance date
- expiration or review cadence
- mitigation or compensating control
- link to redacted evidence file

Risk acceptance evidence must not include raw secrets, tokens, passwords,
private keys, Authorization header values, or raw ACME DNS-01 TXT values.
