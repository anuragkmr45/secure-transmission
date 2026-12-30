# HexShield Threat Model

> Historical scope notice (2026-08-03): this S17B review is retained as
> historical evidence. The current full-product model, including BFF/OIDC,
> API/OPA, xDS/SDS, PostgreSQL, workers, recovery, containers, and release
> boundaries, is `docs/security/THREAT_MODEL.md`; its asset and interface detail
> is in `docs/security/TRUST_BOUNDARIES.md` and
> `docs/security/ATTACK_SURFACE.md`. Do not use this older document alone as
> current implementation or runtime proof.

Status: S17B dev review complete; external security owner signoff pending.

This threat model covers the HexShield GA surface implemented through S17A.
It is a review artifact for security owners, not a claim of `QA_FULL`.

## Scope

In scope:

- `hexshield.yaml` policy and environment overlays
- HTTPS/TLS and mTLS policy enforcement
- private CA and step-ca private ACME configuration
- HexDNS DNS-01 Manager API adapter boundary
- DNS/SAN validation and certificate material inspection
- proxy, Kubernetes, and native TLS renderers
- device identity and targeted denylist model
- audit evidence and secret redaction
- offline/air-gap package creation and verification
- GA evidence handling

Out of scope for S17B:

- live HexDNS plus step-ca E2E execution
- live security owner signoff
- production pilot signoff
- vulnerability management process ownership
- runtime agent implementation
- release signing implementation

## Assets

| Asset | Security objective |
| --- | --- |
| Private keys | Never logged, never printed, least-privilege filesystem permissions, unique per identity. |
| CA trust bundles | Distributed intentionally, validated for public material only, never mixed with private keys. |
| Certificates | Correct DNS SAN/URI SAN identity, short lifetime, renewal and expiry visibility. |
| DNS-01 TXT values | Write-only to HexDNS Manager API, redacted from logs/errors/evidence. |
| HexDNS service token | Narrow dns01 scopes and zone allow-list only; never logged. |
| `hexshield.yaml` | Policy source of truth; production unsafe knobs rejected. |
| Generated configs | Deterministic and auditable; no verification bypasses or production plaintext. |
| Offline bundles | Local-only creation and verification; checksums and SBOM included. |
| GA evidence | Machine-readable, redacted, and unable to claim QA completion without signoff. |

## Trust Boundaries

| Boundary | Primary threats | Required controls |
| --- | --- | --- |
| Developer repo to CI | insecure config committed, unsafe exception hidden | schema validation, audit CI gate, tracker evidence, review. |
| HexShield to HexDNS | broad DNS mutation, challenge leakage, wrong backend path | Manager API only, no PowerDNS access, no HexDNS PostgreSQL access, no zone-file writes, dns01 scopes only, `_acme-challenge.*` TXT only, idempotency, redaction. |
| HexShield to private CA | unauthorized issuance, weak trust root, wrong SAN | step-ca config validation, HTTPS/mTLS transport, trust bundle validation, DNS/SAN checks. |
| CLI/output to operator evidence | secret disclosure, raw TXT disclosure | central redaction, secret scan, evidence validator. |
| Cert material to filesystem | private key exposure, weak permissions | key permission checks, no private-key reads for output, trust bundle material checks. |
| Generated proxy/native config to runtime | plaintext exposure, disabled verification | render tests, native TLS helpers, production policy rejection. |
| Device to gateway | stolen device identity, global rotation blast radius | per-device identity, mTLS, short lifetimes, targeted denylist. |
| Offline package to air-gap install | tampered artifacts, missing dependency, external call | checksums, SBOM, local-only verification, runbook gates. |

## STRIDE Review

| Threat ID | STRIDE | Threat | Existing mitigation | Residual risk |
| --- | --- | --- | --- | --- |
| TM-001 | Spoofing | Service presents a certificate for the wrong DNS name or workload identity. | Production policy requires verification; transport and renderers require SAN verification and mTLS where profiled. | QA must still prove live runtime identity verification in S17D. |
| TM-002 | Spoofing | Device certificate is stolen and reused. | S16 per-device identity and targeted denylist; S10 certificate material inspection. | Live service-path enforcement remains QA pending. |
| TM-003 | Tampering | DNS automation mutates non-ACME records or broad zones. | HexDNS Manager API-only adapter, dns01 scopes, zone allow-list, TXT-only `_acme-challenge.*`. | Live HexDNS capabilities evidence remains S17D. |
| TM-004 | Tampering | Generated proxy/native config weakens TLS or disables verification. | Render/native tests, audit generated-file scanner, production unsafe knob rejection. | Live syntax/runtime validation of all target binaries remains QA pending. |
| TM-005 | Repudiation | Operator cannot prove which DNS-01 challenge was presented or cleaned up. | Adapter evidence preserves `challenge_fqdn`, idempotency keys, and HexDNS audit expectation. | Live audit correlation remains S17D. |
| TM-006 | Information disclosure | Raw DNS-01 TXT value, bearer token, password, or private key appears in logs or evidence. | Central redaction, secret scan, GA evidence validator, CLI tests. | Future integrations must keep using shared redaction paths. |
| TM-007 | Information disclosure | Private key file is exposed through weak permissions or accidental trust-bundle mixing. | S10 key permission and trust-bundle checks; output redacts key paths/material. | OS trust-store installation is not implemented and needs later review. |
| TM-008 | Denial of service | Certificate expires or renewal fails silently. | Renewal metadata, audit checks, package metrics foundation. | Production alerting and live renewal drill remain S17C/S17D. |
| TM-009 | Denial of service | CA or DNS outage blocks new issuance. | Dry-run failure modes and cleanup behavior; existing certs remain valid by design. | Backoff/retry and live outage drills remain QA pending. |
| TM-010 | Elevation of privilege | Developer disables TLS verification or enables plaintext in production. | Config policy rejects HTTP, insecure verification, legacy TLS, and weak native TLS settings. | Exception workflow and approvals remain S17C work. |
| TM-011 | Elevation of privilege | HexDNS token grants full record or zone admin permissions. | Adapter rejects broad capabilities; docs require dns01-only scopes. | Live token-scope evidence remains S17D. |
| TM-012 | Supply chain | Air-gap bundle is tampered with or incomplete. | S14 checksum/SBOM/verify workflow and local-only package checks. | Release signing and isolated install drill remain S17C. |
| TM-013 | Interoperability | PQ TLS experiment breaks production clients. | PQ profile is isolated and requires explicit governance. | PQ experiments remain non-GA until separately approved. |

## No P0/P1 Gap Review

The S17B dev review found no untracked P0/P1 security gap in the documented
implementation baseline. Remaining P0/P1-class work is tracked as QA or later
sub-slice evidence:

- live HexDNS plus step-ca E2E proof: S17D
- production readiness and exception process: S17C
- threat model security owner signoff: S17B QA
- docs QA and adopter walkthrough: S17E
- UI/client evidence display review: S17F
- release signing and isolated install drill: S17C/S17D

## Security Owner Review Checklist

- [ ] Confirm trust boundaries match the production deployment.
- [ ] Confirm no P0/P1 threat is accepted without an owner, expiry, and mitigation.
- [ ] Confirm HexDNS integration remains Manager API-only.
- [ ] Confirm DNS-01 service accounts use only dns01 scopes and zone allow-lists.
- [ ] Confirm private keys and DNS-01 TXT values are absent from evidence.
- [ ] Confirm production traffic requires HTTPS/TLS or mTLS.
- [ ] Confirm live S17D E2E evidence is required before GA.

## Current Decision

S17B is ready for security owner review. It is not a GA approval and does not
claim `QA_FULL`.
