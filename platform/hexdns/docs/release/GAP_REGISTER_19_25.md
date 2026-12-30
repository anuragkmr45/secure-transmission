# Gap Register For Slices 19-25

Date: 2026-06-10
Version: 0.22.0-rc1

Severity definitions:

- Blocker: prevents internal UAT/demo.
- High: must be fixed before production GA or formal RC handoff.
- Medium: acceptable for UAT with disclosure; should be scheduled.
- Low: documentation, ergonomics, or completeness issue.

## Gaps

| Gap ID | Severity | Area | Description | Evidence | Impact | Recommended Fix | Owner | Suggested Next Slice |
|---|---:|---|---|---|---|---|---|---|
| GAP-19-001 | High | Release hygiene | Repository is dirty and many Slice 12-25 files are untracked or modified. | `git status --short` final output lists many modified/untracked files. | Cannot make a reproducible formal RC from an uncommitted tree. | Review, commit, and tag `0.22.0-rc1`; consider slice tags. | Release engineer | RC stabilization |
| GAP-19-002 | High | Enterprise identity | LDAP/OIDC are foundations/placeholders, disabled by default; no production external authentication flow was proven. | `identity-smoke` passes provider API checks; source shows local fallback and provider config handling, not full LDAP/OIDC login. | Production enterprise identity claims would be overstated. | Implement real LDAP bind/group resolution and OIDC auth in a future slice, with disabled-by-default compatibility. | Security/backend | Identity integration |
| GAP-19-003 | Medium | Identity persistence | Identity provider tables exist, but provider configuration appears to be stored in process memory on the server. | `identity_audit.go` uses server-held identity provider state; migration 015 creates DB tables. | Provider config may be lost on restart, depending deployment path. | Persist identity providers and group mappings through store/postgres paths or document file-only config. | Backend | Identity persistence |
| GAP-19-004 | Medium | MFA | MFA is policy/reporting placeholder only, disabled by default. | Compliance smoke passes; docs and config expose MFA status, but no TOTP/WebAuthn challenge is implemented. | MFA cannot be used for production access control. | Implement TOTP/WebAuthn or explicitly keep out of UAT claims. | Security/backend | MFA implementation |
| GAP-20-001 | High | DNSSEC | DNSSEC smoke reports `status=not_signed`; signing/key rollover not proven. | `lab-dnssec-smoke: PASS status=not_signed provider=powerdns supported=True`. | DNSSEC should not be presented as production-complete. | Add real PowerDNS signing enablement, key lifecycle, validation, and resolver trust anchor proof. | DNS/backend/agent | DNSSEC execution |
| GAP-21-001 | High | Secure DNS | DoT/DoH are planned/rendered only; DoQ is unsupported. | `lab-secure-dns-smoke: PASS ... dot=planned doh=planned doq=DOQ_UNSUPPORTED_DOCUMENTED`. | Secure transport feature is not live serving. | Add live dnsdist/Unbound secure listener proof or keep as foundation. | DNS/agent | Secure DNS execution |
| GAP-22-001 | Medium | Release signing | Offline/RC bundle verification is checksum-only by default; production signing disabled. | `verify-bundle: signature disabled, checksum-only validation PASS`. | Tamper evidence is weaker than production signing. | Enforce explicit production signing key workflow for release artifacts. | Release/security | Release signing |
| GAP-24-001 | Medium | Frontend API mode | Frontend API mode still uses mock fallback values where query data is absent. | `queries.ts` provides `mockValue` fallback; frontend docs note remaining gaps. | Demo may silently show placeholder data for some panels. | Separate "no API data" states from mock-mode data in API mode for critical panels. | Frontend | Frontend hardening |
| GAP-24-002 | Medium | Frontend smoke | Standalone `frontend-api-smoke` skips authenticated endpoint checks unless `HEXDNS_SMOKE_TOKEN` is set. | Escalated run passed but printed `HEXDNS_SMOKE_TOKEN not set; skipping authenticated endpoint checks`; `fullstack-smoke` covers authenticated checks separately. | Standalone smoke is weaker than fullstack smoke. | Either have frontend-api-smoke bootstrap/login or document it as public/API-build smoke only. | Frontend/devops | Frontend smoke hardening |
| GAP-25-001 | Medium | Support secret scan | `support-secret-scan` skipped when no local `.hexdns-support` directory exists. | `rc-validate` output: skipped; support bundle smoke still created sanitized bundle through API. | Final support artifact redaction depends on smoke path, not local support-dir scan. | Make support-bundle-smoke export a local sanitized artifact and scan that artifact. | Backend/devops | Support redaction |
| GAP-25-002 | Medium | Production installer | Installer and HA runbooks remain dry-run/planning foundations. | Installer smokes print `execution=false` and dry-run plans. | Do not claim remote production orchestration. | Add guarded execution in later production installer phase. | Platform/devops | Installer execution |
| GAP-25-003 | Low | Host/platform | Docker emitted Apple Silicon platform warnings for Unbound image. | Multiple lab smokes emitted `linux/amd64` on `linux/arm64/v8` warning. | Non-fatal but noisy and could hide future platform differences. | Pin or document platform for lab images on Apple Silicon. | Devops | Lab polish |
| GAP-25-004 | Low | Release tags | No `slice-*` tags exist. | `git tag --list 'slice-*'` returned no output. | Harder to compare slices historically. | Tag verified milestones or use annotated release tags. | Release engineer | Release hygiene |

## UAT Blocking Assessment

No blocker-level gaps were found for internal UAT/demo after `make rc-validate` passed.

High and medium gaps must be disclosed in UAT materials. They are production-readiness gaps, not current demo blockers.
