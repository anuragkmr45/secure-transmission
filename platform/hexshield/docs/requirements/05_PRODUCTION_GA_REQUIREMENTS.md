# 05 - Production GA Requirements

Product: HexShield
Last updated: 2026-06-18
Status: Draft GA gate checklist

## 1. Purpose

This document defines the production-readiness and General Availability gates for HexShield. The product should not be declared GA merely because the CLI works. GA requires security validation, operational ownership, auditability, documentation, upgrade/rollback, disaster recovery, and successful pilot deployments.

## 2. GA decision model

| Gate | Required for GA? | Owner | Evidence |
|---|---:|---|---|
| Product scope locked for GA | Yes | Product owner | GA scope document and deferred backlog |
| Threat model completed | Yes | Security + architecture | threat model reviewed and risks tracked |
| Security profile policy approved | Yes | Security | policy version signed off |
| Existing DNS integration validated | Yes | Platform/DNS owner | read-only validation + TXT DNS-01 test |
| Private CA production design approved | Yes | Platform/security | offline root + online intermediate runbook |
| Certificate renewal tested | Yes | SRE | renewal test with failure/alert scenario |
| Runtime protocol tests passed | Yes | QA/engineering | browser, API, mTLS, DB, Valkey, MinIO, messaging, legacy sidecar |
| Audit/CI gate integrated | Yes | Platform | sample repos fail insecure configs |
| Offline installer tested | Yes | Release engineering | install in isolated environment |
| Observability live | Yes | SRE | dashboards and alerts |
| Incident runbooks approved | Yes | SRE/security | expiry, CA outage, compromised cert, DNS failure, proxy misconfig |
| Rollback plan tested | Yes | Release engineering | rollback exercise report |
| Pilot completed | Yes | Product/SRE | signage pilot success report |

## 3. Production readiness checklist

### 3.1 Security

- [ ] TLS policy disables SSLv2, SSLv3, TLS 1.0, TLS 1.1.
- [ ] TLS 1.3 is default; TLS 1.2 fallback requires exception.
- [ ] mTLS required for `mtls-service`, `mtls-device`, `legacy-sidecar` network hop.
- [ ] Hostname verification cannot be disabled in production.
- [ ] No production config allows `http://` except loopback/local pod for legacy wrapping.
- [ ] DNS-01 automation limited to `_acme-challenge.*` TXT.
- [ ] Private keys are never logged.
- [ ] Reused device/service private keys are detected.
- [ ] Threat model completed and mitigations tracked.
- [ ] Third-party component licenses reviewed.

### 3.2 Reliability

- [ ] Certificate renewal happens before alert threshold.
- [ ] Failed renewal emits critical alert before expiry risk.
- [ ] Existing runtime traffic survives CA unavailability while certs remain valid.
- [ ] Proxy/app reload tested for supported deployment modes.
- [ ] DNS adapter failure modes documented.
- [ ] Backoff and retry policies defined for CA/DNS operations.

### 3.3 Operations

- [ ] Dashboards show cert expiry, renewal success/failure, audit status, profile adoption, CA health, DNS adapter health.
- [ ] Runbooks exist for CA outage, DNS outage, expired cert, compromised cert, bad policy release, broken proxy render, device revocation.
- [ ] Support ownership and escalation defined.
- [ ] Logs include request IDs and service identity without leaking secrets.
- [ ] Backup/restore tested for CA and product state.
- [ ] Air-gap install/upgrade/rollback tested.

### 3.4 Engineering quality

- [ ] Unit test coverage target met for policy engine and schema.
- [ ] Integration tests run with step-ca, fake DNS, Envoy, NGINX, HAProxy, stunnel.
- [ ] Golden tests exist for generated configs.
- [ ] Static analysis, dependency scanning, secret scanning, and SBOM generation are part of CI.
- [ ] Release artifacts are signed and verifiable offline.
- [ ] Documentation examples are tested.

## 4. Pilot acceptance scenarios

| Scenario | Acceptance requirement |
|---|---|
| Browser to API | HTTPS/TLS cert issued by internal CA; browser/client trusts CA; SAN matches DNS |
| Signage device to API | device mTLS cert required; revoked test device is denied |
| API to PostgreSQL | `sslmode=verify-full`; plaintext DB connection fails |
| API to Valkey | non-TLS port disabled; TLS client succeeds |
| API to MinIO | HTTPS endpoint required; HTTP endpoint rejected in prod config |
| Realtime messaging | NATS/MQTT mTLS profile validated |
| Legacy app | plaintext listener only on loopback; sidecar mTLS over network |
| Kubernetes service | cert-manager issues cert; trust-manager distributes CA bundle |
| Audit failure | intentionally insecure config fails CI with clear remediation |

## 5. SLOs and operational targets

| Area | Target |
|---|---|
| Certificate renewal success | >= 99.9% before expiry threshold |
| Certificate expiry incident | 0 Sev-1/Sev-2 after GA |
| Audit false positive rate | < 5% after first month GA |
| CLI validation latency | < 2 seconds for standard repo config |
| Render latency | < 10 seconds for standard target set |
| CA/DNS adapter error detection | alert within 5 minutes |
| Offline install success | repeatable from signed bundle with no external calls |

## 6. No-go criteria

Do not launch GA if any of these are true:

- Production profile can enable SSL or TLS 1.0/1.1.
- Developers can disable verification in production without exception tracking.
- DNS adapter requires broad write access to all records for ACME.
- Certificate renewal has not been tested end-to-end.
- No runbook exists for compromised device certificate.
- Audit cannot detect exposed plaintext service ports.
- Offline install has not been tested in an isolated environment.
- Pilot service owners cannot operate or troubleshoot the generated configs.
