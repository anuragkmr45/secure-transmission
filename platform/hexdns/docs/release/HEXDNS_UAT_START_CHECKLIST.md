# HexDNS UAT Start Checklist

Date: 2026-07-08 IST

## Required Before UAT Session

- Confirm the presenter understands this is an internal UAT/demo build, not production GA.
- Keep `docs/release/HEXDNS_GOAL_MODE_FINAL_REPORT.md` and `docs/release/HEXDNS_FEATURE_MATURITY_MATRIX.md` available during the session.
- Run `make rc-validate` or attach the 2026-07-08 PASS output.
- Run `make lab-down` before starting from a clean lab.
- Confirm `docker ps --format '{{.Names}}'` is empty before the demo.
- Prepare a local lab admin password outside git and screenshots.
- Do not expose local `.env`, cert private keys, enrollment tokens, TSIG secrets, API keys, or generated support bundles unless sanitized.

## Recommended UAT Flow

1. Start clean lab.
2. Show version `0.22.0-rc3` and explain the HexDNS target-name transition.
3. Login to the Admin Console in API mode.
4. Show overview, ops status, metrics, and alerts.
5. Show zones and records, then perform a lab-safe DNS create/search flow.
6. Show workflow request, guarded execution, and rollback evidence.
7. Show fleet/node health and agent foundation behavior.
8. Show topology, replication, TSIG custody status, HA/failover evidence.
9. Show backup, restore planning, encrypted backup status, and support bundle sanitization.
10. Show security/compliance, audit integrity, identity foundation, DNSSEC foundation, and secure DNS foundation.
11. Switch to mock mode for role-specific UI walkthroughs.
12. End with known limitations and no-production-GA statement.

## Must Disclose

- Production installer execution is not complete.
- Production service reload/apply is not certified.
- Restore execution is guarded and not production-certified.
- OIDC has a bounded disabled-by-default code/test path and durable subject binding, but no live provider/lifecycle acceptance; LDAP/MFA remain foundations.
- DNSSEC is not production signing/rollover ready.
- Secure DNS is not live production transport proof.
- HA orchestration is lab/planning evidence, not production remote orchestration.
- Key custody/KMS/HSM is not production-complete.
- Scale, soak, performance, and chaos evidence is missing.
- Product rename to HexDNS is not complete across code/env/images/bundles.

## UAT Stop Conditions

- Any raw secret appears in UI, docs, logs, support bundles, or screenshots.
- Any dangerous operation is enabled outside the intended lab/dev guard.
- Docker lab cannot be cleaned down.
- E2E or RC validation failures are presented without a matching waiver.
- A participant asks for production deployment sign-off; this build is not approved for that claim.
