# Security Support Summary Redaction Guard Evidence

Date: 2026-07-30T20:35:49+05:30

Source commit: `d27aa65a5cbd5e697cab6b0634fb72bddf51c427`

## Scope

Manager support-bundle generation now writes bounded security projections for:

- `security/compliance-summary.json`
- `security/audit-integrity.json`
- `security/break-glass.json`

The support archive preserves policy status, fixed policy windows, provider counts, provider type/status counts, MFA status, audit integrity counts/status, backup encryption status, break-glass status/timestamps, signing counts, TSIG custody counts, node certificate counts and gap/decision counts.

It drops raw identity provider rows, provider URLs, LDAP base/bind DNs, group mapping names, warning text, audit integrity message text, last audit hash material, broken audit event IDs and break-glass actor identity before support archive creation.

## Regression

Expected-red focused Dockerized regression:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestSupportBundleSecuritySummaryDropsProviderAndBreakGlassText -count=1 -v
```

Result before implementation: failed because generated `security/compliance-summary.json` exposed raw `identity.providers`, provider URL/DN/group-mapping fields, warning/message fields, `lastVerifiableHash`, `activatedBy`, and retained free-form provider/break-glass marker text.

Focused pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestSupportBundleSecuritySummaryDropsProviderAndBreakGlassText -count=1 -v
```

Adjacent pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(SupportBundleSecuritySummaryDropsProviderAndBreakGlassText|SupportBundle.*Summary|AuditIntegrityAndCompliance|IdentityProvidersAndAuditAnchoring|BreakGlass|AuditCompliance)' -count=1 -v
```

Manager subsystem gate:

```sh
make test-manager
```

Source gates before evidence sync:

```sh
make fmt-check
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make secret-scan
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

HexShield candidate SHA-256 remained unchanged:

```text
297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Source Hashes

```text
b4de265c2761e398657ecf586f9ec6b4a8fff204887e3117a7bc281bd76dd787  services/manager-api/internal/api/backup.go
f45874cc2743f0a3b663815c21aa30cb56fc79f55565ad0dbc30d5bd5febd8da  services/manager-api/internal/api/backup_test.go
```

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle security-summary redaction hardening only. It does not prove PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, production identity-provider acceptance, production break-glass ceremony, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness.
