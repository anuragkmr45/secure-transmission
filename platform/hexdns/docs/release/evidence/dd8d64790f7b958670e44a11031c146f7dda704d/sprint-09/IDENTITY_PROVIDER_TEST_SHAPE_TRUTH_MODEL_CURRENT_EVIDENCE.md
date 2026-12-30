# Identity Provider Test Shape Truth Model Evidence

Date: 2026-07-30T21:26:09+05:30

Source commit: `228bc83b9f7a67c5a7b0c45a30ece4fa0ad800c5`

## Scope

Manager identity-provider test results now report enabled LDAP/OIDC configuration checks as `shape_validated` instead of `validated` when no external bind/auth flow is executed.

The endpoint still accepts enabled provider configuration for local shape checks, still fails missing required LDAP/OIDC connection fields, and still reports disabled providers as skipped. It no longer implies live enterprise-provider authentication acceptance from a configuration-only check.

## Regression

Expected-red focused Dockerized regression:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestIdentityProviderTestDoesNotOverclaimExternalValidation -count=1 -v
```

Result before implementation: failed because enabled LDAP provider testing returned `status="validated"` even though the response message said the external bind/auth flow was not executed.

Focused pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestIdentityProviderTestDoesNotOverclaimExternalValidation -count=1 -v
```

Adjacent identity/compliance pass after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(IdentityProviderTestDoesNotOverclaimExternalValidation|IdentityProvidersAndAuditAnchoring|IdentityProviderPostEndpointsRejectUnsupportedQueryBeforeMutation|IdentityProviderMutationsRejectMachinePrincipalBeforeMutation|AuditIntegrityAndCompliance|ComplianceSummaryMFAEnabledRemainsReadinessPlaceholder)' -count=1 -v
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

Post-sync gates after evidence, tracker and active-index refresh:

```sh
make docs-check
make fmt-check
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make secret-scan
make contract-check-strict
make tracker-check
```

HexShield candidate SHA-256 remained unchanged:

```text
297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Source Hashes

```text
22c78286003e3f57ddb647f0e3c09ea5c6927cb787db61444ed6003cf79624fe  services/manager-api/internal/api/identity_audit.go
b6e0753991b6e8945690b4218a5deef046ab69f347e5c17877d35116552aaeb5  services/manager-api/internal/api/security_test.go
```

## Non-Claims

This is bounded HDNS-CODEX-M3 Manager identity-provider truth-model hardening only. It does not implement LDAP bind/login, enterprise OIDC login acceptance beyond existing bounded BFF/OIDC work, provider role/group mapping, production identity-provider acceptance, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness.
