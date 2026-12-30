# Ship Readiness Matrix

| Area | Status | Validation |
| --- | --- | --- |
| OpenAPI contract | Ready for frontend RC | `make api-contract-smoke` |
| Golden API fixtures | Ready for frontend RC | `make frontend-contract-fixtures` and `make api-contract-smoke` |
| Version consistency | Required | root `VERSION`, `hexdns-manager version`, `hexdns-agent version`, console settings |
| Manager build | Required | `make build-manager` |
| Agent build | Required | `make build-agent` |
| Frontend build/lint | Required | `make frontend-build`, `make frontend-lint` |
| Frontend API integration | Required | `make frontend-api-smoke`, `make fullstack-smoke` |
| Unit tests | Required | `make test` |
| Lint/vet | Required | `make lint` |
| DNS lab | Required | `make lab-dns-smoke` |
| Workflow/rollback | Required | `make lab-workflow-smoke`, `make lab-rollback-smoke` |
| Agent lifecycle | Required | `make lab-agent-smoke`, `make lab-agent-secure-smoke` |
| Service health | Required | `make lab-service-health-smoke` |
| Secure DNS foundation | Required | `make lab-secure-dns-smoke` |
| Backup/restore/support | Required | `make backup-smoke`, `make restore-plan-smoke`, `make support-bundle-smoke` |
| Observability/acceptance | Required | `make observability-smoke`, `make acceptance-smoke` |
| Security/compliance | Required | `make security-hardening-smoke`, `make compliance-smoke`, `make secret-scan` |
| HA topology and TSIG | Required | `make lab-ha-smoke`, `make lab-tsig-transfer-smoke`, `make lab-failover-smoke` |
| DNSSEC foundation | Required | `make lab-dnssec-smoke` |
| Offline bundle | Required | `make offline-bundle`, `make verify-offline-bundle` |
| RC bundle | Required | `make rc-bundle` |
| Redaction scans | Required | `make secret-scan`, `make bundle-secret-scan`, `make support-secret-scan` |
| Demo/UAT path | Required | `make rc-demo-smoke` |

Use `make rc-validate` for the release-candidate gate. Use `HEXDNS_RC_VALIDATE_MODE=static make rc-validate` when Docker lab runtime is intentionally unavailable.
