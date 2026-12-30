# Goal Mode Documentation Inventory

Date: 2026-07-08
Repository: `/Users/anuragkumar/Desktop/hexdns`
Branch: `main`
Version: `0.22.0-rc3`
Goal mode phase: Phase 1

## Executive Summary

The documentation set describes a broad on-prem / air-gapped DNS management product that is internally UAT/demo ready with limitations, but explicitly not production GA ready.

The repository is still branded as HexDNS Airgap across source documentation, examples, scripts, dashboards, package paths, env vars, and generated bundle names. The goal objective says the target product name is HexDNS. A scoped source-tree scan found no `HexDNS`, `Hexdns`, or `hexdns` references outside the repository path itself. This is a product naming gap and needs a staged rename plan before broad changes.

The strongest documented evidence is:

- Manager API, agent, lab DNS stack, HA lab, backup/support, observability, security/compliance foundations, and frontend API mode have UAT/lab evidence.
- Playwright browser tests prove API mode makes real `/api/v1` calls, mock mode stays isolated, exposed mutations carry `Idempotency-Key`, major routes render, role UI gates work, and rendered UI avoids raw secrets.
- Release docs repeatedly state internal UAT/demo is GO with limitations.

The strongest documented production gaps are:

- Production installer execution.
- Production service reload / desired-state apply certification.
- Restore execution and encrypted restore custody.
- Enterprise identity runtime and MFA.
- DNSSEC production signing and rollover.
- Live secure DNS DoT/DoH proof and DoQ scope decision.
- Production HA orchestration / failover execution.
- Key custody/KMS/HSM ceremonies.
- Performance, scale, soak, and chaos testing.
- Legal-complete SBOM/license/vulnerability/release attestation.

No code changes were made before this inventory.

## Inventory Commands

Raw documentation command from the objective:

```bash
find . -type f \( -name "*.md" -o -name "*.txt" -o -name "*.yaml" -o -name "*.yml" -o -name "*.json" \) | sort
```

Result count: 3,367 files.

The raw set includes generated release/offline bundles, local Playwright artifacts, frontend dependencies, and work directories:

| Top-level path | Count |
|---|---:|
| `.hexdns-airgap-bundles` | 1,073 |
| `.hexdns-airgap-work` | 11 |
| `.hexdns-rc-bundles` | 288 |
| `.playwright-mcp` | 1 |
| `hexdns-console` | 1,794 |
| `deploy` | 22 |
| `docs` | 150 |
| `examples` | 8 |
| `kt` | 8 |
| `licenses` | 2 |
| `scripts` | 5 |
| `services` | 3 |
| root product docs / support files | 0 |

Primary source documentation command, excluding generated/dependency/runtime artifacts:

```bash
find . \( -path './.git' -o -path './hexdns-console/node_modules' -o -path './.hexdns-airgap-bundles' -o -path './.hexdns-rc-bundles' -o -path './.hexdns-airgap-work' -o -path './.playwright-mcp' -o -path './hexdns-console/playwright-report' -o -path './hexdns-console/test-results' \) -prune -o -type f \( -name "*.md" -o -name "*.txt" -o -name "*.yaml" -o -name "*.yml" -o -name "*.json" \) -print | sort
```

Primary source documentation count: 210 files, 33,488 lines.

## Primary Docs Found

```text
docs/product/00_MASTER_INDEX.md
docs/product/01_PRD_BRD.md
docs/technical/02_TRD_Technical_Requirements.md
docs/frontend/03_UI_UX_Requirements_and_Design_System.md
docs/product/04_Phase_Wise_End_to_End_Development_Plan.md
docs/frontend/05_Lovable_Prompts.md
docs/operations/06_Deployment_Runbook_and_Production_Checklists.md
docs/product/07_Backlog_User_Stories_and_Acceptance_Criteria.md
docs/legal/08_Open_Source_Evaluation_and_Licensing_Notes.md
docs/product/CONSOLIDATED_Airgap_DNS_Product_Pack.md
docs/product/README.md
hexdns-console/.lovable/plan.md
hexdns-console/.lovable/project.json
hexdns-console/components.json
hexdns-console/docs/frontend/ROLE_QA_REPORT.md
hexdns-console/docs/frontend/UI_COMPLETION_REPORT.md
hexdns-console/e2e/README.md
hexdns-console/e2e/artifacts/route-coverage.json
hexdns-console/package.json
hexdns-console/src/routes/README.md
hexdns-console/tsconfig.json
deploy/lab/README.md
deploy/lab/docker-compose.exposed.yml
deploy/lab/docker-compose.l3-tls.yml
deploy/lab/docker-compose.lan.yml
deploy/lab/docker-compose.network.yml
deploy/lab/docker-compose.private.yml
deploy/lab/docker-compose.yml
deploy/observability/grafana/dashboards/hexdns-agent-fleet.json
deploy/observability/grafana/dashboards/hexdns-backup-restore.json
deploy/observability/grafana/dashboards/hexdns-deployments.json
deploy/observability/grafana/dashboards/hexdns-dns-operations.json
deploy/observability/grafana/dashboards/hexdns-ha-topology.json
deploy/observability/grafana/dashboards/hexdns-overview.json
deploy/observability/grafana/dashboards/hexdns-security-audit.json
deploy/observability/grafana/dashboards/hexdns-workflows.json
deploy/observability/prometheus/alerts.yml
deploy/observability/prometheus/prometheus.yml
deploy/onprem/README.md
deploy/onprem/docker-compose.vm1-management.yml
deploy/onprem/docker-compose.vm2-database.yml
deploy/onprem/docker-compose.vm3-dns-data-plane.yml
deploy/onprem/docker-compose.vm4-trust-ca.yml
docs/frontend/design_tokens.json
docs/DECISIONS_NEEDED.md
docs/IMPLEMENTATION_CONTEXT.md
docs/IMPLEMENTATION_TASKS.md
docs/adr/0001-repo-structure-and-backend-stack.md
docs/adr/0002-lab-dns-data-plane-and-powerdns-provider.md
docs/adr/0003-manager-auth-rbac-and-safe-apply-guards.md
docs/adr/0004-change-workflow-diff-risk-approval.md
docs/adr/0005-workflow-hardening-rollback-scheduling-quorum.md
docs/adr/0006-node-agent-enrollment-desired-state-safe-apply.md
docs/adr/0007-agent-security-signed-state-health-gated-apply.md
docs/adr/0008-backup-restore-support-airgap-artifacts.md
docs/adr/0009-offline-installer-bundle-signing-dr.md
docs/adr/0010-observability-diagnostics-alerting.md
docs/adr/0011-agent-service-reload-health-probes.md
docs/adr/0012-ha-multisite-dns-topology.md
docs/adr/0013-tsig-axfr-ixfr-zone-replication.md
docs/adr/0014-ha-security-and-operations-hardening.md
docs/adr/0015-production-ha-deployment-validation.md
docs/adr/0016-security-hardening-compliance.md
docs/adr/0017-enterprise-identity-audit-backup-encryption.md
docs/adr/0018-dnssec-internal-zones.md
docs/adr/0019-secure-dns-transports.md
docs/audits/HEXDNS_ONPREM_AIRGAP_NETWORK_COMPATIBILITY_AUDIT.md
docs/cloud-name-service-readiness-report.md
docs/frontend/API_INTEGRATION_RESTORED_REPORT.md
docs/frontend/API_PAGE_MAPPING.md
docs/frontend/API_RESTORE_PLAN.md
docs/frontend/CLIENT_SIDE_API_E2E_CERTIFICATION.md
docs/frontend/E2E_STABILIZATION_REPORT.md
docs/frontend/FEATURE_ROLE_API_COVERAGE_MATRIX.md
docs/frontend/FINAL_FRONTEND_RUNTIME_CERTIFICATION.md
docs/frontend/FINAL_FRONTEND_SERVER_PARITY_REPORT.md
docs/frontend/FRONTEND_API_GAP_REGISTER.md
docs/frontend/FRONTEND_INTEGRATION_AUDIT.md
docs/frontend/FRONTEND_REQUIRED_INPUTS_MATRIX.md
docs/frontend/FRONTEND_ROLE_UI_MATRIX.md
docs/frontend/FRONTEND_SERVER_CONTRACT_AUDIT.md
docs/frontend/INTEGRATION_TASKS.md
docs/frontend/MISSING_UI_GAPS.md
docs/frontend/PLAYWRIGHT_E2E_RESULTS.md
docs/frontend/PLAYWRIGHT_E2E_TEST_PLAN.md
docs/frontend/PLAYWRIGHT_NETWORK_EVIDENCE.md
docs/frontend/UI_API_GAP_CLOSURE_REPORT.md
docs/frontend/UI_COMPLETION_VERIFICATION.md
docs/frontend/USER_JOURNEY_COVERAGE_MATRIX.md
docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md
docs/integrations/SECURECOMMKIT_ACME_DNS01.md
docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md
docs/operations/ACCEPTANCE_CHECKS.md
docs/operations/ALERTS.md
docs/operations/API_TOKEN_POLICY.md
docs/operations/AUDIT_EXPORT_ANCHORING.md
docs/operations/AUDIT_INTEGRITY.md
docs/operations/BACKUP_ENCRYPTION.md
docs/operations/BREAK_GLASS.md
docs/operations/COMPLIANCE_REPORTING.md
docs/operations/DEPLOYMENT_PLAN_SCHEMA.md
docs/operations/DIAGNOSTICS.md
docs/operations/DNSSEC.md
docs/operations/FAILOVER_RUNBOOK.md
docs/operations/HA_ACCEPTANCE_GATES.md
docs/operations/HA_TOPOLOGY.md
docs/operations/HA_UPGRADE_RUNBOOK.md
docs/operations/IDENTITY_INTEGRATION.md
docs/operations/LAN_LAB_DNS_WORKFLOW.md
docs/operations/NETWORK_READINESS.md
docs/operations/OBSERVABILITY.md
docs/operations/PRODUCTION_HA_DEPLOYMENT.md
docs/operations/REPLICATION_SLO.md
docs/operations/SECRET_CUSTODY.md
docs/operations/SECURE_DNS_TRANSPORTS.md
docs/operations/SECURITY_HARDENING.md
docs/operations/TSIG_KEY_MANAGEMENT.md
docs/operations/ZONE_REPLICATION.md
docs/operations/ZONE_TRANSFER_VALIDATION.md
docs/product/BRD_HexDNS_Airgap.md
docs/product/FRD_HexDNS_Airgap.md
docs/product/PRD_HexDNS_Airgap.md
docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md
docs/release/ACTUAL_USE_READINESS_AUDIT.md
docs/release/API_CONTRACT_FOR_FRONTEND.md
docs/release/CLIENT_DEPLOYMENT_SUMMARY.md
docs/release/COMMAND_EVIDENCE_READINESS_AUDIT.md
docs/release/COMMIT_GROUPING_NOTES.md
docs/release/DEMO_SCRIPT.md
docs/release/FEATURE_COMPLETION_MATRIX.md
docs/release/FINAL_RC_REPORT.md
docs/release/GAP_REGISTER_19_25.md
docs/release/IMPLEMENTATION_INVENTORY_19_25.md
docs/release/KNOWN_LIMITATIONS.md
docs/release/NEXT_DEVELOPMENT_SLICES.md
docs/release/OPERATOR_QUICKSTART.md
docs/release/PRODUCTION_GAP_REGISTER.md
docs/release/RC2_CHANGELOG.md
docs/release/RC2_COMMIT_GROUPING_NOTES.md
docs/release/RC3_CHANGELOG.md
docs/release/README.md
docs/release/RELEASE_CHECKLIST.md
docs/release/SHIP_READINESS_MATRIX.md
docs/release/SLICE_19_25_VERIFICATION_REPORT.md
docs/release/TEST_EVIDENCE_19_25.md
docs/release/UAT_GUIDE.md
docs/release/UAT_READINESS_ASSESSMENT.md
docs/release/UAT_VS_PRODUCTION_READINESS.md
docs/release/api-fixtures/README.md
docs/release/api-fixtures/audit-integrity-status.json
docs/release/api-fixtures/auth-login.json
docs/release/api-fixtures/auth-me.json
docs/release/api-fixtures/backups-list.json
docs/release/api-fixtures/dnssec-status.json
docs/release/api-fixtures/manifest.json
docs/release/api-fixtures/nodes-list.json
docs/release/api-fixtures/observability-metrics-summary.json
docs/release/api-fixtures/ops-status.json
docs/release/api-fixtures/records-list.json
docs/release/api-fixtures/replication-status.json
docs/release/api-fixtures/secure-dns-status.json
docs/release/api-fixtures/security-compliance-summary.json
docs/release/api-fixtures/support-bundles-list.json
docs/release/api-fixtures/topology-summary.json
docs/release/api-fixtures/tsig-custody-status.json
docs/release/api-fixtures/workflows-list.json
docs/release/api-fixtures/zones-list.json
docs/research/HEXDNS_REQUIREMENTS_EVIDENCE_MAP.md
docs/research/FINAL_DOCUMENT_OUTLINE_FOR_APPROVAL.md
docs/research/FINAL_DOCUMENT_SET_DECISION_V2.md
docs/research/FRD_NFR_GA_OPEN_QUESTIONS.md
docs/research/FRD_RESEARCH_AND_TEMPLATE.md
docs/research/NFR_RESEARCH_AND_TEMPLATE.md
docs/research/PRD_BRD_TRD_STRUCTURE_DECISION.md
docs/research/PRODUCTION_GA_REQUIREMENTS_RESEARCH_AND_TEMPLATE.md
docs/research/REQUIREMENTS_DOCUMENTATION_RESEARCH.md
docs/research/REQUIREMENTS_DOCUMENTATION_RESEARCH_V2.md
docs/research/STAKEHOLDER_AND_UAT_INPUT_PLAN.md
docs/research/TRACEABILITY_MODEL_V2.md
docs/technical/NFR_HexDNS_Airgap.md
docs/technical/TRD_HexDNS_Airgap.md
docs/user/HEXDNS_AIRGAP_USER_TRAINING_MANUAL.md
examples/configs/README.md
examples/topology/hidden-primary-secondary.yaml
examples/topology/production-hidden-primary.yaml
examples/topology/production-single-site-ha.yaml
examples/topology/production-two-site-ha.yaml
examples/topology/production-upgrade-scenario.yaml
examples/topology/single-site-ha.yaml
examples/topology/two-site-ha.yaml
kt/HexDNS_Team/HEXDNS_PROJECT_KT.md
kt/HexDNS_Team/INTEGRATION_WITH_SECURECOMMKIT_KT.md
kt/HexDNS_Team/README.md
kt/HexDNS_Team/prompts/HEXDNS_DEV_CONTEXT_PROMPT.md
kt/HexDNS_Team/prompts/HEXDNS_NETWORK_READINESS_VERIFY_PROMPT.md
kt/Shared_Integration_Contract/HEXDNS_SECURECOMMKIT_CONTRACT.md
kt/Shared_Integration_Contract/CURRENT_CROSS_PROJECT_STATUS.md
kt/Shared_Integration_Contract/current_state.json
licenses/LICENSES_SUMMARY.md
licenses/OSS_NOTICES.md
packages/README.md
sbom/sbom-placeholder.json
scripts/airgap/README.md
scripts/airgap/image-list.txt
scripts/airgap/package-list.deb.txt
scripts/airgap/package-list.rpm.txt
scripts/dev/README.md
services/agent/testdata/agent-docker.json
services/agent/testdata/agent.json
services/manager-api/openapi/openapi.yaml
```

## Docs Read

The primary source docs above were read by direct file reads for the key source-of-truth docs and by directory-level heading/status scans for the full set. Generated bundle copies were inventoried but not treated as authoritative source docs because they are release artifacts and should not be committed or manually edited.

Fully or substantively read:

- `docs/product/README.md`
- `docs/IMPLEMENTATION_CONTEXT.md`
- `docs/product/PRD_HexDNS_Airgap.md`
- `docs/product/FRD_HexDNS_Airgap.md`
- `docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md`
- `docs/technical/TRD_HexDNS_Airgap.md`
- `docs/technical/NFR_HexDNS_Airgap.md`
- `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md`
- `docs/release/UAT_READINESS_ASSESSMENT.md`
- `docs/release/UAT_VS_PRODUCTION_READINESS.md`
- `docs/release/FINAL_RC_REPORT.md`
- `docs/release/KNOWN_LIMITATIONS.md`
- `docs/release/FEATURE_COMPLETION_MATRIX.md`
- `docs/release/PRODUCTION_GAP_REGISTER.md`
- `docs/release/NEXT_DEVELOPMENT_SLICES.md`
- `docs/release/ACTUAL_USE_READINESS_AUDIT.md`
- `docs/release/COMMAND_EVIDENCE_READINESS_AUDIT.md`
- `docs/frontend/CLIENT_SIDE_API_E2E_CERTIFICATION.md`
- `docs/frontend/PLAYWRIGHT_NETWORK_EVIDENCE.md`
- `docs/frontend/PLAYWRIGHT_E2E_RESULTS.md`
- `docs/frontend/FEATURE_ROLE_API_COVERAGE_MATRIX.md`
- `docs/frontend/USER_JOURNEY_COVERAGE_MATRIX.md`
- `docs/frontend/FINAL_FRONTEND_RUNTIME_CERTIFICATION.md`
- `deploy/lab/README.md`
- `deploy/onprem/README.md`
- `scripts/airgap/README.md`
- `scripts/dev/README.md`
- `Makefile`
- `services/manager-api/openapi/openapi.yaml` endpoint surface
- `services/manager-api/migrations/*` names and ordering

Directory-level heading/status scans were read for:

- root product pack docs `00_*` through `08_*`
- `docs/research/`
- `docs/adr/`
- `docs/frontend/`
- `docs/operations/`
- `docs/integrations/`
- `docs/user/`
- `deploy/lab/`
- `deploy/onprem/`
- `examples/topology/`
- `kt/`
- `licenses/`
- `packages/`
- `sbom/`

## Current Readiness Statements

The docs consistently state:

- Internal UAT/demo: GO with limitations.
- Production pilot: NO-GO unless explicit risk acceptance and pilot scope are defined.
- Production GA: NO-GO.

Examples:

- `docs/release/UAT_READINESS_ASSESSMENT.md`: internal UAT/demo GO, production GA NO-GO.
- `docs/release/UAT_VS_PRODUCTION_READINESS.md`: production pilot and GA should not proceed until installer, reload, restore, custody, and HA blockers are closed.
- `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md`: current `v0.22.0-rc3` does not satisfy GA gates.
- `docs/frontend/CLIENT_SIDE_API_E2E_CERTIFICATION.md`: API-mode browser certification passes but does not certify production GA.
- `docs/release/FINAL_RC_REPORT.md`: RC is intended for controlled internal UAT and demos, not final production installer or remote HA orchestrator.

## Docs Missing Or Contradictory

No direct contradiction was found on production readiness; the source docs repeatedly avoid a production GA claim.

Observed documentation gaps/staleness:

- Version drift: several docs are versioned `0.22.0-rc1` or `0.22.0-rc2` while `VERSION` is `0.22.0-rc3`.
- Path drift: some docs still refer to `/Users/anuragkumar/Desktop/airgap_dns` while current workspace is `/Users/anuragkumar/Desktop/hexdns`.
- Remote drift: older command evidence says no root remote configured; current `git remote -v` shows `origin https://github.com/anuragkmr45/airgap_dns.git`.
- Product name drift: docs overwhelmingly use HexDNS Airgap; HexDNS is absent from scoped source docs.
- Some older frontend integration docs describe Docker/lab as blocked, while newer frontend certification docs say Docker and E2E certification passed.
- Generated bundle docs duplicate older source docs and should not be treated as current source of truth.
- The OpenAPI surface is broad and includes foundation endpoints for DNSSEC, secure DNS, identity, deployments, topology, TSIG, restore, and ACME DNS-01; production maturity differs by endpoint group.

## Product Name References

Scoped source scan:

```bash
rg -n "HexDNS|Hexdns|hexdns" . --glob '!hexdns-console/node_modules/**' --glob '!.git/**' --glob '!.hexdns-airgap-bundles/**' --glob '!.hexdns-rc-bundles/**' --glob '!.hexdns-airgap-work/**' --glob '!hexdns-console/playwright-report/**' --glob '!hexdns-console/test-results/**'
```

Result: no matches.

Scoped source scan for old names counted hundreds of HexDNS references:

- `HexDNS`: 491 matches in the scoped primary set.
- `HexDNS`: 24 matches in the scoped primary set.

Current state:

- Target product name from objective: HexDNS.
- Repository source-of-truth docs: still HexDNS Airgap.
- Compatibility-sensitive names: `HEXDNS_*` env vars, `hexdns-*` binary/bundle names, `hexdns-console` directory, Docker service names, dashboards, generated bundle names, scripts, and APIs.

Rename guidance:

- Do not blindly rename code/package/env/binary/API identifiers yet.
- Safe first slice should update forward-looking product-facing docs/UI labels where tests prove no breakage.
- Compatibility-sensitive names need a separate rename impact report and migration notes.

## Production Gaps

Current production blockers consolidated from PRD/FRD/TRD/NFR/GA/release docs:

| Area | Current status | Production gap |
|---|---|---|
| Product naming | HexDNS-dominant | HexDNS migration not planned/applied yet |
| Admin Console | UAT ready | advanced editors, multi-browser, a11y, real backend role users still need closure |
| Frontend API mode | browser-proven | no production GA claim; some static/foundation surfaces |
| Frontend mock mode | browser-proven | must remain explicitly separate from API mode |
| Manager API | broad implementation | scale, formal security, idempotency replay cache, production ops gates remain |
| Auth/session/API tokens | local auth and policy foundations | enterprise identity/MFA runtime missing |
| RBAC | backend authoritative, frontend gates tested | real multi-role browser login not fully provisioned |
| Audit log/integrity | local hash-chain/export/anchor | WORM/external/offline notarization policy incomplete |
| DNS zones/records | lab/browser proven | production apply/reload/rollout not certified |
| Change workflow | lab/browser proven | execution/rollback disabled by default outside lab/dev |
| PowerDNS/Unbound/dnsdist | lab-proven/foundation | production service lifecycle, reload, secure listeners, install path incomplete |
| Node agent | lab-proven | production reload/apply matrix incomplete |
| HA topology/failover | model, lab proof, dry-run plans | production orchestration and traffic steering missing |
| TSIG/AXFR/IXFR | lab proof | production key custody, rotation ceremony, IXFR SLO proof need closure |
| DNSSEC | foundation only | production signing, validation, key custody, rollover missing |
| Secure DNS | foundation only | live DoT/DoH proof and DoQ decision missing |
| Backup | create/verify/encryption foundations | encrypted restore execution and custody missing |
| Restore | dry-run plan | production restore execution disabled by default |
| Support bundle | redaction foundation | support process/retention/handover incomplete |
| Offline bundle | dry-run foundation | production signing, full SBOM/license, installer execution missing |
| Observability | local metrics/alerts/dashboards | retention/Alertmanager/on-call policy incomplete |
| Security/compliance | foundations and scans | formal review, vulnerability mgmt, key custody, identity gaps remain |
| Performance/scale/chaos | missing | no production capacity/resilience evidence |
| SBOM/license/legal | placeholder/partial | legal-complete GA evidence missing |

## UAT Status

Internal UAT can proceed if limitations are disclosed.

UAT-ready evidence according to docs:

- `make rc-validate` has passed in existing release evidence.
- `make e2e-all`, `make lab-e2e-smoke`, and `make lab-e2e-full-contract` have passed in existing release evidence.
- Strict Playwright network evidence proves API-mode `/api/v1` calls from the browser.
- Mock mode works without Manager API.
- No raw secrets are rendered in certified browser pages.
- Lab DNS proves internal record resolution and strict external recursion refusal/blocking.
- Workflow/rollback, agent, backup/support, observability, security/compliance, HA/TSIG/IXFR, DNSSEC foundation, and secure DNS foundation smokes are documented as passing.

Important UAT disclosures:

- UAT evidence is lab/demo evidence, not production proof.
- Some UI panels are foundation/static by design.
- Production dangerous operations remain disabled/guarded by default.
- DNSSEC and secure DNS must be presented as foundations unless future proof changes that.
- Enterprise identity and MFA are foundations only.

## Docs That Must Be Updated Later

- Rename/migration report and selected product-facing HexDNS docs.
- Any doc that still says `0.22.0-rc1` or `0.22.0-rc2` as current release evidence when it should refer to `0.22.0-rc3`.
- Docs with old repo path `/Users/anuragkumar/Desktop/airgap_dns`.
- Docs that say no root remote exists.
- Frontend docs that still describe lab/Docker as blocked, superseded by later certification.
- User training and release docs after HexDNS branding decisions.
- Production GA docs after installer/reload/restore/identity/DNSSEC/secure-DNS/HA/key-custody/perf/legal work moves from foundation to proven status.
