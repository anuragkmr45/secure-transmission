GO_IMAGE ?= golang:1.22-alpine
DOCKER ?= docker
COMPOSE ?= docker compose
MANAGER_DATABASE_URL ?= postgresql://hexdns:hexdns-lab-only@host.docker.internal:15432/hexdns_manager?sslmode=disable
HEXDNS_DATABASE_URL ?= $(MANAGER_DATABASE_URL)
HEXDNS_DNS_PROVIDER ?= mock
HEXDNS_POWERDNS_API_URL ?=
HEXDNS_POWERDNS_API_KEY ?=
HEXDNS_POWERDNS_SERVER_ID ?= localhost
HEXDNS_ALLOW_DIRECT_DNS_APPLY ?= false
HEXDNS_ENABLE_ZONE_CHANGE_SETS ?= false
HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION ?= false
HEXDNS_ENABLE_WORKFLOW_ROLLBACK ?= false
HEXDNS_ENABLE_WORKFLOW_SCHEDULER ?= false
HEXDNS_ENABLE_RESTORE ?= false
HEXDNS_BACKUP_DIR ?= ./.hexdns-backups
HEXDNS_SUPPORT_BUNDLE_DIR ?= ./.hexdns-support
HEXDNS_BACKUP_RETENTION_DAYS ?= 30
# Pass runtime configuration to `docker run` by variable name. In particular,
# database URLs and API keys must never be expanded into Docker CLI arguments or
# printed recipe text. The database default is lab-only; PowerDNS remains mock/
# disabled unless the caller explicitly supplies its URL and key.
export HEXDNS_DATABASE_URL HEXDNS_DNS_PROVIDER HEXDNS_POWERDNS_API_URL
export HEXDNS_POWERDNS_API_KEY HEXDNS_POWERDNS_SERVER_ID
export HEXDNS_ALLOW_DIRECT_DNS_APPLY HEXDNS_ENABLE_ZONE_CHANGE_SETS
export HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION
export HEXDNS_ENABLE_WORKFLOW_ROLLBACK HEXDNS_ENABLE_WORKFLOW_SCHEDULER
export HEXDNS_ENABLE_RESTORE HEXDNS_BACKUP_DIR HEXDNS_SUPPORT_BUNDLE_DIR
export HEXDNS_BACKUP_RETENTION_DAYS
# GNU Make automatically exports command-line variables and expands Make
# functions while doing so. These release inputs are intentionally ignored at
# the Make boundary; use ordinary process environment with the direct scripts
# for safe conflict/path tests or custom temporary bundle destinations.
unexport RC_VERSION HEXDNS_PRODUCT_VERSION HEXDNS_RC_VERSION VITE_HEXDNS_APP_VERSION
unexport OFFLINE_BUNDLE_DIR RC_BUNDLE_DIR BUNDLE_DIR BUNDLE_ROOT WORK_DIR WORK_ROOT RC_BUNDLE_ROOT
unexport HEXDNS_RELEASE_MANAGER_IMAGE HEXDNS_RELEASE_CONSOLE_IMAGE

WORKDIR := /workspace
MANAGER_DIR := $(WORKDIR)/services/manager-api
AGENT_DIR := $(WORKDIR)/services/agent
GO_DOCKER := $(DOCKER) run --rm -v $(CURDIR):$(WORKDIR)

.PHONY: help docs-check tracker-check quality-self-test contract-check contract-check-strict runtime-hardening-check ci test-unit test-integration test-regression test-uat test-security test test-manager test-agent lint fmt fmt-check build-manager build-agent migrate-manager run-manager run-agent lab-up lab-down lab-logs lab-dns-smoke lab-workflow-smoke lab-workflow-decision-qa lab-workflow-schedule-ops lab-workflow-schedule-qa lab-workflow-scheduler-uat lab-workflow-actions-uat lab-rollback-smoke lab-agent-smoke lab-agent-secure-smoke lab-acme-dns01-agent-writer-smoke lab-acme-dns01-agent-ha-smoke lab-hexshield-agent-ha-smoke lab-zone-writer-smoke lab-zone-writer-live-smoke lab-service-health-smoke lab-ha-smoke lab-zone-replication-smoke lab-observed-state-smoke lab-observed-state-worker-smoke lab-observed-state-worker-failure-smoke lab-tsig-transfer-smoke lab-failover-smoke lab-ixfr-smoke lab-dnssec-smoke lab-secure-dns-smoke live-oidc-smoke backup-smoke restore-plan-smoke support-bundle-smoke airgap-bundle-smoke offline-bundle verify-offline-bundle sign-offline-bundle offline-bundle-tamper-smoke image-save-smoke image-load-smoke installer-preflight-smoke installer-dry-run-smoke installer-ha-plan-smoke installer-ha-upgrade-plan-smoke installer-ha-rollback-plan-smoke installer-ha-acceptance-smoke lab-production-ha-validation-smoke lab-deployment-plan-smoke lab-ha-runbook-smoke lab-dr-drill metrics-smoke observability-smoke acceptance-smoke lab-acceptance-smoke installer-acceptance-smoke log-redaction-smoke security-hardening-smoke audit-integrity-smoke compliance-smoke identity-smoke audit-anchor-smoke desired-state-trust-rotation-smoke encrypted-backup-smoke secret-scan bundle-secret-scan support-secret-scan api-contract-smoke frontend-contract-fixtures frontend-contract-fixtures-check frontend-contract-fixtures-write network-smoke rc-validate rc-bundle rc-demo-smoke frontend-quality-image frontend-quality-image-bundle-export frontend-quality-image-bundle-verify frontend-quality-image-bundle-import frontend-quality-offline-qualify frontend-quality-preflight frontend-quality-build frontend-quality-lint frontend-quality-prepare frontend-quality-contract frontend-quality-all frontend-build frontend-lint frontend-api-smoke fullstack-smoke e2e-install e2e-smoke e2e-api e2e-mock e2e-roles e2e-critical e2e-api-contract e2e-mutation-contract e2e-role-matrix e2e-mock-contract e2e-route-crawler e2e-no-secrets e2e-full-contract e2e-all e2e-report-clean lab-e2e-smoke lab-e2e-full-contract lab-version-parity-e2e version-parity-regression bruno-smoke bruno-manager-public-smoke bruno-manager-auth-smoke bruno-hexshield-smoke
.PHONY: lab-record-publication-qa lab-zone-change-set-qa lab-manager-action-reauth-qa lab-api-token-credential-policy-qa lab-oidc-binding-administration-qa lab-password-reset-principal-qa
.PHONY: onprem-acme-dns01-preflight

help:
	@printf '%s\n' \
		'HexDNS quality entry points:' \
		'  make docs-check         canonical documentation and path/command validation' \
		'  make tracker-check      tracker schema, dependencies, legacy mapping, and traceability' \
		'  make quality-self-test  isolated positive/negative tests for planning validators' \
		'  make contract-check     route/version baseline plus Compose render (known Sprint 01 gaps allowed)' \
		'  make contract-check-strict  Sprint 01 route/version parity plus Compose render; no known-gap allowance' \
		'  make runtime-hardening-check  later production/release Compose and image hardening gate' \
		'  make fmt-check          non-mutating Go formatting check in the pinned tool container' \
		'  make test-unit          Dockerized Manager and Agent unit tests' \
		'  make test-integration   Docker lab DNS/workflow/Agent integration smokes' \
		'  make test-regression    stable backend, contract, DNS, Agent, HA, and scheduling regression set' \
		'  make lab-workflow-schedule-ops  fresh PostgreSQL schedule/manual-dispatch operational proof' \
		'  make lab-workflow-schedule-qa  fresh PostgreSQL scheduling endpoint security/failure QA' \
		'  make lab-record-publication-qa  fresh PostgreSQL record CRUD truth/security/failure QA' \
		'  make lab-zone-change-set-qa  fresh PostgreSQL desired-zone/provider-fence QA' \
		'  make lab-acme-dns01-agent-writer-smoke  live Manager ACME intent through Agent writer to PowerDNS' \
		'  make lab-acme-dns01-agent-ha-smoke  live ACME Agent writer plus HA secondary/gateway observation' \
		'  make lab-hexshield-agent-ha-smoke  live HexShield app record through Agent writer plus HA observation' \
		'  make onprem-acme-dns01-preflight  non-mutating on-prem DNS-01 readiness check before HexShield cert reconciliation' \
		'  make lab-zone-writer-smoke  local Agent writer socket and PowerDNS adapter runtime proof' \
		'  make lab-zone-writer-live-smoke  live lab PowerDNS proof through the Agent writer gateway' \
		'  make lab-observed-state-smoke  DNS-query observed-state artifact across HA sources' \
		'  make lab-observed-state-worker-failure-smoke  Manager observed-state failed-target runtime proof' \
		'  make bruno-manager-public-smoke  Bruno public/negative Manager API smoke against BRUNO_ENV' \
		'  make bruno-manager-auth-smoke  Bruno authenticated Manager API smoke; requires BRUNO_MANAGER_USERNAME/PASSWORD' \
		'  make bruno-hexshield-smoke  Bruno HexShield contract smoke; requires BRUNO_HEXSHIELD_TOKEN' \
		'  make lab-manager-action-reauth-qa  isolated direct Manager action-reauthentication UAT' \
		'  make lab-api-token-credential-policy-qa  isolated human-only API-token administration QA' \
		'  make lab-oidc-binding-administration-qa  isolated human-only OIDC binding administration QA' \
		'  make lab-password-reset-principal-qa  isolated human-only local password-reset QA' \
		'  make test-uat           blocked until broad Dockerized browser UAT is delivered' \
		'  make frontend-quality-all  build, lint, prepare, and exact browser contract in pinned containers' \
		'  make frontend-quality-image-bundle-export  export the approved five-image linux/arm64 closure' \
		'  make frontend-quality-offline-qualify  one-shot clean-target import and retained qualification' \
		'  make test-security      security, audit, identity, redaction, and secret smokes' \
		'  make live-oidc-smoke    isolated live Keycloak BFF authorization/refresh/logout QA' \
		'  make version-parity-regression  isolated current-artifact plus API/Agent/browser version regression' \
		'  make ci                 static gates plus Docker-first unit/integration/regression/security'

docs-check:
	python3 scripts/quality/validate_docs.py --strict-paths

tracker-check:
	python3 scripts/quality/validate_tracker.py
	python3 scripts/quality/check_traceability.py
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py

quality-self-test:
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py

contract-check:
	python3 scripts/quality/check_openapi_routes.py --allow-known docs/planning/KNOWN_STATIC_DEVIATIONS.json
	python3 scripts/quality/check_version_consistency.py --allow-known docs/planning/KNOWN_STATIC_DEVIATIONS.json
	python3 scripts/quality/check_compose.py
	python3 scripts/quality/check_dnsdist_cache_policy.py
	python3 scripts/quality/check_hexshield_contract_candidate.py

contract-check-strict:
	python3 scripts/quality/check_openapi_routes.py
	python3 scripts/quality/check_version_consistency.py
	python3 scripts/quality/check_compose.py
	python3 scripts/quality/check_dnsdist_cache_policy.py
	python3 scripts/quality/check_hexshield_contract_candidate.py

runtime-hardening-check:
	python3 scripts/quality/check_compose.py --strict-runtime-hardening
	python3 scripts/quality/check_dnsdist_cache_policy.py

ci:
	sh scripts/ci/ci.sh

test-unit: test

test-integration: lab-dns-smoke lab-workflow-smoke lab-agent-secure-smoke

test-regression: test api-contract-smoke lab-dns-smoke lab-workflow-smoke lab-agent-secure-smoke lab-service-health-smoke lab-ha-smoke
	@set -eu; \
		unset COMPOSE_FILE COMPOSE_PROJECT_NAME HEXDNS_LAB_NETWORK; \
		exec scripts/dev/lab-workflow-schedule-qa.sh

test-uat:
	@printf '%s\n' 'BLOCKED: broad Dockerized browser UAT remains unfinished; use frontend-quality-contract only for the bounded exact contract.' >&2
	@exit 2

test-security: log-redaction-smoke security-hardening-smoke audit-integrity-smoke compliance-smoke identity-smoke secret-scan

test: test-manager test-agent

test-manager:
	$(GO_DOCKER) -w $(MANAGER_DIR) $(GO_IMAGE) go test ./...

test-agent:
	$(GO_DOCKER) -w $(AGENT_DIR) $(GO_IMAGE) go test ./...

lint:
	$(GO_DOCKER) -w $(MANAGER_DIR) $(GO_IMAGE) go vet ./...
	$(GO_DOCKER) -w $(AGENT_DIR) $(GO_IMAGE) go vet ./...

fmt:
	$(GO_DOCKER) -w $(MANAGER_DIR) $(GO_IMAGE) gofmt -w .
	$(GO_DOCKER) -w $(AGENT_DIR) $(GO_IMAGE) gofmt -w .

fmt-check:
	@set -eu; files="$$( $(GO_DOCKER) -w $(MANAGER_DIR) $(GO_IMAGE) gofmt -l . )"; \
		if [ -n "$$files" ]; then printf 'ERROR Manager Go files require gofmt:\n%s\n' "$$files" >&2; exit 1; fi
	@set -eu; files="$$( $(GO_DOCKER) -w $(AGENT_DIR) $(GO_IMAGE) gofmt -l . )"; \
		if [ -n "$$files" ]; then printf 'ERROR Agent Go files require gofmt:\n%s\n' "$$files" >&2; exit 1; fi

build-manager:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		$(GO_DOCKER) -w $(MANAGER_DIR) $(GO_IMAGE) go build -trimpath -ldflags "-X main.buildVersion=$$version" -o /tmp/hexdns-manager ./cmd/hexdns-manager

build-agent:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		$(GO_DOCKER) -w $(AGENT_DIR) $(GO_IMAGE) go build -trimpath -ldflags "-X main.buildVersion=$$version" -o /tmp/hexdns-agent ./cmd/hexdns-agent

migrate-manager:
	@test -n "$$HEXDNS_DATABASE_URL" || { printf '%s\n' 'ERROR HEXDNS_DATABASE_URL is required (the default is lab-only).' >&2; exit 2; }
	$(DOCKER) run --rm -e HEXDNS_DATABASE_URL -v $(CURDIR):$(WORKDIR) -w $(MANAGER_DIR) $(GO_IMAGE) go run ./cmd/hexdns-manager migrate

run-manager:
	@test -n "$$HEXDNS_DATABASE_URL" || { printf '%s\n' 'ERROR HEXDNS_DATABASE_URL is required (the default is lab-only).' >&2; exit 2; }
	@if [ "$$HEXDNS_DNS_PROVIDER" = powerdns ] && { [ -z "$$HEXDNS_POWERDNS_API_URL" ] || [ -z "$$HEXDNS_POWERDNS_API_KEY" ]; }; then \
		printf '%s\n' 'ERROR powerdns mode requires HEXDNS_POWERDNS_API_URL and HEXDNS_POWERDNS_API_KEY in the make environment.' >&2; exit 2; fi
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		$(DOCKER) run --rm -e HEXDNS_DATABASE_URL -e HEXDNS_DNS_PROVIDER -e HEXDNS_POWERDNS_API_URL -e HEXDNS_POWERDNS_API_KEY -e HEXDNS_POWERDNS_SERVER_ID -e HEXDNS_ALLOW_DIRECT_DNS_APPLY -e HEXDNS_ENABLE_ZONE_CHANGE_SETS -e HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION -e HEXDNS_ENABLE_WORKFLOW_ROLLBACK -e HEXDNS_ENABLE_WORKFLOW_SCHEDULER -e HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER -e HEXDNS_WORKFLOW_SCHEDULER_POLL_INTERVAL_MS -e HEXDNS_WORKFLOW_SCHEDULER_CLAIM_TTL_SECONDS -e HEXDNS_WORKFLOW_SCHEDULER_BATCH_SIZE -e HEXDNS_WORKFLOW_SCHEDULER_RETRY_BASE_SECONDS -e HEXDNS_ENABLE_RESTORE -e HEXDNS_BACKUP_DIR -e HEXDNS_SUPPORT_BUNDLE_DIR -e HEXDNS_BACKUP_RETENTION_DAYS -p 8080:8080 -v $(CURDIR):$(WORKDIR) -w $(MANAGER_DIR) $(GO_IMAGE) go run -ldflags "-X main.buildVersion=$$version" ./cmd/hexdns-manager

run-agent:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		$(DOCKER) run --rm -p 18080:18080 -v $(CURDIR):$(WORKDIR) -w $(AGENT_DIR) $(GO_IMAGE) go run -ldflags "-X main.buildVersion=$$version" ./cmd/hexdns-agent -config testdata/agent-docker.json

lab-up:
	$(COMPOSE) -f deploy/lab/docker-compose.yml up -d

lab-down:
	$(COMPOSE) -f deploy/lab/docker-compose.yml --profile manager --profile agent --profile ha --profile observability down

lab-logs:
	$(COMPOSE) -f deploy/lab/docker-compose.yml logs --tail=200

lab-dns-smoke:
	scripts/dev/lab-dns-smoke.sh

lab-workflow-smoke:
	scripts/dev/lab-workflow-smoke.sh

lab-workflow-decision-qa:
	scripts/dev/lab-workflow-decision-qa.sh

lab-record-publication-qa:
	scripts/dev/lab-record-publication-qa.sh

lab-manager-action-reauth-qa:
	scripts/dev/lab-manager-action-reauth-qa.sh

lab-api-token-credential-policy-qa:
	scripts/dev/lab-api-token-credential-policy-qa.sh

lab-oidc-binding-administration-qa:
	scripts/dev/lab-oidc-binding-administration-qa.sh

lab-password-reset-principal-qa:
	scripts/dev/lab-password-reset-principal-qa.sh

lab-zone-change-set-qa:
	scripts/dev/lab-zone-change-set-qa.sh

lab-workflow-schedule-ops:
	scripts/dev/lab-workflow-schedule-ops.sh

lab-workflow-schedule-qa:
	scripts/dev/lab-workflow-schedule-qa.sh

lab-workflow-scheduler-uat:
	scripts/dev/lab-workflow-scheduler-uat.sh

lab-workflow-actions-uat:
	scripts/dev/lab-workflow-actions-uat.sh

lab-rollback-smoke:
	scripts/dev/lab-rollback-smoke.sh

lab-agent-smoke:
	scripts/dev/lab-agent-smoke.sh

lab-agent-secure-smoke:
	scripts/dev/lab-agent-secure-smoke.sh

lab-acme-dns01-agent-writer-smoke:
	scripts/dev/lab-acme-dns01-agent-writer-smoke.sh

lab-acme-dns01-agent-ha-smoke:
	HEXDNS_LAB_ACME_DNS01_HA=true scripts/dev/lab-acme-dns01-agent-writer-smoke.sh

lab-hexshield-agent-ha-smoke:
	HEXDNS_LAB_ACME_DNS01_HA=true HEXDNS_LAB_HEXSHIELD_APP_RECORD=true scripts/dev/lab-acme-dns01-agent-writer-smoke.sh

onprem-acme-dns01-preflight:
	deploy/onprem/scripts/acme-dns01-preflight.sh $(ONPREM_ACME_DNS01_PREFLIGHT_ARGS)

lab-zone-writer-smoke:
	$(GO_DOCKER) -w $(AGENT_DIR) $(GO_IMAGE) go test ./cmd/hexdns-zone-writer -run 'TestZoneWriterRuntime' -count=1

lab-zone-writer-live-smoke:
	scripts/dev/lab-zone-writer-live-smoke.sh

lab-service-health-smoke:
	scripts/dev/lab-service-health-smoke.sh

lab-ha-smoke:
	scripts/dev/lab-ha-smoke.sh

lab-zone-replication-smoke:
	scripts/dev/lab-zone-replication-smoke.sh

lab-observed-state-smoke:
	scripts/dev/lab-observed-state-smoke.sh

lab-observed-state-worker-smoke:
	scripts/dev/lab-observed-state-worker-smoke.sh

lab-observed-state-worker-failure-smoke:
	LAB_OBSERVED_STATE_WORKER_EXPECT_FAILURE=true scripts/dev/lab-observed-state-worker-smoke.sh

lab-tsig-transfer-smoke:
	scripts/dev/lab-tsig-transfer-smoke.sh

lab-failover-smoke:
	scripts/dev/lab-failover-smoke.sh

lab-ixfr-smoke:
	scripts/dev/lab-ixfr-smoke.sh

lab-dnssec-smoke:
	scripts/dev/lab-dnssec-smoke.sh

lab-secure-dns-smoke:
	scripts/dev/lab-secure-dns-smoke.sh

live-oidc-smoke:
	scripts/dev/live-oidc-smoke.sh

backup-smoke:
	scripts/dev/lab-backup-smoke.sh

restore-plan-smoke:
	scripts/dev/lab-restore-plan-smoke.sh

support-bundle-smoke:
	scripts/dev/lab-support-bundle-smoke.sh

airgap-bundle-smoke:
	scripts/airgap/create-dev-offline-bundle.sh

offline-bundle:
	scripts/airgap/create-offline-bundle.sh

verify-offline-bundle:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER="$(CURDIR)/scripts/airgap/verify-artifact-versions.py" \
		scripts/airgap/verify-bundle.sh ".hexdns-airgap-bundles/hexdns-airgap-$$version"

sign-offline-bundle:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		HEXDNS_BUNDLE_SIGNING_ENABLED=true scripts/airgap/sign-bundle.sh ".hexdns-airgap-bundles/hexdns-airgap-$$version"

offline-bundle-tamper-smoke:
	scripts/airgap/offline-bundle-tamper-smoke.sh

image-save-smoke:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		scripts/airgap/save-images.sh --bundle ".hexdns-airgap-bundles/hexdns-airgap-$$version" --dry-run

image-load-smoke:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		scripts/airgap/load-images.sh --bundle ".hexdns-airgap-bundles/hexdns-airgap-$$version" --dry-run

installer-preflight-smoke:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		scripts/airgap/installer/preflight.sh --bundle ".hexdns-airgap-bundles/hexdns-airgap-$$version" --mode compose-lab --install-dir "$${TMPDIR:-/tmp}/hexdns-install-smoke"

installer-dry-run-smoke:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		scripts/airgap/installer/install.sh --bundle ".hexdns-airgap-bundles/hexdns-airgap-$$version" --mode compose-lab --install-dir "$${TMPDIR:-/tmp}/hexdns-install-smoke"

installer-ha-plan-smoke:
	scripts/airgap/installer/plan-ha-install.sh --topology examples/topology/two-site-ha.yaml

installer-ha-upgrade-plan-smoke:
	scripts/airgap/installer/plan-ha-upgrade.sh --topology examples/topology/two-site-ha.yaml

installer-ha-rollback-plan-smoke:
	scripts/airgap/installer/plan-ha-rollback.sh --topology examples/topology/two-site-ha.yaml

installer-ha-acceptance-smoke: offline-bundle
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		scripts/airgap/installer/acceptance.sh --bundle ".hexdns-airgap-bundles/hexdns-airgap-$$version" --ha-inventory examples/topology/production-two-site-ha.yaml

lab-production-ha-validation-smoke:
	scripts/dev/lab-production-ha-validation-smoke.sh

lab-deployment-plan-smoke:
	scripts/dev/lab-deployment-plan-smoke.sh

lab-ha-runbook-smoke:
	scripts/dev/lab-ha-runbook-smoke.sh

lab-dr-drill:
	scripts/dev/lab-dr-drill.sh

metrics-smoke:
	scripts/dev/lab-observability-smoke.sh

observability-smoke:
	scripts/dev/lab-observability-smoke.sh

dns-query-volume-smoke:
	scripts/dev/dns-query-volume-smoke.sh

acceptance-smoke:
	scripts/dev/lab-observability-smoke.sh

lab-acceptance-smoke:
	scripts/dev/lab-observability-smoke.sh

installer-acceptance-smoke: offline-bundle
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		scripts/airgap/installer/acceptance.sh --bundle ".hexdns-airgap-bundles/hexdns-airgap-$$version"

log-redaction-smoke:
	scripts/dev/log-redaction-smoke.sh

security-hardening-smoke:
	scripts/dev/security-hardening-smoke.sh

audit-integrity-smoke:
	scripts/dev/audit-integrity-smoke.sh

compliance-smoke:
	scripts/dev/compliance-smoke.sh

identity-smoke:
	scripts/dev/identity-smoke.sh

audit-anchor-smoke:
	scripts/dev/audit-anchor-smoke.sh

desired-state-trust-rotation-smoke:
	scripts/dev/desired-state-trust-rotation-smoke.sh

encrypted-backup-smoke:
	scripts/dev/encrypted-backup-smoke.sh

secret-scan:
	scripts/dev/secret-scan.sh

bundle-secret-scan:
	@set -eu; version="$$(python3 scripts/release/product_version.py)"; \
		scripts/airgap/scan-bundle-secrets.sh ".hexdns-airgap-bundles/hexdns-airgap-$$version"

support-secret-scan:
	@if [ -d "$(HEXDNS_SUPPORT_BUNDLE_DIR)" ]; then \
		scripts/airgap/scan-bundle-secrets.sh "$(HEXDNS_SUPPORT_BUNDLE_DIR)"; \
	elif [ "$${HEXDNS_REQUIRE_SUPPORT_BUNDLE_SCAN:-false}" = true ]; then \
		printf 'ERROR support secret scan required but no local support bundle directory exists at %s\n' "$(HEXDNS_SUPPORT_BUNDLE_DIR)" >&2; exit 2; \
	else \
		printf 'SKIP support secret scan: no local support bundle directory at %s\n' "$(HEXDNS_SUPPORT_BUNDLE_DIR)"; \
	fi

frontend-contract-fixtures:
	scripts/release/frontend-contract-fixtures.py --write

frontend-contract-fixtures-check:
	scripts/release/frontend-contract-fixtures.py --check

frontend-contract-fixtures-write:
	scripts/release/frontend-contract-fixtures.py --write

api-contract-smoke:
	scripts/release/api-contract-smoke.sh

network-smoke:
	scripts/dev/hexdns-network-smoke.sh

rc-validate:
	scripts/release/rc-validate.sh

rc-bundle:
	scripts/release/create-rc-bundle.sh

rc-demo-smoke:
	scripts/release/rc-demo-smoke.sh

frontend-quality-image:
	scripts/quality/frontend-docker.sh approve-postgres-image
	scripts/quality/frontend-docker.sh build-manager-image
	scripts/quality/frontend-docker.sh build-image

frontend-quality-image-bundle-export:
	@set -eu; bundle="$${HEXDNS_FRONTEND_QUALITY_IMAGE_BUNDLE:-.hexdns-airgap-work/frontend-quality-image-bundle}"; \
		python3 scripts/quality/frontend_quality_image_bundle.py export --repo-root . --bundle "$$bundle"

frontend-quality-image-bundle-verify:
	@set -eu; bundle="$${HEXDNS_FRONTEND_QUALITY_IMAGE_BUNDLE:-.hexdns-airgap-work/frontend-quality-image-bundle}"; \
		digest="$${HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256:?set HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256 from an independent trusted channel}"; \
		python3 scripts/quality/frontend_quality_image_bundle.py verify --repo-root . --bundle "$$bundle" --expected-manifest-sha256 "$$digest"

frontend-quality-image-bundle-import:
	@set -eu; bundle="$${HEXDNS_FRONTEND_QUALITY_IMAGE_BUNDLE:-.hexdns-airgap-work/frontend-quality-image-bundle}"; \
		digest="$${HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256:?set HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256 from an independent trusted channel}"; \
		context="$${HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT:?set HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT to an explicit clean target}"; \
		daemon_id="$${HEXDNS_FRONTEND_QUALITY_DAEMON_ID:?set HEXDNS_FRONTEND_QUALITY_DAEMON_ID from the target daemon}"; \
		python3 scripts/quality/frontend_quality_image_bundle.py import --repo-root . --bundle "$$bundle" --expected-manifest-sha256 "$$digest" --docker-context "$$context" --expected-daemon-id "$$daemon_id"

frontend-quality-offline-qualify:
	@set -eu; bundle="$${HEXDNS_FRONTEND_QUALITY_IMAGE_BUNDLE:-.hexdns-airgap-work/frontend-quality-image-bundle}"; \
		digest="$${HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256:?set HEXDNS_FRONTEND_QUALITY_MANIFEST_SHA256 from an independent trusted channel}"; \
		context="$${HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT:?set HEXDNS_FRONTEND_QUALITY_DOCKER_CONTEXT to an explicit clean target}"; \
		daemon_id="$${HEXDNS_FRONTEND_QUALITY_DAEMON_ID:?set HEXDNS_FRONTEND_QUALITY_DAEMON_ID from the target daemon}"; \
		run_id="$${HEXDNS_FRONTEND_QUALITY_RUN_ID:?set a unique lowercase HEXDNS_FRONTEND_QUALITY_RUN_ID}"; \
		egress="$${HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION:?set HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION to the externally issued canonical JSON file}"; \
		egress_sha="$${HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION_SHA256:?set HEXDNS_FRONTEND_QUALITY_EGRESS_ATTESTATION_SHA256 from an independent trusted channel}"; \
		python3 scripts/quality/frontend_quality_image_bundle.py qualify --repo-root . --bundle "$$bundle" --expected-manifest-sha256 "$$digest" --docker-context "$$context" --expected-daemon-id "$$daemon_id" --run-id "$$run_id" --egress-attestation "$$egress" --expected-egress-attestation-sha256 "$$egress_sha"

frontend-quality-preflight:
	scripts/quality/frontend-docker.sh preflight

frontend-quality-build:
	scripts/quality/frontend-docker.sh build

frontend-quality-lint:
	scripts/quality/frontend-docker.sh lint

frontend-quality-prepare:
	scripts/quality/frontend-docker.sh playwright-prepare

frontend-quality-contract:
	@set -eu; run_id="t0395-$$(git rev-parse --short=8 HEAD)-$$$$"; \
			HEXDNS_EVIDENCE_RUN_ID="$$run_id" scripts/dev/lab-version-parity-e2e.sh frontend-quality "$$run_id" contract

frontend-quality-all:
	@set -eu; run_id="t0395-$$(git rev-parse --short=8 HEAD)-$$$$"; \
			HEXDNS_EVIDENCE_RUN_ID="$$run_id" scripts/dev/lab-version-parity-e2e.sh frontend-quality "$$run_id" all

frontend-build: frontend-quality-build

frontend-lint: frontend-quality-lint

frontend-api-smoke:
	scripts/dev/frontend-api-smoke.sh

fullstack-smoke:
	scripts/dev/fullstack-smoke.sh

e2e-install: frontend-quality-prepare

e2e-smoke:
	cd hexdns-console && npm run e2e:smoke

e2e-api:
	cd hexdns-console && npm run e2e:api

e2e-mock:
	cd hexdns-console && npm run e2e:mock

e2e-roles:
	cd hexdns-console && npm run e2e:roles

e2e-critical:
	cd hexdns-console && npm run e2e:critical

e2e-api-contract:
	cd hexdns-console && npm run e2e:api-contract

e2e-mutation-contract:
	cd hexdns-console && npm run e2e:mutation-contract

e2e-role-matrix:
	cd hexdns-console && npm run e2e:role-matrix

e2e-mock-contract:
	cd hexdns-console && npm run e2e:mock-contract

e2e-route-crawler:
	cd hexdns-console && npm run e2e:route-crawler

e2e-no-secrets:
	cd hexdns-console && npm run e2e:no-secrets

e2e-full-contract: frontend-quality-contract

e2e-all:
	scripts/dev/lab-e2e-all.sh

e2e-report-clean:
	rm -rf hexdns-console/playwright-report hexdns-console/test-results hexdns-console/.playwright hexdns-console/e2e/artifacts

bruno-smoke: bruno-manager-public-smoke

bruno-manager-public-smoke:
	scripts/dev/bruno-smoke.sh manager-public

bruno-manager-auth-smoke:
	scripts/dev/bruno-smoke.sh manager-auth

bruno-hexshield-smoke:
	scripts/dev/bruno-smoke.sh hexshield

lab-e2e-smoke:
	scripts/dev/lab-e2e-smoke.sh

lab-e2e-full-contract:
	scripts/dev/lab-e2e-full-contract.sh

lab-version-parity-e2e:
	scripts/dev/lab-version-parity-e2e.sh

version-parity-regression:
	env -u HEXDNS_ENABLE_RESTORE -u HEXDNS_BACKUP_RETENTION_DAYS scripts/release/version-parity-regression.sh
