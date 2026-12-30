# Control Plane Core Runbook

Status: AS_BUILT for CP7H developer verification with external gates
Owner: HexShield engineering
Last verified date: 2026-07-27
Verification method: Docker Compose core, pki, gateway, identity, observability, backup/restore, browser, API contract, tracker, and evidence-readiness smokes using public HTTP API, dashboard route, PostgreSQL, step-ca, HexDNS DNS-01 fixture, Envoy gateway, worker/API restart, and local runtime profiles.

## Current Implementation

CP1 adds:

- PostgreSQL migration `migrations/001_core_control_plane.sql`;
- API server `services/api/server.js`;
- worker entrypoint `services/worker/worker.js`;
- application registry logic in `internal/control-plane/`;
- Docker Compose definition in `deploy/compose/docker-compose.yml`;
- smoke script `scripts/cp1/smoke.mjs`;
- Machine-readable API contract `schemas/hexshield-control-plane.openapi.json`, human-QA contract `docs/api/CONTROL_PLANE_API_CONTRACTS.md`, internal runtime contract `docs/api/INTERNAL_RUNTIME_CONTRACTS.md`, and frontend handoff `docs/api/FRONTEND_API_HANDOFF.md`.
- Compose smoke `scripts/cp1/compose-smoke.mjs`.

CP2 adds:

- PostgreSQL migration `migrations/002_pki_certificate_inventory.sql`;
- certificate request, version, and renewal inventory logic in `internal/control-plane/certificates.js`;
- real ACME DNS-01 issuance logic in `internal/control-plane/pki-issuer.js`;
- HexDNS DNS-01 provider logic in `internal/integrations/hexdns/dns01.js`;
- Docker HexDNS DNS-01 fixture in `services/hexdns-fixture/server.js`;
- step-ca development initialization scripts in `scripts/cp2/`;
- Certificate Center dashboard fields in `services/api/server.js`;
- Docker Compose `pki` profile with pinned official `smallstep/step-ca`.

CP3 currently adds:

- static Envoy gateway config `deploy/envoy/gateway-a.yaml`;
- Docker `gateway` profile service `envoy-gateway-a`;
- internal-only test backend `services/test-backend/server.js`;
- REST xDS service `services/xds/server.js`;
- backend mTLS runtime certificate preparation `scripts/cp3/prepare-backend-mtls.mjs`;
- gateway smoke script `scripts/cp3/compose-smoke.mjs`.
- xDS endpoint smoke script `scripts/cp3/xds-smoke.mjs`.

## Local Bootstrap Path

The default [Compose lab](../../deploy/compose/docker-compose.yml) binds
the API to `127.0.0.1:18080` unless the host port is overridden. Login is
explicitly disabled in this isolated lab. Use the
[local login overlay](../../deploy/compose/docker-compose.local-auth.yml)
for local operator accounts. [Identity and policy](IDENTITY_AND_POLICY.md)
describes separate OIDC and Keycloak workflows.

From the repository root, install the locked dependencies and follow the
[lab environment steps](../../deploy/lab/LAB_DEPLOYMENT_GUIDE.md) before
starting any CP1, CP2 or CP3 project below. Supply `HEXSHIELD_DB_SECRET`
through protected lab configuration. Do not type its value on a command
line or include it in evidence. The examples assume a trusted lab
environment, external application records disabled and free default ports.
Run `npm run cp3:prepare-dev-auth` before the first startup to provide the
probe credential. Each named project has its own volumes.

The reference Compose file is an explicit lab profile: DB clients set
`HEXSHIELD_DEPLOYMENT_PROFILE=lab` and `HEXSHIELD_DB_ALLOW_PLAINTEXT_LAB=true`
for the private Docker network. A production or stage deployment must not reuse
that exception. Production/stage DB URLs must use `sslmode=verify-full`, a
trusted root certificate (`sslrootcert` or `PGSSLROOTCERT`), and the
purpose-specific roles in `deploy/postgres/production-roles.sql` such as
`hexshield_api`, `hexshield_worker`, `hexshield_xds`, and `hexshield_sds`.

```bash
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp1 up -d
node scripts/cp1/compose-smoke.mjs
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp1 restart hexshield-api hexshield-worker
HEXSHIELD_COMPOSE_SMOKE_ID=cp1-restart-final node scripts/cp1/compose-smoke.mjs
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp1 down --remove-orphans
```

## CP2 PKI Bootstrap Path

CP2 uses a local development PKI profile. The API and fixture are loopback-bound; the `step-ca` service is also loopback-bound for developer inspection and reachable by the worker over the project Docker network. This profile is not a production CA custody model.

Prepare the disposable development CA password file. The command prints only file metadata and keeps the generated value out of stdout:

```bash
npm run cp2:prepare-pki-dev
```

Start and verify the PKI profile:

```bash
HEXSHIELD_CP2_ISSUANCE_ENABLED=true docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp2 --profile pki up -d --force-recreate
npm run cp2:compose-smoke
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp2 --profile pki restart hexshield-step-ca hexshield-worker
npm run cp2:compose-smoke
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp2 --profile pki down --remove-orphans
```

The development `step-ca` image is pinned as:

```text
smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270
```

The development CA password file lives under `.hexshield-dev/`, is ignored by git, and should have mode `0600`. To rotate it for a fresh disposable CA setup, run `npm run cp2:prepare-pki-dev` with the rotation environment flag set to `true`.

## CP2 Verified Smoke

The verified CP2 Docker smoke registered `app.hexshield.test`, requested a `gateway-server` certificate, completed real ACME DNS-01 issuance through `step-ca`, used the Docker HexDNS DNS-01 contract fixture for present/check/cleanup, persisted one immutable certificate version, scheduled one renewal job, and rendered `Certificate issued` in the dashboard:

```json
{
  "ok": true,
  "registered_status": 201,
  "requested_status": 202,
  "replayed_status": 202,
  "replayed_same_request": true,
  "invalid_profile_status": 400,
  "certificate_status": "ISSUED",
  "serial_present": true,
  "fingerprint_present": true,
  "operations": {
    "applications": 1,
    "certificate_requests": 1,
    "certificate_versions": 1,
    "outbox_pending": 0,
    "outbox_processed": 2,
    "audit_events": 5
  },
  "dashboard_status": 200,
  "fixture_records_after_cleanup": 0
}
```

After restarting `hexshield-step-ca` and `hexshield-worker`, the same smoke passed idempotently with the same request and certificate IDs. The step-ca restart reused the persisted development CA volume and did not reprint password material.

`ISSUED` means the CA produced a certificate and HexShield validated and inventoried it. `ACTIVE` now requires the CP3 reference-path independent probe to prove the Envoy/data-plane path is serving the exact application domain with backend mTLS and sanitized identity headers. CP3 now dev-verifies authenticated HTTPS xDS transport, remote gRPC SDS delivery and rotation for the reference gateway certificate, SDS delivery of the backend trust-bundle validation context, invalid-secret NACK retention, and reference-path continuity while xDS and SDS are stopped. Do not generalize this to production operator APIs or production outage behavior until those slices have evidence.

## CP3 Gateway Bootstrap Path

CP3 currently has a partial gateway runtime profile. It proves live Envoy exact hostname enforcement with a CP2-issued certificate, explicit HTTP/2 `:authority` enforcement, backend mTLS with Docker step-ca-issued runtime certificates, REST LDS/RDS/CDS/EDS xDS delivery over HTTPS mTLS, remote gRPC SDS delivery and rotation of the reference gateway certificate, authenticated remote gRPC SDS delivery of the backend trust-bundle validation context, live bad-secret NACK retention, independent probe-gated `ACTIVE` transition, protected Envoy admin exposure, and reference-path continuity while xDS and SDS are stopped. It does not yet implement production operator-grade key custody or independent QA acceptance.

ADR-CP-022 accepts independent REST LDS/RDS/CDS/EDS plus remote gRPC SDS as the CP3 reference posture. REST xDS discovery is protected by TLS 1.3, xDS server DNS SAN validation for `xds.hexshield.test`, and gateway client-certificate identity `gateway-a.hexshield.test`; unauthenticated discovery is rejected. The CP3 Docker profile intentionally does not use ADS/gRPC aggregation. ADS is deferred until a later multi-gateway, HA, or control-plane scaling slice defines concrete stream ordering, replay, backpressure, and outage verification.

Run the PKI setup first so the gateway certificate exists:

```bash
npm run cp2:prepare-pki-dev
npm run cp3:prepare-dev-auth
HEXSHIELD_CP2_ISSUANCE_ENABLED=true docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp3 --profile pki up -d --force-recreate hexshield-db hexshield-api hexshield-worker hexshield-hexdns-fixture hexshield-step-ca
npm run cp2:compose-smoke
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp3 --profile pki exec -T hexshield-worker node scripts/cp3/prepare-backend-mtls.mjs
```

Start the gateway profile after issuance. The aggregate smoke uses the public CA root and creates a temporary protected client directory for its management checks.

```bash
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp3 --profile gateway up -d --force-recreate hexshield-test-backend hexshield-xds hexshield-sds envoy-gateway-a hexshield-probe
docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp3 --profile pki cp hexshield-step-ca:/home/step/certs/root_ca.crt /tmp/hexshield-cp3-root-ca.crt
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:qa-public-interface-smoke
```

For individual component checks, first supply the CA path and the required
mTLS client file references (`HEXSHIELD_CP3_CONTROL_CERT` and
`HEXSHIELD_CP3_CONTROL_KEY`) via the approved lab credential process.
The aggregate smoke removes its own temporary client material on exit.

```bash
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:compose-smoke
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:h2-authority-smoke
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:xds-smoke
npm run cp3:admin-smoke
npm run cp3:nonroot-key-custody-smoke
npm run cp3:sds-smoke
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:sds-rotation-smoke
npm run cp3:probe-smoke
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:outage-smoke
```

`cp3:prepare-dev-auth` creates an ignored, owner-only laboratory probe-auth file. The
aggregate harness uses a temporary scoped controller certificate, resets only the
project test database rows it owns, force-recreates the gateway services, and
removes the temporary controller files. It runs the outage check last because that
check stops `hexshield-xds` and `hexshield-sds`. It reports `QA_PENDING`,
`qa_full_claimed: false`, and `independent_qa_required: true`; passing the harness
is developer-run runtime evidence and does not replace independent black-box QA
signoff.

The gateway smoke verifies:

```json
{
  "ok": true,
  "accepted_status": 200,
  "backend_service": "hexshield-test-backend",
  "accepted_host": "app.hexshield.test",
  "backend_mtls_authorized": true,
  "backend_client_subject": "gateway-a.hexshield.test",
  "xds_dynamic_served": true,
  "xds_authenticated": true,
  "sds_trust_bundle_ack": "gateway-a-trust-v1",
  "xds_listener_version": "gateway-a-v1",
  "xds_route_version": "gateway-a-v1",
  "xds_cluster_version": "gateway-a-v1",
  "xds_endpoint_version": "gateway-a-v1",
  "xds_endpoint_requests": 32,
  "identity_headers_sanitized": true,
  "wrong_host_status": 404,
  "raw_ip_host_status": 404,
  "suffix_host_status": 404,
  "wrong_sni_rejected": true,
  "missing_sni_rejected": true,
  "direct_backend_blocked": true
}
```

The HTTP/2 authority smoke verifies ALPN negotiation and exact `:authority` routing through the same public TLS gateway:

```json
{
  "ok": true,
  "accepted_status": 200,
  "negotiated_protocol": "h2",
  "accepted_authority": "app.hexshield.test",
  "backend_service": "hexshield-test-backend",
  "backend_mtls_authorized": true,
  "backend_client_subject": "gateway-a.hexshield.test",
  "identity_headers_sanitized": true,
  "wrong_authority_status": 404,
  "raw_ip_authority_status": 404,
  "suffix_authority_status": 404
}
```

The SDS state smoke verifies that SDS serves secrets only after both node ID and gateway client-certificate identity match the reference gateway:

```json
{
  "ok": true,
  "transport": "grpc-mtls",
  "allowed_node_id": "gateway-a",
  "expected_client_identity": "gateway-a.hexshield.test",
  "secret_name": "app.hexshield.test/gateway-server",
  "authenticated_requests": 2,
  "last_authenticated_identity": "gateway-a.hexshield.test",
  "trust_bundle_secret_name": "hexshield.test/backend-trust-bundle",
  "trust_bundle_authenticated_requests": 2,
  "trust_bundle_last_authenticated_identity": "gateway-a.hexshield.test"
}
```

The admin exposure smoke verifies that the Envoy admin listener remains loopback-only inside the gateway container and is not published as a Docker host port:

```json
{
  "ok": true,
  "admin_config_loopback": true,
  "compose_admin_unpublished": true,
  "compose_gateway_published": true,
  "gateway_published_port": "127.0.0.1:19443",
  "admin_port_published": false,
  "host_admin_unreachable": true
}
```

The non-root key-custody smoke verifies that the Envoy process runs as UID/GID `101`, that required runtime private keys remain owner-only, that runtime services mount only scoped identity volumes, and that foreign private-key reads are reported only as booleans. It also verifies that runtime services read the public trust-bundle copy instead of traversing step-ca's protected volume:

```json
{
  "ok": true,
  "compose_non_root_user": true,
  "compose_runtime_owner": true,
  "broad_pki_artifact_mount_absent": true,
  "runtime_mounts_scoped": true,
  "envoy_uid": 101,
  "envoy_gid": 101,
  "runtime_non_root": true,
  "runtime_keys_owner_only": true,
  "runtime_trust_bundle_readable": true,
  "foreign_private_keys_blocked": true,
  "service_results": [
    {
      "service": "envoy-gateway-a",
      "required_private_keys": [
        {
          "scope": "required",
          "readable": true,
          "path": "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.key"
        }
      ],
      "forbidden_private_keys": [
        {
          "scope": "forbidden",
          "readable": false,
          "path": "/var/lib/hexshield/pki/live/backend.hexshield.test/backend-server.key"
        }
      ],
      "required_private_key_stats": [
        {
          "mode": "600",
          "uid": 101,
          "gid": 101,
          "path": "/var/lib/hexshield/pki/live/app.hexshield.test/gateway-server.key"
        }
      ],
      "trust_bundle_readable": true
    }
  ]
}
```

The probe smoke verifies the activation path through public Compose ports and the dashboard:

```json
{
  "ok": true,
  "probe_status": 202,
  "probe_result": "PASS",
  "activation_status": "ACTIVE",
  "application_status": "ACTIVE",
  "timeline_events": 2,
  "dashboard_status": 200,
  "dashboard_activation_visible": true
}
```

The outage smoke stops only `hexshield-xds` and `hexshield-sds`, then verifies the already-loaded data plane keeps serving the exact application route:

```json
{
  "ok": true,
  "control_plane_stopped": true,
  "xds_unavailable": true,
  "sds_unavailable": true,
  "before_status": 200,
  "after_status": 200,
  "serial_retained_during_outage": true,
  "backend_mtls_authorized_after": true,
  "backend_client_subject_after": "gateway-a.hexshield.test",
  "identity_headers_sanitized_after": true,
  "wrong_host_status": 404,
  "raw_ip_host_status": 404,
  "suffix_host_status": 404,
  "wrong_sni_rejected": true,
  "missing_sni_rejected": true,
  "direct_backend_blocked": true
}
```

Clean the project-scoped CP3 stack with:

```bash
HEXSHIELD_CP2_ISSUANCE_ENABLED=true docker compose -f deploy/compose/docker-compose.yml -p hexshield-cp3 --profile pki --profile gateway down --remove-orphans
rm -f /tmp/hexshield-cp3-root-ca.crt
```

Current EDS posture: CP3-008 retains a Docker reference backend fixture on the backend-only Compose subnet at project-scoped development IP `172.31.1.82`, with upstream TLS still using SNI and DNS SAN validation for `backend.hexshield.test`. The production xDS service no longer starts with this reference backend; it starts without application routes and publishes exact SNI/Host resources only after application desired state is delivered. EDS remains REST-based and is not yet a health-weighted ADS/gRPC aggregation model.

## Verified Smoke

The first verified local smoke used a project-scoped `postgres:16-alpine` container and ran:

```bash
DATABASE_URL=postgres://hexshield@127.0.0.1:15432/hexshield node scripts/cp1/smoke.mjs
```

Result:

```json
{
  "ok": true,
  "created_status": 201,
  "replayed_status": 201,
  "applications": 1,
  "worker_processed": 1,
  "audit_events": 2
}
```

The Docker Compose smoke started `hexshield-db`, `hexshield-api`, and `hexshield-worker`, then registered the reference application through the public HTTP API:

```json
{
  "ok": true,
  "ready_status": 200,
  "created_status": 201,
  "replayed_status": 201,
  "applications": 1,
  "before_operations": {
    "applications": 0,
    "outbox_pending": 0,
    "outbox_processed": 0,
    "audit_events": 0
  },
  "operations": {
    "applications": 1,
    "outbox_pending": 0,
    "outbox_processed": 1,
    "audit_events": 2
  },
  "dashboard_status": 200
}
```

After restarting API and worker, the post-restart smoke passed and proved persistence plus worker processing:

```json
{
  "ok": true,
  "ready_status": 200,
  "created_status": 201,
  "replayed_status": 201,
  "applications": 1,
  "before_operations": {
    "applications": 1,
    "outbox_pending": 0,
    "outbox_processed": 1,
    "audit_events": 2
  },
  "operations": {
    "applications": 1,
    "outbox_pending": 0,
    "outbox_processed": 2,
    "audit_events": 4
  },
  "dashboard_status": 200
}
```

No database password was used in the first local smoke. The Compose file requires `HEXSHIELD_DB_SECRET` from the operator environment and must not store a raw password in the repository.

## Public API

- `GET /healthz`
- `GET /readyz`
- `POST /api/v1/applications`
- `GET /api/v1/applications`
- `GET /api/v1/applications/{id}`
- `GET /api/v1/certificates`
- `GET /api/v1/activations`
- `POST /api/v1/applications/{id}/certificates`
- `POST /api/v1/applications/{id}/dns/manual-request`
- `POST /api/v1/applications/{id}/dns/manual-observations`
- `GET /api/v1/applications/{id}/activation`
- `POST /api/v1/applications/{id}/probe-results`
- `GET /api/v1/operations/summary`
- `GET /metrics`
- `GET /dashboard`

For the full request/response contract and QA sequence, use:

- `docs/api/README.md`
- `docs/api/CONTROL_PLANE_API_CONTRACTS.md`
- `schemas/hexshield-control-plane.openapi.json`
- `docs/api/FRONTEND_API_HANDOFF.md`
- `docs/api/INTERNAL_RUNTIME_CONTRACTS.md`
- `schemas/hexshield-api-surface.manifest.json`

The public API currently has 32 path templates and 35 operations. The `/dashboard` routes are server-rendered from persisted API state and include server-posted operator forms for application onboarding, lifecycle actions, certificate requests, and access/session operations; browser-side frontend code must not call xDS, SDS, PostgreSQL, HexDNS fixture, Envoy admin, or worker-control endpoints.

`POST /api/v1/applications` requires `Idempotency-Key`. The current reference path validates `app.hexshield.test`, creates generation 1, records audit evidence, and queues an outbox event.

`POST /api/v1/applications/{id}/certificates` requires `Idempotency-Key`. The CP2 reference path accepts only the `gateway-server` profile and only a DNS identity that exactly matches the application domain.

`POST /api/v1/applications/{id}/dns/manual-request` implements the current manual application DNS mode. It returns the exact HexDNS operator request for the approved Envoy gateway target, including zone, FQDN, record type, complete RRset, TTL, expected gateway/VIP target, application generation, and correlation ID. It records `DNS_MANUAL_ACTION_REQUIRED` in the activation timeline and updates the application status to `DNS_MANUAL_ACTION_REQUIRED`. It does not call HexDNS application-record APIs.

`POST /api/v1/applications/{id}/dns/manual-observations` records independent authoritative DNS observation evidence for the current generation. It marks DNS as `DNS_OBSERVED` only when the observed RRset matches the generated gateway target and does not point at the backend. This is manual DNS evidence, not HexDNS API deployment evidence.

For developer-run public-runtime verification of the manual DNS path, start the core Compose services and run:

```sh
npm run cp3:manual-dns-smoke
```

The smoke uses only public API and dashboard endpoints. It registers `app.hexshield.test`, verifies backend DNS targets are rejected, confirms the generated CNAME points at `gateway-a.hexshield.test`, rejects an authoritative observation that points at `backend.hexshield.test`, accepts the gateway observation as `DNS_OBSERVED`, and checks the dashboard shows both DNS action required and DNS verified states. The dashboard also shows the manual DNS limitation: DNS was manually applied and independently verified, not automatically deployed by HexShield. This is runtime evidence, not independent QA/UAT signoff.

`GET /metrics` emits Prometheus text exposition for persisted API state: application count, certificate request count, certificate version count, activation event count, pending/processed outbox count, and audit event count. It also includes static evidence-gate labels showing that the endpoint contains no live HexDNS evidence, no human QA signoff, and no production-ready claim. CP6A-001 verifies the endpoint format and redaction through the public HTTP route. This is API metrics evidence only; it does not prove a deployed Prometheus server, Grafana dashboard, OpenTelemetry pipeline, alerting, or production readiness.

For local Docker Prometheus scrape verification:

```sh
npm run cp6:prometheus-runtime-smoke
```

The smoke starts the `observability` Compose profile with `hexshield-db`, `hexshield-api`, and `hexshield-prometheus`, registers the reference application, verifies Prometheus can query `hexshield_applications_total` and `hexshield_metrics_info`, and tears down the project-scoped containers and volumes. Prometheus is published only on loopback `127.0.0.1:19090`, scrapes `hexshield-api:8080/metrics` on the internal Compose network, runs with `no-new-privileges`, dropped capabilities, read-only filesystem, and a writable tmpfs TSDB path. CP6B-001 records this as local Docker Prometheus runtime evidence only; Grafana, OpenTelemetry, alerting, independent QA/UAT, and production readiness remain pending.

For local Docker Grafana provisioning and Prometheus alert-rule verification:

```sh
npm run cp6:grafana-alerts-smoke
```

The smoke starts the same observability profile with `hexshield-grafana`, verifies Prometheus loaded the `HexShieldOutboxPending`, `HexShieldMetricsMissing`, and `HexShieldProductionReadyClaim` alert rules, verifies Grafana provisioned the `HexShield Prometheus` datasource and `HexShield Operations` dashboard, and tears down project-scoped containers and volumes. Grafana is published only on loopback `127.0.0.1:13000`, uses anonymous viewer-only local access, disables the login form and initial admin creation, runs with `no-new-privileges`, dropped capabilities, read-only filesystem, and writable tmpfs runtime paths. CP6C-001 records this as local Docker Grafana and alert-rule evidence only; alert delivery, OpenTelemetry, independent QA/UAT, and production readiness remain pending.

For local Docker Alertmanager delivery verification:

```sh
npm run cp6:alert-delivery-smoke
```

The smoke starts Prometheus, Alertmanager, and an internal-only HexShield alert webhook. Prometheus fires the local-only `HexShieldAlertDeliverySmoke` rule, Alertmanager receives it, the webhook accepts the sanitized alert payload, and the smoke verifies all three states before tearing down project-scoped containers and volumes. Alertmanager is published only on loopback `127.0.0.1:19093`; the webhook has no host-published port, runs as UID/GID `1000:1000`, drops Linux capabilities, and uses `no-new-privileges`. CP6I-001 records this as local alert-delivery evidence only; it is not production paging, incident-response owner signoff, independent QA/UAT, or production readiness.

For local Docker OpenTelemetry Collector metrics-pipeline verification:

```sh
npm run cp6:otel-runtime-smoke
```

The smoke starts the observability profile with `hexshield-otel-collector`, registers the reference application, verifies the collector health endpoint, verifies the collector has accepted metric points from the HexShield API Prometheus receiver, and tears down project-scoped containers and volumes. The collector health endpoint is published only on loopback `127.0.0.1:13133`, collector self-metrics are published only on loopback `127.0.0.1:18888`, and the pipeline uses a Prometheus receiver for `hexshield-api:8080/metrics` plus a debug exporter for local evidence. CP6D-001 records this as local Docker OpenTelemetry metrics-pipeline evidence only; distributed tracing, log export, alert delivery, independent QA/UAT, and production readiness remain pending.

For local Docker OpenTelemetry trace and log export verification:

```bash
npm run cp6:telemetry-export-smoke
```

The smoke starts the observability profile with `hexshield-otel-collector`, posts deterministic `TEST_FIXTURE_ONLY` OTLP/HTTP trace and log records to the collector over loopback `127.0.0.1:14318`, verifies the collector accepted spans and log records through its loopback self-metrics endpoint, and tears down project-scoped containers and volumes. CP6J-001 records this as local trace/log export pipeline evidence only; it is not production telemetry retention, production paging, incident-response owner signoff, independent QA/UAT, or production readiness.

For local Docker PostgreSQL backup/restore verification:

```sh
npm run cp6:backup-restore-smoke
```

The smoke starts the core Compose services, registers the reference application, captures a data-only logical PostgreSQL dump in memory, tears down the project volumes, starts a fresh database/API pair, restores the dump through `psql`, verifies the reference application is present through the public API, and tears down project-scoped containers and volumes. CP6E-001 records this as local logical backup/restore evidence only; it is not production disaster-recovery signoff, PITR, encrypted offsite backup, HA, independent QA/UAT, or production readiness.

For local Docker multi-instance control-plane verification:

```sh
npm run cp6:ha-runtime-smoke
```

The smoke starts the core API first so migrations complete, then starts an internal-only secondary API and a second worker with the `ha` Compose profile. It registers the reference application through the loopback primary API, verifies the secondary API observes the same persisted application state through the internal Compose network, verifies the worker set processes the outbox event, and tears down project-scoped containers and volumes. The secondary API publishes no host port, runs as UID/GID `1000:1000`, drops Linux capabilities, and uses `no-new-privileges`. CP6F-001 records this as local multi-API and multi-worker runtime evidence only; it is not production load-balancer, database HA, failover, independent QA/UAT, or production readiness.

For local offline release integrity, provenance, and anti-rollback verification:

```sh
npm run cp6:release-integrity-smoke
```

The smoke builds local offline bundles, signs release attestations with a generated lab Ed25519 key, verifies the upgrade candidate against the attested manifest, checksum hashes, artifact-set digest, and complete offline bundle verification result, rejects rollback to an older bundle unless the exact rollback target is explicitly allowed, verifies that the explicit rollback path works, verifies signed-manifest tamper detection, verifies post-attestation extra-member rejection, and removes temporary bundle directories. CP6G-001 records this as local release-integrity evidence only; it is not production release signing approval, provenance-service attestation, independent QA/UAT, or production readiness.

For a local automated failure-regression gate:

```sh
npm run cp6:failure-regression-smoke
```

The gate runs targeted negative/fail-closed tests for DNS-01 and HexDNS contracts, gateway/backend identity, identity and policy enforcement, certificate lifecycle recovery, and release-integrity tamper/rollback behavior. It writes one redacted machine-readable result and reports live HexDNS failure evidence plus human QA/UAT as separate blocked or pending gates instead of treating them as passed. CP6K-001 records this as local automated failure-regression evidence only; it is not independent QA/UAT, live HexDNS evidence, or production readiness.

For a local automated release-regression gate:

```sh
npm run cp6:release-regression-smoke
```

The gate runs the local unit regression, build/lint, format check, secret scan, tracker validation, GA readiness check, release-integrity smoke, failure-regression smoke, whitespace diff check, retired DNS product-name scan, cleanup dry-run, and temporary release-directory cleanup check. It writes one redacted machine-readable result and reports live HexDNS, production release signing approval, and human QA/UAT as separate blocked or pending gates instead of treating them as passed. CP6H-001 records this as local automated release-regression evidence only; it is not independent QA/UAT or production readiness.

For a local automated QA handoff gate:

```sh
npm run cp7:automated-qa-smoke
```

The gate runs fixture dashboard accessibility and workflow checks, CP4 authentication/policy/dashboard API smokes, the CP6 failure-regression gate, and the CP6 release-regression gate. It reports independent QA, UAT, and live HexDNS as separate pending or blocked gates and keeps `qa_full_claimed` false. CP7A-001 records this as local automated QA handoff evidence only; it is not human QA/UAT signoff, live HexDNS proof, or production readiness.

For local evidence-readiness validation:

```sh
npm run cp7:evidence-readiness-smoke
```

This command validates tracker synchronization, required evidence-manifest flags, fixture/live HexDNS boundaries, QA_FULL human-signoff rules, production-gate eligibility rules, and production-ready claim guards. It reports live HexDNS and production key custody as `BLOCKED_EXTERNAL` and independent QA/UAT as `QA_SIGNOFF_PENDING`; those gates are not converted into passed evidence.

`GET /dashboard` renders an operator dashboard backed by persisted API state from applications, certificate center rows, and activation timelines. It includes Overview, Applications, Certificates, Gateways, Access Policies, Users and Devices, Operations, Audit, and Settings navigation; DNS action instructions; application onboarding steps; operator workflow state cards; activation next-safe-action text; and expandable technical evidence for xDS version, SDS gateway secret version, certificate serial/SAN, and backend identity verification. CP3F-001 verifies the persisted dashboard route, CP3F-002 verifies fixture accessibility/browser inspection, CP3F-003 verifies Docker runtime accessibility, CP3F-004 verifies fixture failure-state plus Docker runtime workflow smoke, CP3F-005 verifies browser-driven fixture workflow, keyboard focus, and responsive behavior, and CP3F-006 verifies browser-driven Docker runtime workflow, keyboard focus, and responsive behavior. Independent QA/UAT remains pending.

For fixture-only dashboard accessibility verification without a Docker runtime stack:

```sh
HEXSHIELD_DASHBOARD_FIXTURE=true npm run cp3:dashboard-accessibility-smoke
```

This starts a `TEST_FIXTURE_ONLY` in-process API dashboard, fetches `/dashboard`, and verifies primary navigation, required sections, labeled tables, manual DNS labels, manual-not-automated disclosure, technical evidence labels, visible status text, focus styling, responsive CSS, no duplicate IDs, and no obvious secret markers. This fixture evidence must not be called live HexDNS proof, Docker runtime evidence, independent QA, or production readiness.

For Docker/runtime dashboard accessibility verification, run the smoke against a running API after manual DNS and probe activation have populated persisted state:

```sh
npm run cp3:dashboard-accessibility-smoke
```

The CP3 aggregate handoff harness now runs this live dashboard smoke after independent probe activation and before control-plane outage testing. CP3F-003 records a passing Docker runtime dashboard accessibility smoke with `contains_fixture_evidence: false`, `no_duplicate_ids: true`, and `qa_full_claimed: false`.

For fixture-only dashboard workflow and failure-state verification without a Docker runtime stack:

```sh
HEXSHIELD_DASHBOARD_FIXTURE=true npm run cp3:dashboard-workflow-smoke
```

This starts a `TEST_FIXTURE_ONLY` in-process API dashboard and verifies application onboarding steps plus happy path, invalid input, resume draft, manual DNS instructions, DNS verification failure/pending/observed, certificate failure/loaded, gateway configured/NACK, backend verified/failure, policy loaded/OPA failure, session expiry, device revocation, and recovery flow labels. Fixture OPA/session/device events are dashboard state coverage only; CP4 runtime identity and policy systems remain separate work.

For Docker/runtime dashboard workflow verification, run after manual DNS and probe activation have populated persisted state:

```sh
npm run cp3:dashboard-workflow-smoke
```

The CP3 aggregate handoff harness now runs this live dashboard workflow smoke after dashboard accessibility and before backend negative/runtime outage checks. CP3F-004 records passing fixture and Docker runtime workflow smokes with `contains_live_hexdns_evidence: false`, `qa_full_claimed: false`, and no production-readiness claim.

For Playwright browser fixture verification of the dashboard workflow:

```sh
HEXSHIELD_DASHBOARD_FIXTURE=true npm run cp3:dashboard-workflow-smoke -- --serve
```

Open the emitted `/dashboard` URL in Playwright. CP3F-005 verified desktop `1440x1000` and mobile `390x844` browser views, required workflow labels, keyboard Tab focus through primary navigation, no duplicate IDs, no nav/main overlap, mobile page width containment, table overflow wrappers, card fit, focus-visible CSS, and responsive CSS. Remove transient `.playwright-mcp` snapshot/log files after evidence capture. This is fixture browser evidence, not Docker runtime browser QA, independent QA/UAT, live HexDNS proof, or production readiness.

For Playwright browser verification against the Docker runtime dashboard, start the CP3 pki and gateway profiles, run `npm run cp3:manual-dns-smoke`, `HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:compose-smoke`, `npm run cp3:probe-smoke`, `npm run cp3:dashboard-workflow-smoke`, and `npm run cp3:dashboard-accessibility-smoke`, then open:

```text
http://127.0.0.1:18080/dashboard
```

CP3F-006 verified desktop `1440x1000` and mobile `390x844` browser views against the Docker API after manual DNS and probe activation populated persisted state. The run verified runtime Active/manual DNS/technical evidence text, keyboard focus through primary navigation, no duplicate IDs, no nav/main overlap, no rendered secret markers, mobile page width containment, table overflow wrappers, card fit, focus-visible CSS, and responsive CSS. Cleanup removed project-scoped containers, volumes, network, `/tmp/hexshield-cp3-root-ca.crt`, and transient `.playwright-mcp` artifacts. This is developer runtime browser evidence, not independent QA/UAT, live HexDNS proof, or production readiness.

CP3E-002 records the stronger independent probe contract passing in the Docker gateway profile. The probe records gateway certificate serial/fingerprint/SAN/validity, xDS version `gateway-a-v1`, SDS gateway secret version, and required checks for certificate chain, SAN, expiry, xDS generation, and SDS secret version before the application becomes `ACTIVE`. The Docker evidence remains developer runtime evidence, not independent QA/UAT.

CP3D-002 records the Docker runtime backend identity negative path. Run:

```sh
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:backend-identity-runtime-smoke
```

The smoke calls the development xDS backend-identity control, serves a snapshot with the wrong expected backend DNS SAN, verifies Envoy fails closed with HTTP 503, then restores `backend.hexshield.test` and verifies HTTP 200 with backend mTLS still authorized. The Docker reference path uses REST xDS, so runtime evidence records served xDS generation plus black-box Envoy behavior; it does not relabel a null REST ACK field as ACK evidence.

CP3D-003 records the Docker runtime backend certificate negative path. Run:

```sh
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:backend-certificate-runtime-smoke
```

The smoke backs up the Docker backend certificate material, swaps in a deterministic expired lab backend certificate, verifies Envoy fails closed with HTTP 503, swaps in a deterministic untrusted lab backend certificate, verifies HTTP 503 again, restores the original backend certificate material, and verifies HTTP 200 with backend mTLS still authorized. Temporary bad-certificate files are scoped under a HexShield temp directory and deleted by the smoke.

CP3D-004 records the Docker runtime SPIFFE URI SAN path. Run:

```sh
HEXSHIELD_CP3_ROOT_CA=/tmp/hexshield-cp3-root-ca.crt npm run cp3:backend-spiffe-runtime-smoke
```

The smoke backs up the Docker backend trust bundle and certificate material, installs a temporary lab CA plus backend certificate containing `spiffe://hexshield.test/ns/default/sa/backend`, switches xDS to `SPIFFE_URI_SAN`, verifies HTTP 200 through Envoy, switches xDS to a wrong SPIFFE URI, verifies HTTP 503, restores the original trust bundle and DNS SAN backend certificate, switches xDS back to `DNS_SAN`, and verifies HTTP 200. This is local Docker runtime evidence only; production SPIFFE/SPIRE issuance and production custody approval remain external gates.

`POST /api/v1/applications/{id}/probe-results` is intended for the Docker probe service. It marks the application `ACTIVE` only when the safe evidence reports `PASS`, exact domain and generation match, HTTP 200 from Envoy, backend service `hexshield-test-backend`, backend client subject `gateway-a.hexshield.test`, TLS verification, certificate chain verification, certificate SAN verification, certificate expiry check, exact SNI/Host verification, backend mTLS authorization, identity-header sanitization, xDS generation evidence, and SDS secret-version evidence.

## Project-Scoped Development Cleanup

After CP Docker smokes or phase verification, run a dry-run first:

```sh
npm run dev:clean -- --dry-run
```

Then remove only HexShield-scoped development resources:

```sh
npm run dev:clean
```

The cleanup command targets only known HexShield Docker Compose project names such as `hexshield-cp1`, `hexshield-cp2`, and `hexshield-cp3`, removes project-scoped orphan containers and volumes through Compose, and deletes only explicitly allowed temporary files under `/tmp` or `/private/tmp` whose basename starts with `hexshield-`. It refuses non-HexShield project names and paths outside that temporary scope.

Do not use `docker system prune` or `docker volume prune` for HexShield development cleanup. Those commands affect the user's broader Docker environment and are outside the project scope.

## Known Limitations

- Dashboard is a persisted-state operator view with navigation, manual DNS instructions, application onboarding steps, operator workflow cards, activation summary, technical evidence labels, fixture accessibility/browser evidence, Docker runtime dashboard accessibility smoke evidence, CP3F-004 fixture plus runtime workflow smoke evidence, CP3F-005 Playwright browser fixture workflow evidence, CP3F-006 Docker runtime Playwright browser workflow evidence, and CP4-backed identity/policy/session/device panels. Independent QA, UAT, and product-owner acceptance remain pending.
- Live HexDNS Manager API black-box proof was not run in CP2; the Docker fixture is contract evidence only and not production DNS evidence.
- CP3 currently uses HTTPS mTLS REST xDS for LDS/RDS/CDS/EDS with safe snapshot history, replay/stale-generation rejection for HexShield generation metadata, restart recovery from last-known-good state, and remote gRPC SDS for downstream gateway certificates plus backend trust-bundle validation context. SDS now tracks safe secret history, rejects replay/stale-generation HexShield metadata, supports restart recovery from last-known-good trust-bundle state, and exposes a development trust-bundle rotation control for `gateway-a-trust-v2`. xDS node authentication is dev-verified for the Docker reference gateway identity `gateway-a.hexshield.test`; unauthenticated discovery is rejected. SDS node authentication is also dev-verified for that same gateway identity, and SDS state exposes only safe authenticated request counters and peer identity. SDS rotation is dev-verified through development control endpoints that push `gateway-a-sds-v2` without restarting Envoy, then push an invalid SDS candidate that Envoy NACKs while retaining the last good served certificate. The backend trust-bundle SDS secret is versioned as `gateway-a-trust-v1` and carries trusted CA filename data; xDS owns exact backend DNS/SPIFFE SAN matchers. Trust-bundle rotation and root/intermediate transition drills remain later work. Exact HTTP/2 `:authority` enforcement is dev-verified, and xDS/SDS state now keeps multiple application routes/secrets concurrently instead of relying on one reference backend. Broader multi-gateway and production load-balancer matrices remain later work. Reference-path outage continuity is dev-verified by stopping only xDS and SDS, confirming those endpoints are unavailable, and proving the gateway still serves exact SNI/Host traffic with backend mTLS and the same served certificate serial. Protected Envoy admin exposure is verified in the Docker profile by keeping the admin listener loopback-only inside the container and unpublishing port 9901 from the host. Envoy now runs as UID/GID `101` in the Docker reference profile and reads only `0600` live key artifacts owned by `101:101`; public CA trust is copied to `/var/lib/hexshield/pki/trust/root_ca.crt` with mode `0644` for SDS/xDS validation-context filename references so Envoy does not need access to the protected step-ca volume. Current runtime certificates are DNS-only ACME DNS-01 certificates. HexShield now has local lab support for `DNS_SAN` and `SPIFFE_URI_SAN` backend identity policies, including CSR request shape, xDS SAN matcher generation, certificate parsing, trust-bundle issuer checks, exact DNS/SPIFFE matching, wrong DNS SAN rejection, expired-at-validation-time rejection, untrusted-chain rejection, and wrong/missing URI SAN rejection. CP3D-002 adds Docker runtime wrong expected backend DNS SAN rejection/recovery evidence, CP3D-003 adds Docker runtime expired/untrusted backend certificate rejection/recovery evidence, and CP3D-004 adds Docker runtime SPIFFE URI SAN acceptance/wrong-URI rejection/recovery evidence. Production SPIFFE/SPIRE issuance and production custody approval are still external gates and are not claimed complete. SDS still uses local filename data sources backed by file-mounted certificate artifacts, now narrowed to scoped development PKI identity volumes in the reference Compose profile. HXV1-M2-009 fresh runtime cross-read evidence closes local-dev `HS-SEC-0012` for the Docker reference profile. Revocation, authorization, HexDNS application DNS adapter candidates, Keycloak, OPA, backup/restore, and HA have separate local developer evidence under later CP4, CP5, CP6, CP7, HS, and SP rows; production custody approval, production HexDNS execution, independent QA, UAT, and production approval remain external or human gates.
- `hexshield-probe` is a development verification service for the reference application path, not production HA monitoring.
- Final production key custody remains open for environments that require HSM, TPM, PKCS#11, CSI/SPIRE, or a site-approved secret store instead of Docker named-volume file artifacts.
