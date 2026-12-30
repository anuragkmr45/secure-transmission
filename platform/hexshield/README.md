# HexShield

**Self-hosted application security platform for on-premises and air-gapped environments.**

HexShield helps teams publish internal applications through a shared HTTPS gateway.
Operators register each application, specify its backend and access policy, and
track DNS, certificates and gateway changes in one place. An independent probe
must confirm the deployed route before HexShield marks the application `ACTIVE`.

**Status** — `IN_PROGRESS_WITH_EXTERNAL_GATES`. The repository records local
developer verification. Production readiness, independent QA and user acceptance
testing (UAT) remain pending. See [release criteria](docs/release/HEXSHIELD_V1_GO_NO_GO.md)
and [site TLS checks](docs/runbooks/PRODUCTION_QA_READINESS.md#transport-checks-before-site-acceptance).

## What you deploy

HexShield is a software product. Its Docker-first application-access security
control plane serves multiple applications through a dashboard, REST API and
background services. The CLI supports administration and diagnostics. Application
teams keep their existing frameworks and integrate through the gateway or API.
The [Node.js SDK](sdk/README.md) is deferred. See the [system diagram](docs/architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#system-diagram) for the service boundaries.

```text
Management     Operator → dashboard or REST API → HexShield → Envoy configuration
Traffic        Client → HTTPS → Envoy → mutual TLS → registered backend
Verification   Independent probe → deployed route → result recorded by HexShield
```

For example, two internal sites can share a gateway IP. Each site has its own
hostname, certificate and backend identity. Envoy matches the requested hostname
and handles traffic. HexShield tracks whether each route and certificate were
accepted and whether the application passed verification. The
[shared-gateway tests](test/gateway-deployment.test.js) exercise this with
HexDNS and Grafana.

## Start Here

| Goal | Start with |
| --- | --- |
| Understand the product, users and deployment choices | [Product overview](docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md) |
| Run a local lab or check a policy file | [Local environment](#local-environment) · [CLI examples](#cli-administration) |
| Publish an application or integrate another system | [Operator workflows](docs/ga/CLIENT_UI_QA_REFLECTION.md) · [REST API](docs/api/README.md) |
| Review trust boundaries and service responsibilities | [Architecture](docs/architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md) · [Source map](docs/architecture/HEXSHIELD_CODE_STRUCTURE.md) |
| Check project progress and remaining approvals | [Implementation status](IMPLEMENTATION_STATUS.md) · [Queue](WORK_QUEUE.md) · [Verification tracker](trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md) |
| Find runbooks and QA procedures | [Documentation index](docs/README.md) · [Engineering overview](docs/overview/HEXSHIELD_MASTER_CONTEXT.md) |

## Capabilities and limits

| Area | What HexShield does | Evidence and limits |
| --- | --- | --- |
| Certificates | Coordinates ACME issuance, renewal, rotation, revocation checks and delivery to Envoy. | [Certificate operations](docs/runbooks/CERTIFICATE_MATERIAL_AND_ROTATION.md) cover local step-ca issuance with a DNS fixture. Production key custody requires approval. |
| DNS | Supports manual DNS with independent observation and separate HexDNS Manager workflows for DNS-01 and application records. | [Local lab results](docs/runbooks/LIVE_HEXDNS_QA.md#current-bounded-local-lab-evidence) include authoritative observation. Production compatibility is pending. |
| Access and identity | Configures exact-host routing, backend mutual TLS (mTLS), identity checks and policy decisions. | [Keycloak and Open Policy Agent](docs/runbooks/IDENTITY_AND_POLICY.md) have local test coverage. Site rollout needs separate validation. |
| Operations | Records audit events, exposes metrics and supports backup, restore and offline bundle verification. | [Operations](docs/runbooks/CONTROL_PLANE_CORE.md) and [offline packaging](docs/runbooks/OFFLINE_AIRGAP_PACKAGING.md) describe the tested scope. Site recovery and release approval remain open. |
| Integrations | Exposes a signed application snapshot for an authorized Secure Transmission reader. | The [provider contract](docs/integrations/secure-transmission/PROVIDER_INTEGRATION.md) describes deployment, capacity and acceptance limits. |

## Post-quantum work

`main` supports [post-quantum TLS policy and evidence checks](docs/security/PQC_TLS_POLICY.md)
and [OS entropy inspection](docs/security/QRNG_OS_HWRNG_ENTROPY.md).
The [QUANTERRA session lab](docs/overview/HEXSHIELD_MASTER_CONTEXT.md#quanterra-session-lab)
and [HexDNS website lab](docs/overview/HEXSHIELD_MASTER_CONTEXT.md#hexdns-website-lab)
are on `feature/quanterra-pqc-integration`. Their recorded results use software
input. Physical device acceptance and production gateway support remain unverified.

## Current Gate

The [local HexDNS evidence](evidence/live-hexdns/full.json) records checks of
Manager and Agent publication, authoritative DNS, DNS-01 cleanup and application
records. The [production contract](docs/integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
still requires a released package covering exact record removal and confirmation.
An approved site must separately verify the complete path through DNS, certificate
issuance, gateway delivery, identity, policy, backend mTLS and the independent probe.

```text
CONTAINS_BOUNDED_LOCAL_LIVE_HEXDNS_EVIDENCE: true
PRODUCTION_LIVE_HEXDNS_STATUS: BLOCKED_EXTERNAL
FULL_ACTIVATION_STATUS: EXTERNAL_AND_HUMAN_GATES_PENDING
```

## Current Runtime Surfaces

- `hexshield-api`: public API and server-rendered dashboard.
- `hexshield-db`: PostgreSQL control-plane state.
- `hexshield-worker`: outbox, inbox, issuance, renewal, and recovery workers.
- `hexshield-xds`: gateway desired-state delivery with ACK/NACK and last-known-good tracking.
- `hexshield-sds`: gateway certificate and trust-bundle secret delivery with rotation/NACK behavior.
- `hexshield-probe`: independent verification before `ACTIVE`.
- `hexshield-hexdns-fixture`: development DNS-01 fixture only.
- `hexshield-step-ca`: local Docker PKI profile for development/runtime proof.
- CLI: `cmd/hexshield/hexshield.js` for administration and diagnostics.

## Safe Local Verification

Use focused commands for normal local verification:

```bash
npm test
npm run lint
npm run fmt
npm run secret-scan
npm run docs:architecture
npm run tracker:validate
npm run api:contract:check
npm run api:frontend-handoff
npm run qa:human:readiness
npm run qa:production:preflight
git diff --check
```

Use the [runtime runbook](docs/runbooks/CONTROL_PLANE_CORE.md) for Docker tests.
Use `npm run dev:clean` only for an approved disposable lab reset because it can remove project volumes.

## CLI Administration

The supported CLI entrypoint is:

```bash
node cmd/hexshield/hexshield.js --help
```

Common local diagnostics:

```bash
node cmd/hexshield/hexshield.js doctor --config examples/config/hexshield.dev-local.yaml
node cmd/hexshield/hexshield.js validate --config examples/config/hexshield.prod-mtls.yaml
node cmd/hexshield/hexshield.js audit --config examples/config/hexshield.prod-mtls.yaml --json
node cmd/hexshield/hexshield.js render envoy --config examples/config/hexshield.prod-mtls.yaml --listen-address 0.0.0.0 --listen-port 8443 --upstream-host signage-api.internal.prod.infra.local --upstream-port 9443
node cmd/hexshield/hexshield.js cert dry-run --config examples/config/hexshield.prod-mtls.yaml --zone prod.infra.local --fqdn signage-api.prod.infra.local --json
```

Rendered proxy/native/Kubernetes output and certificate dry-run evidence are diagnostics unless a runtime smoke or live gate proves deployment, ACK, authoritative DNS, and probe success.

## Local Environment

For a first run, use an isolated development machine with Node.js 20 or newer,
npm, Docker, Compose and curl. Run commands from the repository root.
The [lab deployment guide](deploy/lab/LAB_DEPLOYMENT_GUIDE.md) covers optional
profiles and troubleshooting.

```sh
npm ci
test -f .env || cp .env.example .env
```

Review `.env` before starting services. The template contains **example lab
addresses**. Set a local-only database secret and ensure the database port
matches your configuration. For a base lab without external DNS or issuance,
set `HEXDNS_APPLICATION_RECORDS_ENABLED=false` and
`HEXSHIELD_CP2_ISSUANCE_ENABLED=false`. Keep credentials out of Git and never
share rendered Compose configuration.

```sh
npm run cp3:prepare-dev-auth
./deploy/lab/scripts/lab-up.sh
```

The helper starts PostgreSQL, the API and the worker. With the default API port,
check `http://127.0.0.1:18080/readyz` and open `http://127.0.0.1:18080/dashboard`.
Use the port printed by the helper if you changed `HEXSHIELD_COMPOSE_API_PORT`.
The base Compose lab disables login and uses loopback HTTP. Keep it isolated.
Preparing development credentials supplies the probe secret but does not turn on
login. See the [deployment options](deploy/README.md) for authenticated and
gateway profiles. To stop the lab and retain its volumes, run
`./deploy/lab/scripts/lab-down.sh`.

### External HexDNS lab

Use a separate, authorized lab for this workflow. Configure the Manager and
authoritative DNS endpoints for your network. DNS-01 and application records
use separate, owner-only (`0600`), non-symlink credential files. Use only the
HexDNS Manager API and the scoped operations in the [contract](docs/integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md).
For connections between machines, use a trusted Manager HTTPS endpoint and verify its hostname. Service-to-service production traffic requires mTLS. The example lab HTTP settings are unsuitable for production.

For the full two-machine lab, follow the [external DNS setup](deploy/lab/LAB_DEPLOYMENT_GUIDE.md#step-17-optional-hexdns-integration-lab)
to enable issuance and application records for the authorized network. The
base lab disables those integrations. Run the preflight before starting the gateway.

```sh
npm run qa:hexdns:external-gateway-preflight
./deploy/lab/scripts/lab-gateway-up.sh
```

For a DNS-01-only lab, use `./deploy/lab/scripts/lab-gateway-up.sh --dns01-only`
and arrange application DNS separately. The following examples describe alternative
setups. Choose the one matching your topology.

### Node hot reload

For development with an authorized lab endpoint, stop the containerized API
and worker first. Review the local `.env` before sourcing it. Set `PORT` for
the Node server and ensure the database settings match the host port. Run
PostgreSQL with Compose and start the API from the repository root.

```sh
set -a
. ./.env
set +a

docker compose -f deploy/compose/docker-compose.yml up -d hexshield-db

node --watch services/api/server.js
```

In a second shell, load the same `.env` and start the worker:

```sh
set -a
. ./.env
set +a

node --watch services/worker/worker.js
```

### Gateway overlays

When only a scoped DNS-01 credential is available, set
`HEXDNS_APPLICATION_RECORDS_ENABLED=false` and use the DNS-01 host-secret
overlay. Point the application hostname at the gateway separately. For a real
lab resolver, set `HEXSHIELD_MANUAL_DNS_OBSERVER_MODE=dns`. Point
`HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS` and `HEXSHIELD_HEXDNS_AUTHORITATIVE_DNS`
at the appropriate DNS servers and enable
`HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE=true`. The `fixture` observer is
limited to simulated tests.

If HexDNS is running on the same Mac as a Docker lab, attach HexShield to the
HexDNS lab network so certificate validation can reach authoritative DNS on
port 53. Set `HEXSHIELD_HEXDNS_DOCKER_NETWORK_LAB=true`,
`HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK=lab_lab`,
`HEXSHIELD_HEXDNS_DNS01_MANAGER_URL=http://manager-api:8080`,
`HEXSHIELD_HEXDNS_FRONTEND_URL=http://host.docker.internal:5173`, and
`HEXSHIELD_COMPOSE_API_PORT=19080` or another free local port because HexDNS
Manager already owns local port 18080. This is a local Docker Desktop lab mode,
not production HexDNS network proof.

```sh
set -a
. ./.env
set +a

docker compose \
  -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.hexdns-external-gateway-lab.yml \
  -f deploy/compose/docker-compose.hexdns-dns01-host-secret-lab.yml \
  -f deploy/compose/docker-compose.hexdns-docker-network-lab.yml \
  -f deploy/compose/docker-compose.gateway-lan-lab.yml \
  --profile gateway up -d
```

For Docker gateway labs with both a DNS-01 token and a separate HexDNS
application-record token, include the full host-secret overlay so container
paths use Docker secrets for both scoped credentials:

```sh
set -a
. ./.env
set +a

docker compose \
  -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.hexdns-external-gateway-lab.yml \
  -f deploy/compose/docker-compose.hexdns-host-secrets-lab.yml \
  -f deploy/compose/docker-compose.gateway-lan-lab.yml \
  --profile gateway up -d
```

Connect to the HexDNS Manager backend directly through its configured Manager
API URL. Pointing the Manager URL back to the same protected hostname can
create a routing loop.

## Non-Claims

Current repository evidence does not claim:

- production readiness;
- `QA_FULL`;
- independent human QA signoff;
- UAT signoff;
- production HexDNS DNS-01 or application-record acceptance;
- production hardware/provider custody approval;
- production Keycloak or OPA rollout approval;
- production release signing/provenance approval;
- production capacity or SRE target approval.
