# HexShield Attack Surface

Status: SEC-M1 inventory at version `0.17.2-s17c`, updated by HXV1-M2-024 for
fixture-authentication lab-boundary hardening

## Public and operator interfaces

| Interface | Implemented surface | Exposure in reference profile | Evidence class |
| --- | --- | --- | --- |
| Control-plane API | health/readiness, auth config/login/callback/session/logout, applications, certificates, manual DNS, activations, policy/identity/operations summaries, metrics, probe endpoints | Node HTTP service; loopback host publication in explicit lab profile; fixture login requires explicit fixture-lab opt-in plus loopback bind | Source/unit plus isolated local runtime inventory. |
| Dashboard | server-rendered `/dashboard` | Same API listener | Source/unit and Playwright fixture workflow. |
| CLI | setup, doctor/check, validate, render, DNS-01, certificate, audit, device, native config, offline package | Local process/filesystem | Unit/operator smoke. |
| Gateway | Envoy TLS listener on 9443; host loopback 19443 | Exact per-application SNI/authority; no default filter chain; no application route is published until desired state is delivered | Config/unit plus healthy isolated local runtime inventory. |
| Probe | health and `POST /run-once` | Internal listener plus loopback host publication | Source/unit; authentication and concurrency require attack testing. |

The canonical public API route list remains
`schemas/hexshield-api-surface.manifest.json`. Undocumented methods and paths must
return a bounded 404/405 and must not bypass authentication, policy, CSRF, or
idempotency.

## Management and dependency interfaces

| Component | Surface | Intended caller |
| --- | --- | --- |
| PostgreSQL | 5432 internal; loopback 15432 in the lab Compose file | API, workers, xDS, SDS, migration/backup tooling. |
| step-ca | ACME/CA 9000 on the internal Compose network only | Worker/approved PKI operator only. |
| HexDNS fixture | Manager-API-shaped HTTP 8081 and DNS 53 | Worker and local ACME only; never production evidence. |
| xDS | HTTPS discovery/state/control on 8083 | Authenticated gateway or controller identity scoped by operation. |
| SDS | gRPC 8085, plaintext health 8086, mTLS management 8087 | Authenticated gateway or controller identity scoped by secret/node. |
| Envoy admin | 127.0.0.1:9901 inside the container | Local diagnostic process only; not host-published or routed. |
| OPA | ephemeral pinned local smoke containers | Protected Envoy/control-plane client; no public management API. |
| Keycloak | ephemeral pinned local smoke container | Browser/BFF; admin management is outside user networks. |
| Observability | Prometheus, Alertmanager, webhook, Grafana, OTLP/health ports | Local operations boundary; loopback host publications in lab. |

## Parser, file, and artifact inputs

- JSON bodies, headers, cookies, query parameters, path IDs, pagination cursors,
  domains, backend URLs, SAN/SPIFFE identities, policy bundles, xDS/SDS requests,
  outbox payloads, configuration files, secret references, certificates/trust
  bundles, audit evidence, tracker JSON/CSV/Markdown, release manifests,
  checksum files, SBOMs, backup checkpoints, and offline bundle directories.
- Archive extraction/import is not implemented. Archive traversal, device-node,
  hardlink, and decompression-bomb attacks are `NOT_APPLICABLE` to current code,
  while the production air-gap import capability remains unsatisfied.
- No XML or GraphQL parser was found. Those campaigns are `NOT_APPLICABLE` unless
  a future reachable parser is introduced.

## Current topology and pins

- The reference Compose topology is now split across `hexshield-data`,
  `hexshield-pki`, `hexshield-ingress`, `hexshield-backend`,
  `hexshield-control`, and `hexshield-observability`. HXV1-M2-027 verifies the
  rendered static service-role network contract without claiming runtime
  packet-level reachability proof.
- The reference PKI artifact storage is now split into scoped named volumes for
  requests, accounts, public trust, application gateway, gateway client, backend,
  xDS, SDS, and control-plane client identities. Local issuer workers and the
  one-shot initializer mount all scoped PKI volumes; runtime services mount only
  their needed identity volumes read-only plus the shared public trust bundle.
  HXV1-M2-009 fresh runtime cross-read evidence closes local-dev `HS-SEC-0012`;
  production custody remains a separate external approval gate.
- Compose pins Node 24 Alpine, PostgreSQL 16 Alpine, Envoy 1.38.3, Prometheus
  2.55.1, Alertmanager 0.27.0, Grafana 11.3.1, OTel Collector 0.115.1, and a
  step-ca 0.30.2 build base by digest. HXV1-M2-013 removes the reference
  step-ca host publication to reduce `HS-SEC-0026` reachability while a patched
  vendor image or approved rebuild remains pending. Local smokes pin Keycloak
  26.4.7 and OPA 1.11.1-static.
- All declared host ports bind loopback. Hard-coded `15432` collided with the
  separately running sibling HexDNS lab during the initial baseline start;
  `18080` was not reached as a second collision. That other project was not
  modified.

### Exact image and publication inventory

This is static configuration evidence at the starting commit. It is not a
container-vulnerability scan or proof of the effective running image.

| Workload | Tag and immutable input |
| --- | --- |
| Node services | `node:24-alpine@sha256:a0b9bf06e4e6193cf7a0f58816cc935ff8c2a908f81e6f1a95432d679c54fbfd` |
| PostgreSQL | `postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| Envoy | `envoyproxy/envoy:v1.38.3@sha256:5f7c43e1147412fdb3af578c651c67478a3df818eae89d2261e707e06c209cdb` |
| Prometheus | `prom/prometheus:v2.55.1@sha256:2659f4c2ebb718e7695cb9b25ffa7d6be64db013daba13e05c875451cf51b0d3` |
| Alertmanager | `prom/alertmanager:v0.27.0@sha256:e13b6ed5cb929eeaee733479dce55e10eb3bc2e9c4586c705a4e8da41e5eacf5` |
| Grafana | `grafana/grafana:11.3.1@sha256:fa801ab6e1ae035135309580891e09f7eb94d1abdbd2106bdc288030b028158c` |
| OpenTelemetry Collector | `otel/opentelemetry-collector-contrib:0.115.1@sha256:d2da12c4336a79758826700be9e21ecf4a9f7d945b7f8a58ba55ee3fa45427c8` |
| step-ca build base | `smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270` |
| Helm DNS-01 webhook | `registry.local/hexshield/hexdns-dns01-webhook:design-s13` — mutable/unqualified; tracked by `HS-SEC-0009` |

Current smoke-only identity/policy pins are
`quay.io/keycloak/keycloak:26.4.7@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007`
and
`openpolicyagent/opa:1.11.1-static@sha256:81f591a7d2173fd8db7bbdcc266f3410c725eb5e8954662dc07df7c6181d3df6`.
Their scripts resolve images independently of the reference Compose file.

Reference host publications default to loopback `15432`, `18080`, `18081`,
`18083`, `18085`, `19443`, `18084`, `19090`, `19093`, `13000`, `13133`,
`14318`, and `18888`, and HXV1-M2-023 makes each published port configurable
through an explicit environment variable while keeping loopback binding. The
initial unmodified start was blocked by the unrelated listener on `15432`.
A temporary port-only override then ran the same services
under project `hexshield-sec-m1`; all 14 effective publications were verified as
loopback listeners and are recorded in
`evidence/security/baseline/SEC-M1-CONTAINER-RUNTIME.json`. Envoy admin `9901`,
step-ca `9000`, backend `8082`, SDS discovery/health `8085`/`8086`, and the
alert webhook `8087` are not host-published. The historical SEC-M1 runtime
inventory still records the pre-HXV1-M2-013 port count and remains historical
baseline evidence, not the current exposure list.

### Per-service hardening disposition

`Static` below means parsed/reviewed Compose configuration, not runtime
inspection. All services use `no-new-privileges`; all except the documented
PostgreSQL entrypoint exception drop all capabilities. CPU and PID limits are
absent, while memory limits are declared.

| Service | User | Filesystem and mounts | Capabilities/security | Evidence |
| --- | --- | --- | --- | --- |
| `hexshield-db` | image entrypoint drops to `postgres` | read-only root; writable named data volume; bounded tmpfs | image-init capability exception; no-new-privileges | Runtime processes `70:70`; healthy |
| `hexshield-api`, secondary | `1000:1000` | read-only root/repository; probe secret mount | drop all; no-new-privileges | Runtime identity and hardening verified; healthy |
| `hexshield-step-ca` | `step` | read-only root/repository; writable CA state; password secret | drop all; no-new-privileges | Runtime `1000:1000`; healthy |
| `hexshield-hexdns-fixture` | `1000:1000` | read-only root/repository | drop all; no-new-privileges | `FIXTURE_ONLY`; runtime healthy |
| workers | `101:101` | read-only root/repository/CA; writable scoped issuer, request, trust, and per-identity PKI volumes | drop all; no-new-privileges | `Static`; local issuer/staging boundary, production custody external |
| `hexshield-pki-init` | `0:0` one-shot | read-only root; scoped writable PKI volumes for ownership/mode preparation | drop all; add only CHOWN, DAC_OVERRIDE, FOWNER; no-new-privileges | `Static`; exception requires runtime review |
| test backend | `101:101` | read-only root/repository; public trust and backend identity volumes only | drop all; no-new-privileges | `RUNTIME_VERIFIED` for HXV1-M2-009 key-custody cross-read; production custody external |
| xDS | `101:101` | read-only root/repository; public trust and xDS identity volumes only | drop all; no-new-privileges | `RUNTIME_VERIFIED` for HXV1-M2-009 key-custody cross-read; production custody external |
| SDS | `101:101` | read-only root/repository; public trust, SDS identity, and application gateway certificate volumes only | drop all; no-new-privileges | `RUNTIME_VERIFIED` for HXV1-M2-009 key-custody cross-read; production custody external |
| Envoy | `101:101` | read-only root/config; public trust, application gateway, and gateway-client identity volumes; bounded tmpfs | drop all; no-new-privileges | `RUNTIME_VERIFIED` for HXV1-M2-009 key-custody cross-read; production custody external |
| probe | `101:101` | read-only root/repository; public trust and control-plane client identity volumes; probe secret | drop all; no-new-privileges | `RUNTIME_VERIFIED` for HXV1-M2-009 key-custody cross-read; production custody external |
| Prometheus | `nobody` | read-only root/config; bounded writable data tmpfs | drop all; no-new-privileges | Runtime `65534:65534`; no healthcheck declared |
| Alertmanager | `nobody` | read-only root/config; bounded writable data tmpfs | drop all; no-new-privileges | Runtime `65534:65534`; no healthcheck declared |
| alert webhook | `1000:1000` | read-only root/repository | drop all; no-new-privileges | `Static`; request/storage bounds tracked by `HS-SEC-0007` |
| Grafana | `472:472` | read-only root/config/dashboards; bounded data/log/tmp tmpfs | drop all; no-new-privileges | Runtime identity/hardening verified; no healthcheck declared |
| OTel Collector | `10001:10001` | read-only root/config; bounded tmpfs | drop all; no-new-privileges | Effective container hardening verified; distroless identity from configuration |

The historical SEC-M1 runtime inspection observed all services on a single
`hexshield-control` bridge, tracked by `HS-SEC-0019`. Current-head source now
separates the role networks and statically verifies the deny/allow matrix.
`HXV1-M2-028` also runtime-verifies the local PKI/gateway/control/backend path:
required API/worker/xDS/SDS/probe flows succeed, Envoy reaches the backend
through mTLS, and API/worker/probe/xDS/SDS direct backend service-name plus
backend-IP attempts fail. Observability-profile runtime reachability remains
pending until the exact pinned observability images are available. Runtime
inspection established effective identities where the image exposed the required
process/shell information, image IDs, capabilities, read-only roots, memory
limits, and loopback publications. It did not establish image-layer contents,
file capabilities/setuid inventory, effective host seccomp/LSM enforcement, or
egress policy. PID and CPU limits were absent for every inspected service.

## Explicitly forbidden/nonexistent paths

No reachable direct PowerDNS call, HexDNS PostgreSQL write, zone-file write,
Docker socket mount, privileged/host-network container, production HTTP exception,
or unsafe TLS-verification switch was found in the as-built path. Searches and
runtime tests must keep proving these negatives after each change.
