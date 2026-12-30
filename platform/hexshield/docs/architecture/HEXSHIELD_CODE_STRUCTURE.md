# HexShield source map

Status: AS_BUILT_NAVIGATION
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Compared the Node entry points, modules, test paths and Compose services with `main` at `f5ccf3f`.

The control plane and CLI use JavaScript ES modules on Node.js. The
[package manifest](../../package.json) requires Node.js 20 or newer and declares
the `hexshield` executable. The earlier Go directory layout was a proposal.
This map follows the [running architecture](HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md).

## Public entry points

| Task | Implementation | Contract |
| --- | --- | --- |
| Operator dashboard and REST API | [API server](../../services/api/server.js) | [API map](../api/README.md) and [OpenAPI](../../schemas/hexshield-control-plane.openapi.json) |
| CLI commands | [Executable](../../cmd/hexshield/hexshield.js) and [command dispatch](../../internal/app/cli.js) | [CLI guide](../../cmd/hexshield/README.md) |
| Signed snapshot for an authorized Secure Transmission reader | [Separate provider](../../services/secure-transmission-provider/server.js) and [snapshot logic](../../internal/integrations/secure-transmission/) | [Provider contract](../integrations/secure-transmission/PROVIDER_INTEGRATION.md) |

The package is private. Consumers integrate through the documented interfaces.
The [SDK directory](../../sdk/README.md) describes deferred helpers.
`internal/` contains implementation details with no public API guarantee.

## Follow an application change

1. [Application registration](../../internal/control-plane/application-registry.js) validates the domain, site, environment, gateway cluster and backend. The [authorization layer](../../internal/control-plane/mutation-authorization.js) checks the requested action and scope.
2. [PostgreSQL access](../../internal/control-plane/db.js) and [migrations](../../migrations/) define persistent state. The [worker process](../../services/worker/worker.js) runs [job handlers](../../internal/control-plane/worker.js).
3. [DNS orchestration](../../internal/control-plane/application-dns.js) handles manual observation or scoped Manager requests. [PKI issuance](../../internal/control-plane/pki-issuer.js) and the [certificate lifecycle](../../internal/control-plane/certificate-lifecycle.js) manage certificate work.
4. [Gateway deployment](../../internal/control-plane/gateway-deployment.js) coordinates [xDS](../../services/xds/server.js) for configuration and [SDS](../../services/sds/server.js) for certificate and trust material. The [issued response ledger](../../internal/control-plane/issued-response-ledger.js) ties acknowledgements to delivered versions.
5. The [independent probe](../../services/probe/server.js) checks the deployed route and reports the result to the API. [Activation logic](../../internal/control-plane/activation.js) combines evidence for the application generation.

For a worked example, read the multi-application scenario in
[the gateway tests](../../test/gateway-deployment.test.js). For a runtime
exercise, follow the [control plane runbook](../runbooks/CONTROL_PLANE_CORE.md).

## HexDNS adapter contract

The [DNS provider interface](../../internal/dns/provider.js) defines
`capabilities`, `present`, `check`, `cleanup` and `cleanupStale`.
The [HexDNS adapter](../../internal/dns/hexdns/client.js) uses only Manager
API operations. DNS-01 is restricted to scoped TXT challenges. A response
with `propagated=false` fails the check even if the HTTP request succeeded.
Mutations carry idempotency keys. Cleanup preserves unrelated manual values.

[Application records](../../internal/integrations/hexdns/application-records.js)
use a separate client and credential scope. A removal must match the owned
record set. Read [the removal tests](../../test/hexdns-application-record-removal.test.js)
and [contract snapshot](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
before changing lifecycle handling. The [fixture](../../services/hexdns-fixture/)
is for local tests only.

## Other implementation areas

| Area | Where to look |
| --- | --- |
| Configuration and transport | [Configuration](../../internal/config/), [policy profiles](../../internal/policy/profiles.js), [transport](../../internal/transport/transport.js) |
| Identity and authorization | [Sessions, OIDC and device state](../../internal/identity/), [policy code](../../internal/policy/), [OPA rules](../../policies/opa/) |
| Key handling and audit | [Custody](../../internal/custody/), [redaction](../../internal/logging/redaction.js), [audit](../../internal/audit/) |
| Deployment helpers | [Proxy and Kubernetes renderers](../../internal/render/), [native settings](../../internal/native/configs.js), [offline packaging](../../internal/packaging/) |
| Crypto-agility | [OS entropy evidence](../../internal/entropy/), [PQC policy](../../internal/pqc/), [branch-specific lab scope](../overview/HEXSHIELD_MASTER_CONTEXT.md#crypto-agility-and-lab-evidence) |
| Deployment and tests | [Compose services](../../deploy/compose/docker-compose.yml), [test suites](../../test/), [browser tests](../../browser-tests/), [verification scripts](../../scripts/) |

## Local checks

From the repository root with dependencies installed, run the focused checks
below. These use local tests. They do not establish site acceptance.

```sh
node --test test/current-architecture-docs.test.js test/gateway-deployment.test.js test/hexdns-application-record-removal.test.js
npm run docs:architecture
npm run api:contract:check
npm run api:frontend-handoff
```
