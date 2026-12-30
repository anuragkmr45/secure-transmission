# HexShield Internal Runtime Contracts

Status: AS_BUILT_QA_REFERENCE
Last reconciled: 2026-07-27

This document describes HexShield service-to-service and development-control
interfaces. These interfaces are not browser APIs. They must remain behind the
Docker network, mTLS, controller identity checks, or a local development
profile as indicated below.

## Contract classifications

| Classification | Meaning |
| --- | --- |
| `PUBLIC_OPERATOR_API` | Browser or operator-facing API documented in `CONTROL_PLANE_API_CONTRACTS.md`. |
| `INTERNAL_RUNTIME` | Service-to-service protocol used by Envoy, the probe, workers, or observability. |
| `DEVELOPMENT_CONTROL` | Local mTLS control endpoint used to inject a rotation or failure for QA. |
| `EXTERNAL_DEPENDENCY` | Contract owned by Keycloak, OPA, step-ca, or HexDNS. |
| `TEST_FIXTURE_ONLY` | Deterministic local implementation that cannot prove production behavior. |

## xDS service

Implementation: `services/xds/server.js`.

| Interface | Method/path | Caller | Security | Result |
| --- | --- | --- | --- | --- |
| Health | `GET /healthz` | Docker healthcheck | Local service network | `{ok:true,service:"hexshield-xds"}`. |
| State | `GET /state` | Probe or controller | Controller mTLS identity allowlist | Redacted snapshot, ACK/NACK, replay, generation, and last-known-good state. |
| Backend identity | `POST /backend-identity` | Controller | Controller mTLS identity allowlist | Updates the approved DNS or SPIFFE backend identity policy. |
| LDS | `POST /v3/discovery:listeners` | Envoy gateway | xDS mTLS and exact node identity | Versioned listener discovery response. |
| RDS | `POST /v3/discovery:routes` | Envoy gateway | xDS mTLS and exact node identity | Versioned route discovery response. |
| CDS | `POST /v3/discovery:clusters` | Envoy gateway | xDS mTLS and exact node identity | Versioned cluster discovery response. |
| EDS | `POST /v3/discovery:endpoints` | Envoy gateway | xDS mTLS and exact node identity | Versioned endpoint discovery response. |

Discovery requests must include the Envoy node identity and the expected
resource version. ACKs advance served state. NACKs preserve the last-known-good
snapshot. Replayed request IDs and stale generations are rejected. The state
endpoint must never return private keys, bearer tokens, or raw certificate
material.

The current reference posture uses independent REST discovery endpoints. It is
not an ADS/gRPC aggregation contract and must not be presented as one.

## SDS service

Implementation: `services/sds/server.js`.

| Interface | Method/path/protocol | Caller | Security | Result |
| --- | --- | --- | --- | --- |
| Health | `GET /healthz` | Docker healthcheck | Local service network | Liveness only. |
| State | `GET /state` | Probe or controller | Management mTLS and controller allowlist | Redacted secret versions, ACK/NACK, and last-known-good state. |
| Secret discovery | Envoy SDS gRPC stream | Envoy gateway | SDS mTLS, exact node ID, exact client identity | Gateway certificate and backend trust-bundle secrets. |
| Rotation | `POST /rotate` | Development controller | Management mTLS | Adds a deterministic gateway certificate version. |
| Renewed certificate | `POST /rotate-renewed-certificate` | Certificate lifecycle controller | Management mTLS | Loads an issued certificate by safe file reference. |
| Trust bundle rotation | `POST /rotate-trust-bundle` | Development controller | Management mTLS | Adds a trust-bundle version. |
| Failure injection | `POST /inject-invalid` | Development controller | Management mTLS | Pushes an invalid candidate for NACK testing. |

The management endpoints are development-control interfaces. They must not be
published to a user network or exposed as dashboard APIs. A bad candidate must
leave the last-known-good secret served and must not require an Envoy restart.

## Independent probe service

Implementation: `services/probe/server.js`.

| Interface | Method/path | Caller | Result |
| --- | --- | --- | --- |
| Health | `GET /healthz` | Docker healthcheck | Process liveness. |
| Run once | `POST /run-once` | QA/operator harness | Performs signed target lookup, Envoy TLS/SNI/Host, certificate, xDS, SDS, and backend mTLS checks, then submits redacted evidence to the public API. |

The probe is an independent process. A deployment or xDS ACK is not activation
evidence until the probe records a passing result through the public API.

## HexDNS fixture service

Implementation: `services/hexdns-fixture/server.js`.

| Interface | Method/path | Classification | Result |
| --- | --- | --- | --- |
| Health | `GET /healthz` | `TEST_FIXTURE_ONLY` | Fixture liveness. |
| Capabilities | `GET /api/v1/integrations/acme-dns01/capabilities` | `TEST_FIXTURE_ONLY` | DNS-01-only scopes, TXT type, bounded TTL, and supported operations. |
| Snapshot | `GET /api/v1/integrations/acme-dns01/snapshot` | `TEST_FIXTURE_ONLY` | Redacted fixture state for local tests. |
| Present | `POST /api/v1/integrations/acme-dns01/present` | `TEST_FIXTURE_ONLY` | Idempotent automation-owned TXT insertion. |
| Check | `POST /api/v1/integrations/acme-dns01/check` | `TEST_FIXTURE_ONLY` | Propagation result; `propagated=false` is a failed check. |
| Cleanup | `POST /api/v1/integrations/acme-dns01/cleanup` | `TEST_FIXTURE_ONLY` | Removes only the exact automation-owned value. |
| Cleanup stale | `POST /api/v1/integrations/acme-dns01/cleanup-stale` | `TEST_FIXTURE_ONLY` | Bounded stale-generation cleanup. |

The fixture is not live HexDNS evidence. HexShield must use the HexDNS Manager
API only and must not call PowerDNS, HexDNS PostgreSQL, or zone files.

Application-record automation remains feature-disabled until HexDNS publishes a
dedicated contract. Manual application DNS is documented in the public API
contract and is never equivalent to automated deployment.

## Alert webhook

Implementation: `services/alert-webhook/server.js`.

| Interface | Method/path | Caller | Result |
| --- | --- | --- | --- |
| Health | `GET /healthz` | Docker healthcheck | Liveness. |
| Received alerts | `GET /alerts` | Local QA harness | Redacted received alert summaries. |
| Alert delivery | `POST /alertmanager/webhook` | Alertmanager | `202` with accepted alert count. |

Only safe alert labels and summaries are retained. Authorization headers,
passwords, tokens, and private material are redacted.

## Test backend

Implementation: `services/test-backend/server.js`.

`GET /healthz` is the liveness endpoint. Other paths return a deterministic
JSON identity response used by the Envoy backend mTLS probe. The response
includes whether the gateway client was authorized and whether a client
certificate identity header was incorrectly forwarded.

## External dependency contracts

| Dependency | Contract boundary | Local evidence | External gate |
| --- | --- | --- | --- |
| Keycloak | OIDC Authorization Code, PKCE, JWKS, issuer/audience/nonce validation | `test/oidc-flow.test.js`, `test/cp4-keycloak-runtime.test.js` | Production realm, TLS, HA, rotation, and governance approval. |
| OPA | Signed bundle verification and policy decision runtime | `test/cp4-policy.test.js`, `test/cp4-runtime-policy.test.js` | Production distribution and HA evidence. |
| step-ca | ACME directory, certificate issuance, trust bundle | `test/cert-dry-run.test.js`, CP2/CP5 smokes | Production CA and custody evidence. |
| HexDNS | Manager API DNS-01 and dedicated HexShield application-record contract | `test/contract/hexdns-contract.test.js`, fixture smokes, `npm run qa:hexdns:candidate-pin`, `npm run qa:hexdns:compat` | Live endpoint, scoped credentials, trust material, safe domains, gateway target, and Agent-publication evidence. |

## Runtime verification rule

The following evidence must remain separate:

- xDS ACK is not Envoy request-path proof.
- SDS delivery is not live served-serial proof.
- Certificate issuance is not active application proof.
- API acceptance is not independent probe proof.
- Fixture DNS is not live HexDNS proof.
- Developer runtime smoke is not human QA or UAT.
