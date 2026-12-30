# HexDNS Network Readiness

Purpose: define how HexDNS Manager API and DNS-01 automation are proven across localhost, lab, air-gapped network, and production-secure transport levels for SecureCommKit integration.

HexDNS remains the DNS authority. SecureCommKit and cert-manager DNS01 webhooks must integrate through HexDNS Manager API only. Direct PowerDNS API, PostgreSQL, and zone-file paths are not supported integration paths.

## Readiness Levels

| Level | Name | Endpoint requirement | Transport requirement | Caller location | Expected proof | PASS | BLOCKED |
|---|---|---|---|---|---|---|---|
| L0 | Localhost smoke | `http://127.0.0.1:18080` or same-host equivalent | `lab-http` only | Same host as lab | Manager `/readyz`, DNS-01 capabilities, present, check, cleanup | Same-machine smoke passes without leaking token or raw TXT value. | Manager not reachable, token missing, DNS-01 flow fails, or output leaks sensitive values. |
| L1 | Lab non-local smoke | non-localhost lab URL such as `http://host.docker.internal:18080` | `lab-http-nonlocal` only | Separate process/container using host-published lab port | Same DNS-01 smoke through Manager API | Separate client reaches Manager and completes DNS-01 flow. | Only `127.0.0.1` works or Docker host bridge is unavailable. |
| L2 | Airgap network proof | non-loopback IP or internal lab DNS name such as `http://hexdns-manager.lab.internal:8080` | `lab-http-nonlocal`, `https`, or `mtls` depending on profile | Another host, VM, or container network namespace | DNS-01 smoke from the non-local caller, using a scoped token file | Non-local caller reaches Manager API and completes capabilities, present, check, cleanup. | No non-loopback route, firewall/port missing, Manager bound only to loopback, DNS/FQDN missing, or CORS blocks browser callers. |
| L3 | Production secure network proof | internal DNS FQDN such as `https://hexdns-manager.ops.prod.infra.local` | `https` or `mtls` | SecureCommKit/cert-manager production network client | TLS certificate SAN verification and optional client certificate verification, plus DNS-01 smoke | HTTPS/mTLS works from production-like client and certificate/client-auth policy is verified. | No production FQDN, no certificate with matching SAN, no trusted CA, no client CA when mTLS is required, or only plain HTTP works. |
| L4 | SecureCommKit plus step-ca E2E | SecureCommKit adapter URL to HexDNS Manager API plus step-ca ACME directory | Production policy, normally `https` or `mtls` | SecureCommKit, cert-manager, ACME client, step-ca | ACME order creates DNS-01 TXT through HexDNS, step-ca validates, cert is issued, cleanup succeeds | End-to-end cert issuance and cleanup pass. | step-ca missing, adapter missing, trust bundle missing, ACME client cannot resolve Manager/CA/DNS, or cleanup fails. |

## Manager API Network Configuration

Relevant Manager settings:

| Setting | Purpose |
|---|---|
| `HEXDNS_MANAGER_ADDR` | Plain HTTP bind address. `:8080` or `0.0.0.0:8080` allows non-loopback listeners in lab profiles. |
| `HEXDNS_TLS_ENABLED` | Enables TLS listener instead of plain HTTP. |
| `HEXDNS_TLS_ADDR` | TLS listener address, default `:8443`. |
| `HEXDNS_TLS_CERT_FILE` | Server certificate path. |
| `HEXDNS_TLS_KEY_FILE` | Server private key path. Do not commit this key. |
| `HEXDNS_TLS_CLIENT_CA_FILE` | Client CA bundle. When present, Manager can verify client certs. |
| `HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT` | Requires and verifies client certificates when true. |
| `HEXDNS_CORS_ALLOWED_ORIGINS` | Browser-only allow-list. Include the Admin Console LAN/FQDN origin for API-mode UI testing. |

Current Docker lab defaults publish Manager API on `127.0.0.1:18080`.
Machine-specific lab values such as `HEXDNS_LAN_IP`, exposed ports, lab-only
database passwords, and the lab PowerDNS API key belong in a local ignored file
copied from `deploy/lab/.env.example` and passed with `docker compose
--env-file deploy/lab/.env`. The network overlay
`deploy/lab/docker-compose.network.yml` adds Docker-network aliases for
non-local container proof without exposing production HTTP.

For private-network proof where containers should stay internal by default,
`deploy/lab/docker-compose.private.yml` starts the stack without publishing host
ports. Add `deploy/lab/docker-compose.exposed.yml` only when another trusted
machine must reach:

- `dnsdist` on `53/tcp` and `53/udp` for DNS lookups.
- `manager-api` on `8443/tcp` for HTTPS/mTLS Manager API access.

The exposure overlay intentionally does not publish Manager PostgreSQL,
PowerDNS PostgreSQL, PowerDNS HTTP API, or dnsdist admin ports.

## Lab Network Overlay

Start the lab with the network overlay when proving L2 from another container namespace:

```sh
docker compose \
  -f deploy/lab/docker-compose.yml \
  -f deploy/lab/docker-compose.network.yml \
  --profile manager \
  up -d
```

The overlay provides:

- Manager alias: `hexdns-manager.lab.internal` on port `8080` inside the Docker network.
- DNS edge alias: `hexdns-dns.lab.internal` on port `53` inside the Docker network.
- Lab HTTP warning: this is isolated lab proof only, not production posture.

Example L2 smoke from another container namespace:

```sh
docker run --rm --network lab_lab \
  -v "$PWD:/workspace:ro" \
  -v /tmp/securecommkit-s17d:/tmp/securecommkit-s17d \
  -w /workspace \
  -e HEXDNS_NETWORK_LEVEL=L2_airgap_network \
  -e HEXDNS_MANAGER_API_URL=http://hexdns-manager.lab.internal:8080 \
  -e HEXDNS_DNS01_TOKEN_FILE=/tmp/securecommkit-s17d/hexdns-dns01.token \
  -e HEXDNS_TRANSPORT_PROFILE=lab-http-nonlocal \
  node:20-alpine sh scripts/dev/hexdns-network-smoke.sh
```

## Production Secure Transport

Production SecureCommKit/cert-manager integration must use HTTPS or mTLS to an internal DNS FQDN, for example:

```text
https://hexdns-manager.ops.prod.infra.local
```

Plain HTTP over a production or shared on-prem network is forbidden. Lab HTTP is acceptable only for isolated developer or UAT proof and must be labeled `lab-http` or `lab-http-nonlocal` in handoff evidence.

## Lab L3 HTTPS/mTLS Overlay

The lab can prove the Manager API TLS path without committing private keys by using:

- `deploy/lab/docker-compose.l3-tls.yml`
- generated lab-only certificates under `/tmp/securecommkit-s17d/hexdns-l3-tls/`
- internal lab FQDN `hexdns-manager.lab.internal`
- HTTPS/mTLS URL `https://hexdns-manager.lab.internal:8443`

The lab-generated CA, server key, and client key are not production trust material. Do not commit them. Production must replace them with certificates issued by the site internal CA, SecureCommKit PKI, or step-ca once that environment exists.

Example L3 start command after generating `/tmp/securecommkit-s17d/hexdns-l3-tls/server.crt`, `server.key`, `ca.crt`, `client.crt`, and `client.key`:

```sh
HEXDNS_L3_TLS_DIR=/tmp/securecommkit-s17d/hexdns-l3-tls \
docker compose \
  -f deploy/lab/docker-compose.yml \
  -f deploy/lab/docker-compose.network.yml \
  -f deploy/lab/docker-compose.l3-tls.yml \
  --profile manager \
  up -d manager-api dnsdist
```

Example L3 mTLS smoke from a separate Docker client on `lab_lab`:

```sh
docker run --rm --network lab_lab \
  -v "$PWD:/workspace:ro" \
  -v /tmp/securecommkit-s17d:/tmp/securecommkit-s17d \
  -w /workspace \
  -e HEXDNS_NETWORK_LEVEL=L3_production_secure \
  -e HEXDNS_MANAGER_API_URL=https://hexdns-manager.lab.internal:8443 \
  -e HEXDNS_DNS01_TOKEN_FILE=/tmp/securecommkit-s17d/hexdns-dns01.token \
  -e HEXDNS_TRANSPORT_PROFILE=mtls \
  -e HEXDNS_TLS_CA_FILE=/tmp/securecommkit-s17d/hexdns-l3-tls/ca.crt \
  -e HEXDNS_TLS_CLIENT_CERT_FILE=/tmp/securecommkit-s17d/hexdns-l3-tls/client.crt \
  -e HEXDNS_TLS_CLIENT_KEY_FILE=/tmp/securecommkit-s17d/hexdns-l3-tls/client.key \
  node:20-alpine sh scripts/dev/hexdns-network-smoke.sh
```

The smoke uses normal certificate verification. It must not use `curl -k`, `insecureSkipVerify`, or public DNS.

L3 remains `BLOCKED` until these prerequisites exist and are tested:

- Internal Manager API DNS FQDN.
- Server certificate with SAN matching that FQDN.
- Trusted CA bundle for SecureCommKit/cert-manager client.
- Client certificate and client CA if mTLS is required.
- Firewall/routing from SecureCommKit network segment to Manager TLS port.
- DNS-01 smoke through HTTPS/mTLS.

## Security Notes

- The DNS-01 token must be read from a file or secret store and never printed.
- Raw ACME TXT challenge values must never be printed, logged, audited, or stored in handoff files.
- Handoff files must include only token file paths and redacted status metadata.
- Manager API remains the only SecureCommKit integration path.
- PowerDNS API, PostgreSQL, and zone files are implementation details and must not be called by SecureCommKit.
