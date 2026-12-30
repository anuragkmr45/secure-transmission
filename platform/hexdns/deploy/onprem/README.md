# HexDNS Four-VM On-Prem Compose Templates

For a complete beginner-friendly reset and lab rebuild on one Linux server,
follow
[HexDNS Linux Single-Host Lab Fresh Start](../../docs/operations/07_OnPrem_Single_Host_Fresh_Start.md).

Purpose: split HexDNS and related trust services across four Proxmox VMs so
resource use stays reasonable while security boundaries stay clear.

These files are deployment templates. They are not a full production installer,
HA implementation, or substitute for firewall, backup, restore, monitoring, and
release-signing gates.

## VM Layout

| VM | Compose file | Main containers | Network exposure |
| --- | --- | --- | --- |
| VM 1 Management | `docker-compose.vm1-management.yml` | Manager API, Admin Console, migration job; optional Prometheus, Alertmanager, Grafana | Manager API `8443/tcp`; Admin Console `443/tcp`; optional Grafana/Prometheus on management network only |
| VM 2 Database | `docker-compose.vm2-database.yml` | Manager PostgreSQL, PowerDNS PostgreSQL | PostgreSQL `5432/tcp` and `5433/tcp`, allow only VM 1 and VM 3 |
| VM 3 DNS Data Plane | `docker-compose.vm3-dns-data-plane.yml` | PowerDNS Authoritative, Unbound, dnsdist; optional Unbound exporter | dnsdist `53/tcp` and `53/udp`; management-only metrics/API `8081`, `8083`, and `9167/tcp` from VM 1 |
| VM 4 Trust / CA | `docker-compose.vm4-trust-ca.yml` | step-ca, HexShield runner/controller placeholder | step-ca `9000/tcp`; allow only trusted cert clients |

Each VM compose file uses its own Docker Compose project name, derived from
`HEXDNS_COMPOSE_PROJECT_PREFIX`:

| VM | Docker Compose project |
| --- | --- |
| VM 1 Management | `hexdns-vm1-management` |
| VM 2 Database | `hexdns-vm2-database` |
| VM 3 DNS Data Plane | `hexdns-vm3-dns-data-plane` |
| VM 4 Trust / CA | `hexdns-vm4-trust-ca` |

This keeps the single-host Docker Desktop view aligned with the production VM
split. A VM is still allowed to run multiple containers when the role requires
separate processes, storage, or network exposure.

## Why This Split

- Databases stay away from exposed DNS and web/API services.
- DNS clients only need VM 3 on port `53`.
- Admins and automation only need VM 1 on `8443` and optionally the dashboard.
- CA/private certificate material stays on VM 4, not beside DNS databases or the
  DNS edge.
- Containers remain useful for packaging, but VMs provide the stronger security
  boundary in Proxmox.

## Required Firewall Shape

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Admin subnet, HexShield, platform automation | VM 1 | `8443/tcp` | Manager API HTTPS/mTLS |
| Admin subnet | VM 1 | `443/tcp` | Admin Console |
| VM 1 | VM 2 | `5432/tcp` | Manager DB |
| VM 3 | VM 2 | `5433/tcp` | PowerDNS DB |
| VM 1 | VM 3 | `8081/tcp` | PowerDNS API, Manager only |
| VM 1 | VM 3 | `8083/tcp`, `9167/tcp` | dnsdist and Unbound metrics, observability profile only |
| Internal clients, app VMs, Kubernetes nodes | VM 3 | `53/tcp`, `53/udp` | DNS queries through dnsdist |
| VM 4 / HexShield clients | VM 1 | `8443/tcp` | HexDNS DNS-01 Manager API |
| Trusted cert clients | VM 4 | `9000/tcp` | step-ca ACME/API |

Do not expose PostgreSQL, PowerDNS API, dnsdist admin, private keys, backup
archives, or zone files to application teams or normal clients.

The optional production query-volume lane runs Prometheus/Grafana/Alertmanager on VM1 and the
Unbound exporter on VM3. It is off by default and requires the mTLS files, target catalog, firewall
rules, capacity checks, controlled-count QA, and rollback drill in
`docs/operations/DNS_QUERY_VOLUME.md` before `HEXDNS_DNS_TELEMETRY_ENABLED=true` is set.

The on-prem Manager/Agent control channel is fail-closed for desired-state
trust. Before starting VM 1, provision the Manager signing key pair under the
root-owned `HEXDNS_MANAGER_SIGNING_KEY_DIR` (the private key remains on VM 1),
and copy only the matching public key to VM 3 at
`HEXDNS_AGENT_SIGNING_KEY_DIR/manager-signing.pub`. The VM 1 compose profile
enables signed desired-state envelopes and expiry enforcement with development
auto-create disabled. A missing or malformed signing pair must prevent Manager
startup; the Agent must not be downgraded to unsigned or bearer-compatible
desired state for on-prem operation.

Before starting VM 1, also provision the Manager Agent-certificate issuing CA
under the root-owned `HEXDNS_MANAGER_PKI_DIR`. The VM 1 profile defaults
`HEXDNS_PKI_MODE=external-ca`, `HEXDNS_PKI_CA_CERT_FILE=/manager-pki/ca.crt`,
`HEXDNS_PKI_CA_KEY_FILE=/manager-pki/ca.key`, and
`HEXDNS_PKI_DEV_AUTO_CREATE=false`. The CA key stays on VM 1; VM 3 receives
only its node certificate, private key, and trust material through the Agent
bootstrap/state process. A missing or malformed CA pair must prevent Manager
startup because the production Agent profile requires certificate renewal.

ACME DNS-01 Agent publication also requires encrypted Manager custody for the
temporary TXT proof values. Before starting VM 1, provision
`HEXDNS_MANAGER_SECRETS_DIR` as a root-owned directory and write
`HEXDNS_SECRETS_KEY_FILE` as a mode-0600 file containing either 32 raw bytes or
a Base64-encoded 32-byte key, for example `openssl rand -base64 32 >
/etc/hexdns/manager-secrets/secrets.key`. The on-prem Manager profile uses
`HEXDNS_SECRETS_ENCRYPTION_MODE=file-key`,
`HEXDNS_SECRETS_DEV_AUTO_CREATE=false`, and
`HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS=true` so DNS-01 present/cleanup requests
enter the fenced Agent publication lane instead of staying blocked behind
missing value custody or missing zone RRset delivery.

The on-prem Manager profile also defaults ACME DNS-01 propagation checks to
fail closed until independent authoritative serving-state evidence is
available. `HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true` is passed to Manager,
and a blank `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER` follows `HEXDNS_DNS_IP`
from the VM layout. Override it only with an approved authoritative server or
gateway/VIP; do not use a recursive resolver or PowerDNS API endpoint as the
observation source.

Before rerunning HexShield certificate reconciliation for an application such
as `dns.hexmon.internal`, run the non-mutating DNS-01 preflight from the
on-prem directory:

```sh
export HEXSHIELD_HEXDNS_TOKEN='<scoped HexDNS API token value>'
./scripts/acme-dns01-preflight.sh --zone hexmon.internal. --require-manager
```

The token value must be the actual scoped HexDNS API token, not a path. The
script checks the local `.env` values, signing keys, encrypted challenge-value
custody, Agent/writer apply controls, authoritative SOA visibility, and the
live Manager `GET /api/v1/integrations/acme-dns01/capabilities?zone=...`
response. The expected ready state is
`status=ready_with_agent_publication`,
`mutationPath=fenced-agent-publication`, and no `blockingRequirements`. Any
reported blocker, for example `authoritative_dns_query_configuration`,
`signed_expiring_desired_state`, `encrypted_challenge_value_custody`, or
`agent_zone_record_sets_configuration`, is a HexDNS publication/configuration
blocker that must be fixed before HexShield can complete certificate issuance
and SDS can publish the gateway certificate.

The VM 3 Agent is explicitly started with `runtimeProfile=production`. At
startup this profile requires `expectedEnvironment=production`, an HTTPS
Manager URL, mTLS with `requireMTLS=true`, signed desired-state verification,
expiry enforcement, and `allowInsecureHTTP=false`. The default lab profile
remains available only to the documented local compatibility fixtures;
selecting the production profile without its operator-provisioned public key
fails closed. Agent node-identity certificate and key renewal are mandatory in
the production profile and must use HTTPS `authMode=mtls` with
`requireMTLS=true`.

VM 3 also contains the node-local `zone-writer` service used for normal
production publication. Starting `--profile agent` also starts the writer. The
writer shares only `/run/hexdns-zone-writer/writer.sock` with the Agent and
keeps the PowerDNS API key in an owner-only regular file mounted only into the
writer. The writer also keeps its per-zone idempotency and high-water fence
state in `/var/lib/hexdns-zone-writer`, a writer-only volume separate from the
shared socket. The production profile also enables
`HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER=true`, which records a non-secret
writer lineage hash in the apex SOA RRset comment fallback and refuses an
empty-fence writer when that backend marker is already present. Strict native
PowerDNS metadata enforcement is explicit opt-in with
`HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA=true`. Current lab
PowerDNS returns `422 Unsupported metadata kind` for the custom
`HEXDNS-WRITER-FENCE` metadata kind; when strict metadata is enabled against
that backend, writer publication fails closed before mutation instead of
silently using only comments.

The same Agent profile starts the non-root `resolver-cache-broker`. The broker
shares only the protected Unbound control-socket volume with Unbound and an
Agent-facing Unix socket; Unbound control port `8953` is never published. Both
`HEXDNS_ENABLE_RESOLVER_CACHE_INVALIDATION` on Manager and
`HEXDNS_AGENT_RESOLVER_CACHE_INVALIDATION_ENABLED` on resolver-role Agents
default to `false`. Enabling only the Manager flag creates shadow inventory and
marks resolver nodes without the advertised capability as unsupported. Enable
the Agent flag after the broker and socket permissions have been verified to
activate targeted `flush_type`/`flush_zone` delivery. Roll back by disabling
the flags; normal TTL expiry continues, pending tasks stop dispatching, and no
schema or volume rollback is required.

Production real apply requires `HEXDNS_AGENT_ALLOW_APPLY=true`,
`HEXDNS_AGENT_ZONE_WRITER_ENABLED=true`, and a matching absolute socket path.
If operators deliberately run an observation-only Agent, set all of those
controls back to the disabled state together; the Agent rejects a partially
configured writer custody boundary at startup.

VM1 also requires a signed, expiring per-zone delivery fence for every zone in
an `auth-primary` desired state. Manager derives the complete fence scope from
the canonical managed-zone projections, including topology-generated desired
state, so a partial or omitted zone fence cannot be published in the on-prem
profile. This is a durable control-channel anti-replay boundary; it is not yet
a PowerDNS-enforced renewable writer lease or a cross-node promotion protocol.

## Image And Port Prerequisites

In production, before starting VM 1, the Manager API and Console images must
already exist on the host or in the configured internal registry. Docker will
fail with `pull access denied` if `.env` points at placeholder or non-existent
images.

If the VM 3 `zone-writer` profile is enabled, the configured
`HEXDNS_ZONE_WRITER_IMAGE` must also exist locally or in the internal registry,
and `HEXDNS_POWERDNS_API_KEY_HOST_FILE` must point at a non-symlink,
owner-only file containing only the PowerDNS API key. Production writer use
must keep HTTP disabled and provide an HTTPS PowerDNS endpoint plus approved
CA/client material where required. The fence-state path must stay on the
writer-only state volume, not on the shared socket mount.

For single-host development, `start-all.sh` builds missing local Manager API and
Console images automatically. You can also build or refresh them directly:

```bash
./scripts/build-dev-images.sh
./scripts/build-dev-images.sh --force
```

For single-host pilots, `5433/tcp` can conflict with an existing local service
or stale Docker allocation. If that happens, set a different host port in
`.env`; VM 3 will use the same value when connecting PowerDNS to its database:

```env
HEXDNS_PDNS_DB_PORT=5434
```

Do not expose this PostgreSQL port to normal clients. It is only for PowerDNS
Authoritative on VM 3 to reach the PowerDNS PostgreSQL database on VM 2.

## Startup Order

1. Start VM 2 database containers.
2. Start VM 3 DNS data-plane containers.
3. Start VM 1 migration job and Manager/API containers.
4. Register the internal domain/zone through Manager API.
5. Start VM 4 trust/CA containers after HexDNS L3 DNS-01 is reachable.

For the production Agent publication path, start VM 3 with the Agent profile
after the Agent image, writer image, socket path, PowerDNS HTTPS endpoint, and
key file are staged:

```bash
docker compose --profile agent -f docker-compose.vm3-dns-data-plane.yml up -d
```

This starts the node-local writer together with the Agent. It does not implement
cross-node promotion, an independent serving-state observer, forward recovery,
broad UAT, or production acceptance.

## Example Commands

On each VM, copy `.env.example` to a root-owned `.env` file and fill the local
values first.

## Single-Host Now, Four VMs Later

For a current pilot on one host, for example `192.168.0.7`, set all four IP
variables in `.env` to the same IP:

```env
HEXDNS_MANAGEMENT_IP=192.168.0.7
HEXDNS_DATABASE_IP=192.168.0.7
HEXDNS_DNS_IP=192.168.0.7
HEXDNS_TRUST_IP=192.168.0.7
```

For a browser-friendly local pilot, generate dev TLS files and allow the
bootstrap registration script to create the initial zone in PowerDNS:

```env
HEXDNS_MANAGER_TLS_DIR=./.local/tls
HEXDNS_MANAGER_TLS_REQUIRE_CLIENT_CERT=false
HEXDNS_MANAGER_DB_SSLMODE=disable
HEXDNS_ALLOW_DIRECT_DNS_APPLY=true
```

The on-prem Manager profile requires signed, expiring Agent zone-delivery
fences. With that policy enabled, `POST /api/v1/dns/apply` is intentionally
limited to the one-time `create_zone` bootstrap operation; steady-state zone
and RRset provider mutations are rejected with
`DIRECT_DNS_APPLY_AGENT_REQUIRED`. After registration, set
`HEXDNS_ALLOW_DIRECT_DNS_APPLY=false`, restart Manager, and use the governed
Agent delivery workflow. This closes the compatibility writer before normal
operations; it does not claim that the production PowerDNS writer lease,
cross-node promotion, or independent serving observer are complete.

Then use the single-host wrapper:

```bash
cd deploy/onprem

./scripts/generate-dev-tls.sh
./scripts/start-all.sh --skip-trust lan.internal.
./scripts/health-check.sh --skip-trust
```

`start-all.sh` starts the same VM groups in the production order, registers the
bootstrap zone through Manager API, optionally starts the trust/CA plane, and
runs the health check. Use `--skip-register`, `--skip-trust`, or
`--skip-health` when you need a partial local bring-up. Use `--skip-trust`
until the VM4 step-ca and HexShield images are available locally or from
your internal registry.

The live HTTP probes are certificate-validating probes. `health-check.sh` uses
the configured Manager, console, and PowerDNS CA files (falling back to the
corresponding mounted `ca.crt`), passes configured client certificates for
mTLS, and fails the individual probe when trust material is missing. It never
uses `curl --insecure`; a PowerDNS `https://` URL therefore exercises the same
CA/client-bundle boundary that Manager uses after a staged certificate reload.
`register-domain.sh` also keeps bootstrap/login bodies and the bearer header in
mode-0600 temporary files; it does not pass passwords, tokens, or JSON bodies
as `curl`/`node` command-line arguments. The temporary files are removed by its
exit trap.

### Reserving a Stable Address for macOS

The preferred single-host setup is a DHCP reservation on the router, not an IP
hard-coded only on the Mac. A reservation lets the Mac continue using DHCP
while the router assigns the same address after reconnects and reboots.

First identify the active interface, its current IP, and the MAC address the
router sees:

```bash
networksetup -listallhardwareports
ipconfig getifaddr en0
```

Replace `en0` with the active device shown by `networksetup`. For Wi-Fi, open
**System Settings > Wi-Fi > Details** and set **Private Wi-Fi Address** to
**Fixed** or **Off**, not **Rotating**, before creating the reservation. The
address shown for that network must match the address used by the router.

In the router administration page, open the LAN or DHCP Server settings, find
**Address Reservation**, **Static Lease**, or an equivalent option, and bind
the Mac's MAC address to the selected address, for example `192.168.0.7`. Keep
the address within the router's supported reservation range and make sure no
other device uses it. Save the change, reconnect the Mac, and verify the result:

```bash
ipconfig getifaddr en0
```

Router menus vary by manufacturer. If a router reservation is unavailable,
macOS also supports a manual address under **System Settings > Network >
Wi-Fi or Ethernet > Details > TCP/IP > Configure IPv4 > Manually**. Enter only
an address, subnet mask, and router address approved for that LAN; choosing an
address from the active DHCP pool without reserving or excluding it can create
an address conflict. See Apple's guides for
[TCP/IP settings](https://support.apple.com/en-lamr/guide/mac-help/mh14129/mac)
and [Wi-Fi settings](https://support.apple.com/en-ie/guide/mac-help/mh11935/mac).

### Changing a Single-Host DHCP Address

A production DNS deployment must use static or DHCP-reserved addresses. DNS
clients, Docker port bindings, API URLs, CORS origins, and TLS certificates all
depend on stable addresses. The following procedure is only for a development
or single-host pilot whose address changes.

On macOS, find the current address (change `en0` if the active interface has a
different name):

```bash
ipconfig getifaddr en0
```

Stop the stack without deleting its volumes before changing the address:

```bash
cd deploy/onprem
./scripts/stop-all.sh
```

Set every single-host IP in `deploy/onprem/.env` to the new address. Also
replace the old address in the CORS allow-list with the exact browser origins
used by the hot-reload console:

```env
HEXDNS_MANAGEMENT_IP=<NEW_IP>
HEXDNS_DATABASE_IP=<NEW_IP>
HEXDNS_DNS_IP=<NEW_IP>
HEXDNS_TRUST_IP=<NEW_IP>

HEXDNS_CORS_ALLOWED_ORIGINS=https://hexdns-manager.lan.internal,https://<NEW_IP>,http://<NEW_IP>:5173,http://<NEW_IP>:5174,http://localhost:5173,http://localhost:5174,http://127.0.0.1:5173,http://127.0.0.1:5174
```

When running the console from source, update
`hexdns-console/.env.local` as well:

```env
VITE_HEXDNS_API_BASE_URL=/
VITE_HEXDNS_DEV_PROXY_TARGET=https://<NEW_IP>:8443
VITE_HEXDNS_DEV_PROXY_CA_FILE=../deploy/onprem/.local/tls/ca.crt
```

Do not edit `.env.example` or `.local/tls/server.ext` for a local address
change. Regenerate the development TLS bundle from `.env`, then recreate and
verify the stack:

```bash
cd deploy/onprem
./scripts/generate-dev-tls.sh
docker compose --env-file .env -p hexdns-vm1-management \
  -f docker-compose.vm1-management.yml restart manager-api admin-console
./scripts/start-all.sh --skip-trust corp.internal.
./scripts/health-check.sh --skip-trust
```

`generate-dev-tls.sh` replaces the development CA and its server and client
certificates. Existing VM1 processes keep the old certificate in memory, so
restart `manager-api` and `admin-console` after regeneration. Import the new
`.local/tls/ca.crt` into the browser or operating system trust store, then
verify `https://<NEW_IP>:8443/healthz` before logging in. Never use
`stop-all.sh --volumes` for an address-only change.

### Frontend Hot-Reload With the On-Prem Backend

This development mode runs PostgreSQL, PowerDNS, Unbound, dnsdist, and Manager
API in their production-shaped Docker groups while Vite runs the console from
source. Console changes hot reload immediately. Manager API and other backend
source changes do not hot reload inside Docker; rebuild and restart their image
as described below.

#### 1. Configure the Docker backend

Copy `.env.example` to `deploy/onprem/.env` only for the first setup, replace
all image and secret placeholders, and keep the real file uncommitted. For a
single-host development machine, these network and browser-facing values are
required:

```env
HEXDNS_MANAGEMENT_IP=<HOST_IP>
HEXDNS_DATABASE_IP=<HOST_IP>
HEXDNS_DNS_IP=<HOST_IP>
HEXDNS_TRUST_IP=<HOST_IP>

HEXDNS_MANAGER_IMAGE=hexdns/manager-api:0.22.0-rc3
HEXDNS_CONSOLE_IMAGE=hexdns/console:0.22.0-rc3
HEXDNS_POSTGRES_IMAGE=postgres:16-alpine
HEXDNS_PDNS_AUTH_IMAGE=powerdns/pdns-auth-49:latest
HEXDNS_UNBOUND_IMAGE=mvance/unbound:latest
HEXDNS_DNSDIST_IMAGE=powerdns/dnsdist-20:2.0.7
HEXDNS_AUTO_BUILD_DEV_IMAGES=true

HEXDNS_MANAGER_FQDN=hexdns-manager.lan.internal
HEXDNS_MANAGER_TLS_DIR=./.local/tls
HEXDNS_MANAGER_TLS_REQUIRE_CLIENT_CERT=false
HEXDNS_MANAGER_DB_SSLMODE=disable
HEXDNS_ALLOW_DIRECT_DNS_APPLY=true

HEXDNS_CORS_ALLOWED_ORIGINS=https://hexdns-manager.lan.internal,https://<HOST_IP>,http://<HOST_IP>:5173,http://<HOST_IP>:5174,http://localhost:5173,http://localhost:5174,http://127.0.0.1:5173,http://127.0.0.1:5174
```

Set non-placeholder values for `HEXDNS_MANAGER_DB_PASSWORD`,
`HEXDNS_PDNS_DB_PASSWORD`, and `HEXDNS_POWERDNS_API_KEY`. Keep
`HEXDNS_BOOTSTRAP_ADMIN_PASSWORD` only in the uncommitted `.env` or enter it
when `register-domain.sh` prompts. Login values are case-sensitive. The
PostgreSQL, PowerDNS, Unbound, and dnsdist images must be pulled once while
online or loaded from an offline image archive.

The PowerDNS HTTP API is allow-listed to the management VM and fixed VM 3
node-local writer container by default through
`HEXDNS_PDNS_WEBSERVER_ALLOW_FROM=10.20.10.10/32,172.29.53.41/32`. For an
approved HA or routed management topology, replace it with the exact Manager
and writer source CIDRs. Do not use `0.0.0.0/0`; the API key is a control-plane
credential and the host firewall must still restrict port 8081 to those same
sources.

The Manager also supports an explicitly configured CA-validated HTTPS/mTLS
transport to PowerDNS. Set `HEXDNS_POWERDNS_API_URL` to `https://`, provide
`HEXDNS_POWERDNS_CA_FILE`, and provide both
`HEXDNS_POWERDNS_CLIENT_CERT_FILE` and `HEXDNS_POWERDNS_CLIENT_KEY_FILE` when
the PowerDNS listener requires client authentication. The files are read-only
inputs from `HEXDNS_POWERDNS_TLS_DIR`; incomplete pairs, malformed CA material,
and TLS settings combined with an `http://` URL fail closed at Manager startup.
The current lab-compatible default remains HTTP and does not claim production
PowerDNS TLS. PowerDNS server certificate issuance, renewal, and revocation
remain owned by the approved site PKI or HexShield trust plane;
DNS-01 only proves control of a name and does not rotate the PowerDNS API
certificate.

#### 2. Generate TLS and start the backend

Generate development TLS on the first setup or after changing the management
IP or FQDN. Do not regenerate it on every normal start because the script
replaces the development CA and the browser must then trust the new CA.

```bash
cd /path/to/hexdns/deploy/onprem

./scripts/generate-dev-tls.sh
./scripts/start-all.sh --skip-trust corp.internal.
./scripts/health-check.sh --skip-trust
```

`--skip-trust` is required while the VM4 step-ca and HexShield images are
unavailable. `start-all.sh` preserves existing volumes, starts VM2, VM3, and
VM1 in dependency order, builds missing local HexDNS images, registers the
zone, and runs a health check.

Import `deploy/onprem/.local/tls/ca.crt` into the development machine's trust
store. In the same browser profile used for the console, open
`https://<HOST_IP>:8443/healthz` and confirm that it returns `status: ok`. A
physical phone or another workstation must trust the same development CA
separately.

#### 3. Configure the source console

Create `hexdns-console/.env.local`; Vite loads it automatically and Git
ignores it:

```env
VITE_HEXDNS_API_MODE=api
VITE_HEXDNS_USE_MOCKS=false
VITE_HEXDNS_API_BASE_URL=/
VITE_HEXDNS_API_TIMEOUT_MS=15000
VITE_HEXDNS_APP_VERSION=0.22.0-rc3
VITE_HEXDNS_ENVIRONMENT=development
VITE_HEXDNS_DEV_PROXY_TARGET=https://<HOST_IP>:8443
VITE_HEXDNS_DEV_PROXY_CA_FILE=../deploy/onprem/.local/tls/ca.crt
```

Do not put passwords, tokens, or other secrets in a `VITE_` variable because
the browser can read those values. `.env.example` remains the mock-mode
template and is not loaded by Vite. The relative API base keeps requests on
the Vite origin; the development server verifies and proxies them to Manager
using the private CA.

#### 4. Start Vite with hot reload

Install dependencies once, then start Vite on the LAN interface:

```bash
cd /path/to/hexdns/hexdns-console

bun install
bun run dev -- --host 0.0.0.0 --port 5173 --strictPort
```

Open `http://<HOST_IP>:5173/login` or, after publishing the Manager A record and
configuring the client resolver, `http://hexdns-manager.lan.internal:5173/login`.
`--strictPort` prevents Vite from silently switching to another origin when
`5173` is occupied. If another process owns the port, find it with
`lsof -nP -iTCP:5173 -sTCP:LISTEN` and stop that process, or deliberately use
`5174`, which must remain in the CORS allow-list.

Use the exact `HEXDNS_BOOTSTRAP_ADMIN_USERNAME` and
`HEXDNS_BOOTSTRAP_ADMIN_PASSWORD` configured during bootstrap. Editing files
under `hexdns-console/src` now updates the browser without rebuilding the
Docker console image.

#### 5. Apply backend code changes

The on-prem Manager API container does not watch Go source files. After a
Manager API or migration change, rebuild the local images and recreate VM1:

```bash
cd /path/to/hexdns/deploy/onprem

./scripts/build-dev-images.sh --force
./scripts/start-vm1-management.sh
./scripts/health-check.sh --skip-trust
```

Use the matching VM start script after changing another VM's Compose or
service configuration. Database data remains in named volumes.

#### 6. Stop development mode

Press `Ctrl-C` in the Vite terminal. Stop the Docker backend without deleting
data:

```bash
cd /path/to/hexdns/deploy/onprem
./scripts/stop-all.sh
```

For `Failed to fetch`, first open the API health URL in the same browser and
check certificate trust, then verify the exact frontend origin is in
`HEXDNS_CORS_ALLOWED_ORIGINS`. An HTTP `401` instead indicates that transport
and CORS worked but the username or password was rejected.

To stop the single-host stack without deleting data:

```bash
./scripts/stop-all.sh
```

Use `./scripts/stop-all.sh --volumes` only when you intentionally want to delete
the local database and CA volumes.

The explicit per-VM start scripts are still available and are what
`start-all.sh` calls internally:

```bash
./scripts/start-vm2-database.sh
./scripts/start-vm3-dns-data-plane.sh
./scripts/start-vm1-management.sh
./scripts/register-domain.sh corp.internal.
./scripts/start-vm4-trust-ca.sh
```

For production, keep the same model but use different VM IPs:

```env
HEXDNS_MANAGEMENT_IP=<VM1_MANAGER_IP>
HEXDNS_DATABASE_IP=<VM2_DATABASE_IP>
HEXDNS_DNS_IP=<VM3_DNS_IP>
HEXDNS_TRUST_IP=<VM4_CA_IP>
```

Copy the `deploy/onprem` directory to each VM, use a root-owned local `.env`,
and run only the matching script on each VM. The domain registration step runs
from the management VM after Manager API is reachable.

VM 2:

```bash
./scripts/start-vm2-database.sh
```

VM 3:

```bash
./scripts/start-vm3-dns-data-plane.sh
```

VM 1:

```bash
./scripts/start-vm1-management.sh
./scripts/register-domain.sh corp.internal.
```

VM 4:

```bash
./scripts/start-vm4-trust-ca.sh
```

`register-domain.sh` bootstraps the first admin if the Manager has no users,
logs in, checks whether the zone already exists, and creates it through
`POST /api/v1/zones` when missing. It does not call PowerDNS, PostgreSQL, or
write zone files directly.

## Security Notes

- Use VMs for DB and CA workloads. LXC is lighter, but it shares the host kernel
  and is a weaker isolation boundary than a VM.
- Use internal registry images or imported image tar files in air-gapped sites.
- Replace all `CHANGE_ME` values before use.
- Do not commit real `.env` files or generated CA/private key material.
- Manager API production access must use HTTPS or mTLS.
- HexDNS integrations must use Manager API only. They must not call PowerDNS,
  PostgreSQL, or zone files directly.
