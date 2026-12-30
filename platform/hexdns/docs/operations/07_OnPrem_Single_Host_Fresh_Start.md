# HexDNS Linux Single-Host Lab Fresh Start

This guide rebuilds the HexDNS development lab on one Linux server and makes
the hot-reload Console available to trusted devices on the same LAN or Wi-Fi
network. It is written for an operator who is not expected to know Docker or
DNS.

The server instructions assume Ubuntu or Debian with `systemd`,
`systemd-resolved`, Docker Engine, and the Docker Compose plugin. Commands for a
different Linux distribution can vary. The repository is assumed to be at
`$HOME/hexdns`; replace that path if it was placed elsewhere.

Commands in code blocks are entered in Terminal. Do not type a leading `$` or
copy explanatory text into Terminal.

Confirm that the source repository is present before starting:

```bash
test -f "$HOME/hexdns/VERSION" && echo "HexDNS repository found"
```

If this is a new Linux server with no earlier HexDNS installation, skip Phase A
and begin at Phase B.

This is a production-shaped lab, not a production deployment. It uses one
server, a development CA, direct DNS apply, and an HTTP hot-reload process, and
it skips VM4. A production installation requires separate secured Linux VMs,
approved certificates, backups, monitoring, restricted management ports, and
redundant DNS nodes.

## What This Setup Runs

The Linux server represents the production VM roles as separate Docker Compose
groups:

| Group | Purpose |
| --- | --- |
| VM1 management | Manager API, database migration, containerized Admin Console |
| VM2 database | Manager PostgreSQL and PowerDNS PostgreSQL |
| VM3 DNS data plane | PowerDNS, Unbound, and dnsdist on port 53 |
| VM4 trust/CA | Skipped in this development lab because its private images are unavailable |
| Host process | Vite Admin Console on port 5173 with hot reload |

The example server address in this guide is `192.168.0.7`. Replace it
everywhere if the Linux server has a different reserved address.

## Phase A: Remove the Previous Lab

### 1. Understand the deletion

The reset command permanently deletes all HexDNS zones, records, users, audit
data, database volumes, generated TLS files, local `.env` files, and locally
built Manager and Console images. It does not delete source code, `node_modules`,
public base images, unrelated Docker projects, or router configuration.

Do not continue if any current HexDNS data must be retained.

### 2. Stop the hot-reload process

In the Terminal that displays the Vite server, press `Control+C` once. Check
that port 5173 is free:

```bash
lsof -nP -iTCP:5173 -sTCP:LISTEN
```

No output means it is stopped. If a HexDNS Vite process is listed, note its PID
from the second column and stop that PID:

```bash
kill <PID>
```

Run the `lsof` check again before continuing.

### 3. Delete only HexDNS Docker and local state

```bash
cd "$HOME/hexdns/deploy/onprem"

./scripts/reset-single-host-dev.sh \
  --confirm-delete-data \
  --remove-config \
  --remove-images
```

Expected final messages:

```text
HexDNS single-host development state removed
system resolver, /etc/hosts, browser, and router settings were not changed
```

The explicit confirmation flag prevents accidental database deletion. The
script uses the HexDNS Compose project names and does not run a global Docker
prune.

### 4. Remove old Linux DNS overrides

Find the server's network interface:

```bash
ip route show default
```

The interface name appears after `dev`, for example `enp3s0` or `wlp2s0`.
Revert an earlier temporary HexDNS resolver configuration, replacing the
placeholder with that interface:

```bash
sudo resolvectl revert <SERVER_INTERFACE>
sudo resolvectl flush-caches
```

Open the Linux hosts file:

```bash
sudo nano /etc/hosts
```

Delete old lines containing `hexdns-manager.lan.internal` or
`step-ca.lan.internal`. Do not change unrelated lines. In nano, press
`Control+O`, press `Enter` to save, and press `Control+X` to exit. Restart the
Linux resolver:

```bash
sudo systemctl restart systemd-resolved
```

### 5. Remove temporary settings from test clients

On a Linux client where `resolvectl` was configured, identify its Wi-Fi
interface using `ip route show default`, then revert it:

```bash
sudo resolvectl revert <WIFI_INTERFACE>
sudo resolvectl flush-caches
```

Undo any temporary router DNS change before building the new lab. It will be
configured again only after the new DNS server passes its checks.

### 6. Confirm the old lab is gone

```bash
docker ps -a --filter name=hexdns
docker volume ls --filter name=hexdns
```

Both commands should show no HexDNS containers or volumes.

## Phase B: Prepare the Linux Server

### 7. Check Linux, Docker Engine, and Node.js

Identify the distribution and architecture:

```bash
cat /etc/os-release
uname -m
```

Install Docker Engine from Docker's official instructions for the detected
distribution. On Ubuntu, use the
[official Docker Engine installation guide](https://docs.docker.com/engine/install/ubuntu/).
Install the Docker Compose plugin, not the legacy standalone `docker-compose`
command.

Start Docker automatically at boot:

```bash
sudo systemctl enable --now docker
```

The deployment scripts call Docker as the current user. Check access:

```bash
docker version
docker compose version
docker ps
```

If `docker ps` reports permission denied, follow Docker's
[Linux post-installation instructions](https://docs.docker.com/engine/install/linux-postinstall/),
then log out and back in. Membership in the `docker` group provides
root-equivalent access and should be limited to trusted administrators.

The hot-reload Console requires Node.js `20.19` or newer in the Node 20 line,
or Node.js `22.12` or newer. Verify Node and npm:

```bash
node --version
npm --version
```

Install these basic command-line tools using the Linux distribution's package
manager if they are missing:

```bash
sudo apt update
sudo apt install -y curl dnsutils lsof openssl git
```

### 8. Find and reserve the Linux server address

Show the server's IPv4 addresses and default network interface:

```bash
ip -br -4 address
ip route show default
```

Show the interface MAC address, replacing the placeholder with the interface
reported after `dev` in the default route:

```bash
ip link show <SERVER_INTERFACE>
```

In the router, create a DHCP reservation so this Linux server always receives
the same address, such as `192.168.0.7`. A server with an administrator-managed
static address is also acceptable. Do not continue until a reboot leaves the
server on the same address.

Do not use an unreserved dynamic IP. Docker bindings, DNS records, TLS
certificates, and client settings all depend on this address.

### 9. Create fresh local configuration

Run the guided configuration command with the reserved Linux server address:

```bash
cd "$HOME/hexdns/deploy/onprem"
./scripts/configure-single-host-dev.sh 192.168.0.7
```

The command asks for an admin password twice. The password must contain at
least 12 characters and may use letters, numbers, `.`, `_`, `@`, and `-`.
Remember this password; it will not be printed afterward.

The command automatically generates separate random database passwords and a
PowerDNS API key. It creates these ignored files:

```text
deploy/onprem/.env
hexdns-console/.env.local
```

The generated frontend configuration is real API mode:

```text
VITE_HEXDNS_API_MODE=api
VITE_HEXDNS_USE_MOCKS=false
```

### 10. Generate development TLS

```bash
./scripts/generate-dev-tls.sh
```

Expected output includes:

```text
server SAN: DNS:hexdns-manager.lan.internal, IP:192.168.0.7
```

Generate TLS only on the first setup or after changing the host IP or Manager
hostname. Regeneration creates a new development CA.

Before starting Docker services, check for host port conflicts:

```bash
sudo ss -lntup | grep -E ':(53|443|5432|5434|8081|8443)[[:space:]]' || true
```

A `systemd-resolved` listener on `127.0.0.53:53` is normally compatible because
HexDNS binds the reserved LAN address. A process listening on `0.0.0.0:53`,
`[::]:53`, or `192.168.0.7:53` will conflict with dnsdist and must be identified
and reconfigured before continuing. Other listed ports must also be free on a
fresh installation.

## Phase C: Start and Verify HexDNS

### 11. Start the backend in dependency order

```bash
./scripts/start-all.sh --skip-trust lan.internal.
```

This command starts VM2, VM3, and VM1, builds missing local HexDNS images,
creates the `lan.internal` zone, publishes it to PowerDNS, and runs the health
check. The first run can take several minutes while images build or download.

`--skip-trust` is required for this lab because the VM4 private images are not
available. An ARM64 Linux server may display an `amd64` warning for Unbound; a
warning is acceptable only if Unbound subsequently becomes healthy.

Do not run the next step until the command finishes. The final line should be:

```text
HexDNS single-host stack start complete
```

### 12. Run the health check separately

```bash
./scripts/health-check.sh --skip-trust
```

Review every `FAIL` line before continuing. The Manager health and readiness,
PowerDNS probe, bootstrap zone, required containers, networks, and ports should
pass.

### 13. Start the hot-reload Console

Open a second Terminal window and run:

```bash
cd "$HOME/hexdns/hexdns-console"
npm install
npm run dev -- --host 0.0.0.0 --port 5173 --strictPort
```

Keep this Terminal open. Expected output includes:

```text
Network: http://192.168.0.7:5173/
```

Do not prefix this command with `VITE_...` variables. `.env.local` contains the
correct settings, and command-line variables would override them.

### 14. Log in

Open this URL on the Linux server or another trusted LAN machine:

```text
http://192.168.0.7:5173/login
```

Use:

```text
Username: admin
Password: the password entered in step 9
```

The `Not Secure` browser label is expected for the HTTP hot-reload server. Do
not expose port 5173 to the internet.

### 15. Create the Manager DNS record

In the Console:

1. Open **Zones**.
2. Open **lan.internal**.
3. Select **Records**.
4. Click **Add record**.
5. Enter name `hexdns-manager`.
6. Select type `A`.
7. Enter TTL `300`.
8. Enter value `192.168.0.7`.
9. Click **Create**.
10. In the record row, click **Publish and verify**.

Creating saves desired state in Manager. Publishing sends it to PowerDNS. Both
actions are required.

Verify directly against HexDNS:

```bash
dig @192.168.0.7 hexdns-manager.lan.internal A +short
```

Expected output:

```text
192.168.0.7
```

## Phase D: Use the DNS Name

### 16. Configure DNS resolution on the Linux server

Find the server interface using `ip route show default`. Replace the placeholder
below with the interface shown after `dev`:

```bash
sudo resolvectl dns <SERVER_INTERFACE> 192.168.0.7
sudo resolvectl domain <SERVER_INTERFACE> '~lan.internal'
sudo resolvectl flush-caches
```

Confirm that `/etc/hosts` does not contain the Manager name:

```bash
grep -n 'hexdns-manager.lan.internal' /etc/hosts
```

No output is expected. Then test the Linux system resolver:

```bash
resolvectl query hexdns-manager.lan.internal
getent hosts hexdns-manager.lan.internal
```

Expected address:

```text
192.168.0.7
```

Open the hot-reload Console by name:

```text
http://hexdns-manager.lan.internal:5173/login
```

### 17. Make the name available across Wi-Fi

Before changing router DNS, confirm these network requirements:

1. The Linux server still has its reserved address, such as `192.168.0.7`.
2. Docker Engine is running.
3. The Vite Terminal remains open when clients use port `5173`.
4. The Linux host or upstream firewall permits the trusted LAN to reach DNS on
   TCP/UDP 53 and the required Console/API TCP ports.
5. The router has **AP isolation**, **client isolation**, or **guest network
   isolation** disabled for the trusted Wi-Fi network. Isolated Wi-Fi clients
   cannot contact the Linux server even when DNS is correct.

The single-host lab exposes these ports to the trusted LAN:

| Port | Protocol | Purpose |
| --- | --- | --- |
| 53 | TCP and UDP | HexDNS queries through dnsdist |
| 5173 | TCP | Development Console with hot reload |
| 443 | TCP | Containerized HTTPS Console |
| 8443 | TCP | Manager HTTPS API |

The Compose lab also publishes PostgreSQL ports `5432` and `5434` and the
PowerDNS management API on `8081` so its separate VM-shaped groups can
communicate through the host. General LAN clients do not need those ports.
Restrict them with the Linux or upstream firewall, and never forward any HexDNS
port from the internet.

Find the trusted LAN CIDR in the connected-route line, for example
`192.168.0.0/24`:

```bash
ip -4 route show scope link
```

If Ubuntu UFW is active, allow only the client-facing ports from that trusted
CIDR, replacing the example CIDR when necessary:

```bash
sudo ufw status
sudo ufw allow from 192.168.0.0/24 to any port 53 proto udp
sudo ufw allow from 192.168.0.0/24 to any port 53 proto tcp
sudo ufw allow from 192.168.0.0/24 to any port 5173 proto tcp
sudo ufw allow from 192.168.0.0/24 to any port 443 proto tcp
sudo ufw allow from 192.168.0.0/24 to any port 8443 proto tcp
```

Docker-published ports require additional firewall review because Docker manages
its own packet-filtering rules. For anything beyond a trusted lab, enforce the
restriction at the router/VLAN firewall or with reviewed Docker firewall rules.

The preferred network-wide option is a conditional DNS rule on the router or
existing network DNS server:

```text
Domain: lan.internal
Forward to: 192.168.0.7
Port: 53
```

Clients then receive normal DNS configuration through DHCP, and only
`*.lan.internal` goes to HexDNS.

If conditional forwarding is unavailable, configure the router DHCP DNS server
as `192.168.0.7`. This sends all DNS through HexDNS and may prevent public DNS
resolution in the air-gapped configuration. Do not set a public secondary DNS;
clients can select it and receive `NXDOMAIN` for internal names.

Reconnect each client to Wi-Fi after changing router DHCP settings.

There are two Console access modes:

| Mode | URL | Requirement |
| --- | --- | --- |
| Development hot reload | `http://hexdns-manager.lan.internal:5173/login` | Vite must remain running; use only on a trusted LAN |
| Containerized HTTPS | `https://hexdns-manager.lan.internal` | Client must trust `deploy/onprem/.local/tls/ca.crt` |

The Manager API is available at
`https://hexdns-manager.lan.internal:8443/healthz` and also requires the
development CA on the client. Port `5173` is not a production deployment.

### 18. Test a Linux Wi-Fi client

Before changing the client, a direct test should succeed:

```bash
nslookup hexdns-manager.lan.internal 192.168.0.7
curl -I http://192.168.0.7:5173/login
```

After router DNS is configured, this command should also return `192.168.0.7`:

```bash
nslookup hexdns-manager.lan.internal
```

Then test the browser path from that client without using the IP address:

```bash
curl -I http://hexdns-manager.lan.internal:5173/login
```

An HTTP response proves all three parts are working: normal client DNS, LAN
routing, and access to the Console process.

For a temporary client-only test, find the interface with
`ip route show default`, then run:

```bash
sudo resolvectl dns <WIFI_INTERFACE> 192.168.0.7
sudo resolvectl domain <WIFI_INTERFACE> '~lan.internal'
sudo resolvectl flush-caches
resolvectl query hexdns-manager.lan.internal
```

In Firefox, turn off **Settings > Privacy & Security > DNS over HTTPS** for the
test. Android Private DNS, VPN software, and similar encrypted DNS features can
also bypass the network DNS server.

## Normal Daily Commands

Start an existing backend without deleting data:

```bash
cd "$HOME/hexdns/deploy/onprem"
./scripts/start-all.sh --skip-trust lan.internal.
```

Start hot reload in a second Terminal:

```bash
cd "$HOME/hexdns/hexdns-console"
npm run dev -- --host 0.0.0.0 --port 5173 --strictPort
```

Stop hot reload with `Control+C`. Stop backend containers while keeping all
data:

```bash
cd "$HOME/hexdns/deploy/onprem"
./scripts/stop-all.sh
```

Never add `--volumes` during a normal stop. That option deletes database data.

## Quick Diagnosis

| Symptom | Meaning | Check |
| --- | --- | --- |
| `dig @192.168.0.7 ...` fails | DNS service or record publication issue | VM3 containers and record publish state |
| Direct `dig` works but normal lookup fails | Client/router is not using HexDNS | DHCP DNS, split resolver, encrypted DNS |
| Normal lookup returns an old IP | `/etc/hosts` or DNS cache override | `/etc/hosts`, then flush caches |
| IP URL fails from another machine | Port/firewall/Wi-Fi isolation issue | `curl -I http://192.168.0.7:5173/login` |
| Login says `Failed to fetch` | Vite/API proxy or stale Vite environment | Restart Vite without inline `VITE_` values |
| Login says invalid credentials | Network works, credentials are wrong | Username `admin` and configured password |
