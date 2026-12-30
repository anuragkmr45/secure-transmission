# LAN Lab DNS Workflow

Purpose: run the HexDNS lab on a local Wi-Fi/LAN machine and use HexDNS to resolve internal names such as `hexdns.corp.internal` or `app.corp.internal` from the same machine or other devices on the same network.

This is a lab/UAT workflow only. It is not a production deployment pattern.

## What This Workflow Does

DNS maps a name to an IP address. For example:

```text
hexdns.corp.internal -> 172.22.128.114
app.corp.internal      -> 172.22.128.118
repo.corp.internal     -> 10.20.4.11
```

DNS does not start an application and does not choose the application port. If an app runs on port `3000`, users still open:

```text
http://app.corp.internal:3000
```

If the Admin Console runs on port `5174`, users open:

```text
http://hexdns.corp.internal:5174
```

## Daily Setup When Your Wi-Fi IP Changes

1. Get the current Wi-Fi IP.

```sh
ipconfig getifaddr en0 || ipconfig getifaddr en1
```

Example:

```text
172.22.128.114
```

2. Copy the lab env template once, then edit the local file.

```sh
cp deploy/lab/.env.example deploy/lab/.env
```

Set this value in `deploy/lab/.env`:

```env
HEXDNS_LAN_IP=172.22.128.114
```

You may also change `HEXDNS_MANAGER_EXPOSE_PORT`, `HEXDNS_DNS_EXPOSE_PORT`,
database names/users/passwords, and local-only port bindings in the same file.
Keep real `deploy/lab/.env` files out of Git.

Do not add database port overrides to the LAN override file unless you know why. Docker Compose appends port mappings from multiple files, so repeated database ports can cause bind conflicts.

3. Restart the lab with the LAN override.

```sh
docker compose \
  --env-file deploy/lab/.env \
  -f deploy/lab/docker-compose.yml \
  -f deploy/lab/docker-compose.lan.yml \
  --profile manager \
  down

docker compose \
  --env-file deploy/lab/.env \
  -f deploy/lab/docker-compose.yml \
  -f deploy/lab/docker-compose.lan.yml \
  --profile manager \
  up -d
```

4. Confirm Manager API is ready.

```sh
curl http://172.22.128.114:18080/readyz
```

Expected result includes:

```json
{"status":"ready"}
```

5. Start the frontend in API mode.

```sh
cd hexdns-console

VITE_HEXDNS_API_MODE=api \
VITE_HEXDNS_USE_MOCKS=false \
VITE_HEXDNS_API_BASE_URL=/ \
HEXDNS_BFF_MANAGER_URL=http://172.22.128.114:18080 \
HEXDNS_BFF_PUBLIC_ORIGIN=http://172.22.128.114:5174 \
npm run dev -- --host 0.0.0.0 --port 5174
```

6. Open the Admin Console by IP first.

```text
http://172.22.128.114:5174
```

7. Login with the lab admin account.

```text
Username: lab-admin
Password: <LAB_ADMIN_PASSWORD>
```

If the account does not exist yet, bootstrap it:

```sh
LAB_ADMIN_PASSWORD="<choose-a-local-lab-password>"

curl -sS -X POST http://172.22.128.114:18080/api/v1/auth/bootstrap \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: first-lab-admin-1' \
  --data "{\"username\":\"lab-admin\",\"password\":\"$LAB_ADMIN_PASSWORD\",\"displayName\":\"Lab Admin\"}"
```

## One-Time macOS Resolver Setup For `corp.internal`

On macOS, tell the system resolver to send `corp.internal` DNS queries to HexDNS.

```sh
sudo mkdir -p /etc/resolver
printf "nameserver 172.22.128.114\n" | sudo tee /etc/resolver/corp.internal
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder
```

If your Wi-Fi IP changes, update `deploy/lab/.env` and this resolver file with the new IP:

```sh
printf "nameserver <NEW_IP>\n" | sudo tee /etc/resolver/corp.internal
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder
```

## Create Or Use The Zone

1. Open the Admin Console.

```text
http://172.22.128.114:5174
```

2. Go to `Zones`.

3. Create or open the zone:

```text
corp.internal.
```

4. Open the zone and go to `Settings`.

5. Click `Publish zone`.

6. Wait until the UI shows:

```text
Published
```

The zone must be published before new records can be verified in the DNS engine.

## Assign A Domain Name To An IP

Example: create `app.corp.internal` pointing to the HexShield gateway at `172.22.128.118`.

1. Go to `Zones`.

2. Open:

```text
corp.internal.
```

3. Go to `Records`.

4. Click `Add record`.

5. Fill the form:

```text
Name: app
Type: A
Value: 172.22.128.118
TTL: 300
```

This creates:

```text
app.corp.internal
```

6. Click `Create`.

7. Find the new record row.

8. Click the cloud upload icon on that row.

9. Wait until the cloud icon changes to a green check.

```text
Record published and verified
```

The green check appears only after Manager verifies the record through the internal DNS listener. This is the dashboard equivalent of running `dig @172.22.128.114 app.corp.internal A`; users should not need terminal DNS checks during normal UI use.

## Verify Any Name From The Dashboard

Use this when you want to check any domain/IP mapping without opening Terminal.

1. Go to `DNS Operations`.
2. Find the `DNS query check` panel.
3. Enter:

```text
DNS name: app.corp.internal
Type: A
Expected answer: 172.22.128.118
```

4. Click `Verify DNS`.

Expected result:

```text
verified
```

The result shows the internal resolver target, response code, and DNS answers returned by HexDNS.

## Verify From Terminal Only When Troubleshooting

To test directly against HexDNS:

```sh
dig +short @172.22.128.114 app.corp.internal A
```

Expected:

```text
172.22.128.118
```

To test through the macOS resolver:

```sh
dig +short app.corp.internal A
```

Expected:

```text
172.22.128.118
```

If direct HexDNS works but macOS resolver does not, update `/etc/resolver/corp.internal`.

## Open Applications By Domain

If the HexDNS frontend runs on port `5174`:

```text
http://hexdns.corp.internal:5174
```

If another local app runs on port `3000`:

```text
http://app.corp.internal:3000
```

If another local app runs on port `8080`:

```text
http://api.corp.internal:8080
```

The DNS record points to the machine IP. The port must match the application that is running.

## Example Records

| Name | Type | Value | Opens as |
|---|---|---|---|
| `hexdns` | `A` | `172.22.128.114` | `http://hexdns.corp.internal:5174` |
| `app` | `A` | `172.22.128.118` | `http://app.corp.internal:<app-port>` |
| `api` | `A` | `172.22.128.118` | `http://api.corp.internal:<api-port>` |
| `registry` | `A` | `172.22.128.118` | `http://registry.corp.internal:<registry-port>` |

## Other Devices On The Same Wi-Fi

For a phone, tablet, or another laptop to use these names:

1. Keep the HexDNS lab running on the Mac.
2. Keep the frontend/app server bound to `0.0.0.0`.
3. Configure the other device DNS server to:

```text
172.22.128.114
```

4. Open the internal name from that device:

```text
http://app.corp.internal:<port>
```

If the device cannot connect, check local firewall settings and ensure the application is listening on the LAN interface, not only `127.0.0.1`.

## Troubleshooting

### The domain does not open

Check the record directly:

```sh
dig +short @172.22.128.114 hexdns.corp.internal A
```

If this returns the IP, HexDNS has the record.

Then check the system resolver:

```sh
dig +short hexdns.corp.internal A
```

If this returns nothing, macOS is not using HexDNS for `corp.internal`. Update `/etc/resolver/corp.internal`.

### The domain resolves but the browser does not open

Check the app port:

```sh
curl -I http://172.22.128.114:5174
```

If the app is not running, start it.

### Vite blocks the hostname

If the browser or curl shows:

```text
Blocked request. This host ("hexdns.corp.internal") is not allowed.
```

Add the host to Vite `server.allowedHosts` in `hexdns-console/vite.config.ts` and restart the frontend dev server.

### API calls fail from hostname

Make sure Manager CORS includes the hostname origin:

```text
http://hexdns.corp.internal:5174
```

For the LAN override, either rely on the default `docker-compose.lan.yml`
calculation from `HEXDNS_LAN_IP`, or set this in `deploy/lab/.env`:

```env
HEXDNS_CORS_ALLOWED_ORIGINS=http://172.22.128.114:5174,http://hexdns.corp.internal:5174,http://localhost:5174,http://127.0.0.1:5174
```

Recreate the Manager API container after changing CORS:

```sh
docker compose \
  --env-file deploy/lab/.env \
  -f deploy/lab/docker-compose.yml \
  -f deploy/lab/docker-compose.lan.yml \
  --profile manager \
  up -d manager-api
```

### Record exists in Manager but DNS still returns NXDOMAIN

Open the zone detail page:

1. Go to `Settings`.
2. Click `Publish zone`.
3. Go to `Records`.
4. Click the cloud upload icon on the record row.
5. Wait for `DNS engine: verified`.

Manager desired state and DNS engine state are separate. The UI verification badge confirms the DNS engine has the record.

## Production Note

This LAN workflow exposes lab services on a Wi-Fi interface and uses plain HTTP. Use it only for local development and internal UAT/demo. Production deployments require an approved deployment model, HTTPS or mTLS for Manager API access, hardened credentials, supported OS/runtime decisions, and production HA/restore validation.
