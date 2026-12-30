# Integrated IKEv2 demo data path

The integrated profile keeps the protected application off the LAN and does
not publish either application network to the host.

```text
Windows IKEv2 client (10.82.0.0/24)
  -> stxfrm0 / exact nft tuple
  -> 10.80.0.10:9443 raw TCP VIP proxy
  -> 10.81.0.10:8444 isolated TLS application
```

The strongSwan namespace owns deterministic `stedge0`, `stapp0`, and
`stxfrm0` interfaces. The gateway agent and firewall reconciler join that same
namespace. Startup forwarding is deny-all. The reconciler atomically replaces
that bootstrap table and permits only `(tunnel IP, VIP, TCP, 9443)` tuples from
fresh signed broker policy. A narrow source NAT rule exists only to preserve
the proxy return path; it does not create an allow rule.

## Commission and start

From an elevated PowerShell prompt at the repository root:

```powershell
.\scripts\demo\prepare-local-strongswan-demo.ps1 -LanAddress 192.168.0.9
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike build strongswan-gateway gateway-agent firewall-reconciler demo-tunnel-proxy
.\scripts\demo\test-integrated-ike-host.ps1
.\scripts\demo\configure-local-strongswan-firewall.ps1 -LanAddress 192.168.0.9 -LanCidr 192.168.0.0/24
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile local-db up -d database
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile local-db run --rm migrate
.\scripts\demo\bootstrap-demo-integrated-gateway.ps1 -EnvFile .env.demo
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile local-db --profile integrated-ike up -d database api-a api-b web demo-app demo-gateway demo-tunnel-proxy strongswan-gateway firewall-reconciler gateway-agent
```

Use the actual commissioned LAN address in the first command. The stored token
file contains the raw token expected by the agent, never a JSON wrapper. It is
copied into a mode `0600` in-memory credential directory before use. The
bootstrap refuses to overwrite a commissioned token; revoke the prior token
through the audited administrator API before issuing a replacement.

The XFRM preflight is a hard gate. Some Docker Desktop kernels do not expose
`CONFIG_XFRM_INTERFACE` and return `Error: Unknown device type` even with
`NET_ADMIN`. On such a host, run the integrated profile in a Linux VM/host with
XFRM-interface support. The Stage-1 browser/mTLS demo remains independent.

## Readiness and failure checks

```powershell
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike ps
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike exec strongswan-gateway nft list table inet st_demo_gateway
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike exec strongswan-gateway ip -d link show stxfrm0
```

Do not publish `10.80.0.10:9443` or `10.81.0.10:8444` on the host. A direct
LAN connection to either address must fail. Stopping the gateway agent,
removing its broker credential, removing the firewall acknowledgement key, or
letting policy expire leaves the reconciler-owned forward chain at deny-all.

TCP `9445` is the device-certificate-authenticated admission endpoint used by
the Windows client. UDP `500` and `4500` remain the only IKE transport ports.
