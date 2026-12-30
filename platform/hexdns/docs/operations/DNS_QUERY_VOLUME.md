# DNS Query Volume Operations

## Scope

This runbook operates the Option A counter pipeline implemented by ADR-0033. It provides current and historical DNS Queries Received, response-code rates, resolver cache ratio, quality state, alerts, and the `/overview` experience. It does not enable QNAME/client analytics, dnstap, Thanos, or ClickHouse.

## Metric Semantics

| Metric | Meaning |
| --- | --- |
| `hexdns_dns_query_messages_received_total` | Queries accepted by client-facing recursive dnsdist after ACL processing. Retries and A/AAAA are separate messages. |
| `hexdns_dns_acl_rejected_total` | Rejected before accepted-volume accounting. |
| `hexdns_dns_responses_total{rcode}` | dnsdist frontend responses by bounded response code. |
| `hexdns_dns_resolver_queries_total` | Unbound resolver workload from cumulative `stats_noreset`. |
| `hexdns_dns_cache_hits_total` | Unbound cache hits; the cache ratio divides its rate by resolver query rate. |
| `hexdns_dns_authoritative_queries_total` | PowerDNS UDP plus TCP questions. Do not add v4/v6 variants. |

Safe labels are environment, site, cluster, node, plane, listener, transport, address family, rcode, and normalized QTYPE. Never add QNAME, client address/port, arbitrary zone/record name, user/device identity, or request ID.

## Lab Start And Verification

```bash
docker compose -f deploy/lab/docker-compose.yml --profile observability up -d --build
docker compose -f deploy/lab/docker-compose.yml --profile observability ps
make dns-query-volume-smoke
```

Prometheus binds to `127.0.0.1:19090`; Grafana binds to `127.0.0.1:13000`. The lab Grafana credential is disposable lab-only configuration.

To exercise the Manager API and console path:

```bash
HEXDNS_DNS_TELEMETRY_ENABLED=true \
  docker compose -f deploy/lab/docker-compose.yml \
  --profile manager --profile observability up -d manager-api prometheus
```

The API routes are:

- `GET /api/v1/ops/dns/query-volume`
- `GET /api/v1/ops/dns/response-codes`
- `GET /api/v1/ops/dns/cache`
- `GET /api/v1/ops/dns/data-quality`

They accept RFC3339 `from`/`to`, an allowlisted `step`, and bounded `environmentId`, `siteId`, `nodeId`, and `plane=recursive|authoritative` filters.

## Four-VM Production Enablement

1. Mirror the pinned images in `scripts/airgap/image-list.txt`. Build and sign the first-party exporter from `services/unbound-exporter`, then set `HEXDNS_UNBOUND_EXPORTER_IMAGE` to the approved internal image.
2. On VM3, edit `deploy/onprem/observability/prometheus-targets.json` on VM1 to match the real VM3 management address and approved environment/site/node labels.
3. Permit VM1 to VM3 TCP `8083` (dnsdist metrics), `8081` (PowerDNS API/metrics), and `9167` (Unbound exporter). Deny those ports from client and application networks.
4. Generate a random dnsdist web password and API key through the approved secret process. Store the plaintext web password only as root-owned `0600` `/etc/hexdns/dnsdist-secrets/web-password` on VM1 for Prometheus. Use the pinned dnsdist `hashPassword()` command offline and store only its full scrypt outputs as root-owned `web-password.scrypt` and `api-key.scrypt` files on VM3. Do not put plaintext or hashes in Compose or `.env`; retain any plaintext API credential only in its separately approved client secret store.
5. Provision `/etc/hexdns/prometheus-tls/{server.crt,server.key,client-ca.crt}` on VM1. Its certificate must contain `prometheus.hexdns.internal` or the configured server name.
6. Provision `/etc/hexdns/telemetry-client-tls/{ca.crt,client.crt,client.key}` for Manager and Grafana. Files and directories remain root-owned and are delivered through the HexShield/site trust process.
7. Provision a root-owned Grafana admin-password file and set all image references in the per-VM `.env` files.
8. Start VM3 DNS and its exporter:

```bash
docker compose --env-file deploy/onprem/.env \
  -f deploy/onprem/docker-compose.vm3-dns-data-plane.yml \
  --profile observability up -d
```

9. Start VM1 observability dark, with Manager telemetry still disabled:

```bash
docker compose --env-file deploy/onprem/.env \
  -f deploy/onprem/docker-compose.vm1-management.yml \
  --profile observability up -d prometheus alertmanager grafana
```

10. Confirm all three VM3 targets are `up`, run a controlled query count, restart dnsdist once, and verify no negative rate and an observable reset. Confirm DNS answers continue while Prometheus is stopped.
11. Set `HEXDNS_DNS_TELEMETRY_ENABLED=true`, restart only Manager, complete administrator UAT on `/overview`, then expand access to remaining `ops:read` roles.

## Capacity

Counter cardinality is bounded and independent of QPS. At 250 series/node plus 100 site series, a 15-second interval, 30 days, and a conservative 3 bytes/sample, three nodes require about 0.41 GiB of TSDB data. Provision at least `max(10 GiB, 3 x calculated TSDB size)`. Move observability off VM1 if it exceeds 2 vCPU, 8 GiB RAM, 50 GiB disk, or 50 DNS nodes/site.

## Quality And Failure Behavior

- `GOOD`: valid, fresh samples cover the authorized scope.
- `PARTIAL`: target coverage, resets, gaps, or future analytics loss make totals incomplete.
- `STALE`: last valid data is retained with its timestamp.
- `UNAVAILABLE`: no source is available; the UI shows no numeric KPI or zero graph.
- A measured zero is shown only when valid samples cover the selected range.

Prometheus, exporter, Grafana, and Manager failures must not block dnsdist, Unbound, or PowerDNS. Alert thresholds in `dns-query-volume.rules.yml` are candidates until production performance/UAT approval.

## Rollback

```bash
# VM1: hide API/UI telemetry first.
HEXDNS_DNS_TELEMETRY_ENABLED=false docker compose --env-file deploy/onprem/.env \
  -f deploy/onprem/docker-compose.vm1-management.yml up -d manager-api

# Stop optional services without deleting volumes.
docker compose --env-file deploy/onprem/.env \
  -f deploy/onprem/docker-compose.vm1-management.yml \
  --profile observability stop grafana alertmanager prometheus
docker compose --env-file deploy/onprem/.env \
  -f deploy/onprem/docker-compose.vm3-dns-data-plane.yml \
  --profile observability stop unbound-exporter
```

Do not delete Prometheus volumes during incident rollback. DNS configuration remains valid without every telemetry service.
