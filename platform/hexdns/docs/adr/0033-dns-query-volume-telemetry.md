# ADR 0033: DNS Query Volume Telemetry

Date: 2026-08-09

Status: Accepted for Option A operational counters. Detailed dnstap analytics and Thanos remain approval-gated.

## Context

HexDNS serves the basic path `client -> dnsdist -> Unbound -> PowerDNS`, but the Manager and API-mode console previously had no DNS time-series source. Mock overview values were not runtime evidence. Counting every DNS layer would double-count one client request, and retaining QNAME or client-address data would create a materially different privacy and storage system.

## Decision

The canonical user-facing metric is **DNS Queries Received**. It counts messages accepted past the ACL of the recursive client-facing dnsdist listener. ACL rejects, dynamic blocks, rule outcomes, resolver workload, authoritative workload, and response outcomes remain separate metrics. Recursive and authoritative planes are never summed.

Each site runs Prometheus at a 15-second scrape interval with 30-day local retention. dnsdist and PowerDNS expose native counters; the first-party `services/unbound-exporter` reads cumulative `stats_noreset` through a shared Unix control socket. Recording rules under `deploy/observability/prometheus` normalize native names into the stable `hexdns_dns_*` contract.

The Manager is the only browser query boundary. It exposes bounded `ops:read` endpoints under `/api/v1/ops/dns`, constructs only fixed PromQL templates, limits a series to 1,441 points and a response to 30,000 points/1 MiB, caps concurrency at 10, applies a 30 requests/minute token rate with burst 10 per principal, caches for 15 seconds, and uses a five-second provider timeout. The feature defaults off through `HEXDNS_DNS_TELEMETRY_ENABLED=false`.

Responses distinguish `GOOD`, `PARTIAL`, `STALE`, and `UNAVAILABLE`. Missing data is never converted to a measured zero. Range totals are named `estimatedTotal` because Prometheus `increase()` handles resets and extrapolates to range boundaries.

## Security And Privacy

Operational labels are allowlisted. QNAME, client IP/port, user/device identity, request ID, and arbitrary record names are prohibited. Prometheus and Grafana are not public application endpoints. In the four-VM layout, VM1 queries local Prometheus over mTLS; Prometheus scrapes VM3 only on management-restricted ports.

## Deferred Decisions

- dnstap collection, raw-event WAL, zone/QTYPE aggregates, and a telemetry PostgreSQL database require Product, Security/Privacy, and performance approval.
- ClickHouse is not selected. It is reconsidered only after representative tests cross the documented row, retention, active-combination, or query-latency thresholds.
- Thanos requires a multi-site history requirement, object-store custody decision, and air-gap qualification.

Option A has no database migration. Rollback disables Manager/UI telemetry first, then stops the optional observability services while retaining Prometheus volumes. DNS serving never depends synchronously on telemetry.
