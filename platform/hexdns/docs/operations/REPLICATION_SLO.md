# Replication SLO

Slice 16 adds replication SLO fields to Manager replication checks.

## Defaults

- Warning threshold: `HEXDNS_REPLICATION_LAG_WARNING_SECONDS=300`
- Critical threshold: `HEXDNS_REPLICATION_LAG_CRITICAL_SECONDS=900`
- SLO evaluation: `HEXDNS_REPLICATION_SLO_ENABLED=true`
- History retention target: `HEXDNS_REPLICATION_CHECK_HISTORY_RETENTION_DAYS=30`

## Status Values

- `healthy`: source and target SOA serials match.
- `warning`: replication lag exceeds warning threshold or the checker classified a lagging state.
- `critical`: lag exceeds critical threshold.
- `failed`: a source/target check failed.
- `unknown`: insufficient information.

## APIs

- `GET /api/v1/topology/replication/slo`
- `GET /api/v1/topology/replication/history`
- `GET /api/v1/zones/{id}/replication-history`
- `POST /api/v1/topology/replication/check`

The checker compares SOA serials and stores historical results. It does not log TSIG secrets.

Slice 17 deployment validation requires replication SLOs for production inventories and includes replication baseline verification as a rollout wave before node promotion.
