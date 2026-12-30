#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-deploy/lab/docker-compose.yml}"
PROMETHEUS_URL="${PROMETHEUS_URL:-http://127.0.0.1:19090}"
DNS_HOST="${DNS_HOST:-127.0.0.1}"
DNS_PORT="${DNS_PORT:-5302}"
QUERY_COUNT="${QUERY_COUNT:-100}"

for tool in docker curl jq dig; do
  command -v "$tool" >/dev/null 2>&1 || { printf 'dns-query-volume-smoke: missing %s\n' "$tool" >&2; exit 1; }
done
case "$QUERY_COUNT" in ''|*[!0-9]*) printf 'dns-query-volume-smoke: QUERY_COUNT must be a positive integer\n' >&2; exit 1;; esac
[ "$QUERY_COUNT" -gt 0 ] || { printf 'dns-query-volume-smoke: QUERY_COUNT must be positive\n' >&2; exit 1; }

query_value() {
  curl -fsSG --data-urlencode "query=$1" "$PROMETHEUS_URL/api/v1/query" | jq -er '.data.result[0].value[1]'
}

docker compose -f "$COMPOSE_FILE" --profile observability ps --status running --services | grep -qx prometheus
for job in hexdns-dnsdist hexdns-powerdns hexdns-unbound; do
  health=$(curl -fsS "$PROMETHEUS_URL/api/v1/targets" | jq -r --arg job "$job" '.data.activeTargets[] | select(.labels.job == $job) | .health')
  [ "$health" = up ] || { printf 'dns-query-volume-smoke: target %s is %s\n' "$job" "${health:-missing}" >&2; exit 1; }
done

before=$(query_value dnsdist_queries)
for index in $(seq 1 "$QUERY_COUNT"); do
  dig +tries=1 +time=1 +short "@$DNS_HOST" -p "$DNS_PORT" "qv-${index}.corp.internal" A >/dev/null
done

for _ in $(seq 1 8); do
  sleep 5
  after=$(query_value dnsdist_queries)
  delta=$(( ${after%.*} - ${before%.*} ))
  [ "$delta" -ge "$QUERY_COUNT" ] && break
done
[ "$delta" -eq "$QUERY_COUNT" ] || { printf 'dns-query-volume-smoke: raw counter delta=%s want=%s\n' "$delta" "$QUERY_COUNT" >&2; exit 1; }

for _ in $(seq 1 8); do
  normalized=$(query_value hexdns_dns_query_messages_received_total 2>/dev/null || true)
  [ "${normalized%.*}" = "${after%.*}" ] && break
  sleep 5
done
[ "${normalized%.*}" = "${after%.*}" ] || { printf 'dns-query-volume-smoke: normalized=%s raw=%s\n' "${normalized:-missing}" "$after" >&2; exit 1; }

printf 'dns-query-volume-smoke: PASS raw_delta=%s normalized_total=%s\n' "$delta" "$normalized"
