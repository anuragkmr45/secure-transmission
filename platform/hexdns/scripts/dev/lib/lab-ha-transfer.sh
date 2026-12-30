#!/usr/bin/env bash

LAB_HA_TSIG_KEY_NAME="${LAB_HA_TSIG_KEY_NAME:-hexdns-lab-transfer}"
LAB_HA_TSIG_ALGORITHM="${LAB_HA_TSIG_ALGORITHM:-hmac-sha256}"
LAB_HA_ZONE="${LAB_HA_ZONE:-corp.internal.}"
LAB_HA_PRIMARY_API="${LAB_HA_PRIMARY_API:-http://127.0.0.1:1181}"
LAB_HA_POWERDNS_API_KEY="${HEXDNS_LAB_POWERDNS_API_KEY:-lab-api-key}"

lab_ha_fail() { printf '%s: ERROR: %s\n' "${LAB_HA_CALLER:-lab-ha-transfer}" "$*" >&2; exit 1; }
lab_ha_info() { printf '%s: %s\n' "${LAB_HA_CALLER:-lab-ha-transfer}" "$*"; }
lab_ha_compose() { docker compose -f "${COMPOSE_FILE:-deploy/lab/docker-compose.yml}" "$@"; }

lab_ha_require_tool() {
  command -v "$1" >/dev/null 2>&1 || lab_ha_fail "required tool '$1' is missing"
}

lab_ha_work_dir() {
  local dir="${LAB_HA_WORK_DIR:-.hexdns-lab/ha-transfer}"
  mkdir -p "$dir"
  chmod 700 "$dir" 2>/dev/null || true
  printf '%s\n' "$dir"
}

lab_ha_tsig_secret_file() {
  printf '%s/tsig-secret' "$(lab_ha_work_dir)"
}

lab_ha_tsig_secret() {
  local file
  file="$(lab_ha_tsig_secret_file)"
  if [ ! -s "$file" ]; then
    python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())' > "$file"
    chmod 600 "$file" 2>/dev/null || true
  fi
  tr -d '\n' < "$file"
}

lab_ha_sql_quote() {
  python3 -c 'import sys; print(sys.argv[1].replace("'"'"'", "'"'"''"'"'"))' "$1"
}

lab_ha_psql() {
  local service="$1" db="$2" sql="$3"
  lab_ha_compose exec -T "$service" psql -U pdns -d "$db" -v ON_ERROR_STOP=1 -q -c "$sql" >/dev/null
}

lab_ha_api() {
  local method="$1" url="$2" data="${3:-}" header_file body_file status
  header_file="$(mktemp "$(lab_ha_work_dir)/api-header.XXXXXX")"
  chmod 600 "$header_file" 2>/dev/null || true
  printf 'X-API-Key: %s\n' "$LAB_HA_POWERDNS_API_KEY" >"$header_file"
  if [ -n "$data" ]; then
    body_file="$(mktemp "$(lab_ha_work_dir)/api-body.XXXXXX")"
    chmod 600 "$body_file" 2>/dev/null || true
    printf '%s' "$data" >"$body_file"
    if curl -fsS -X "$method" --header "@$header_file" -H "Content-Type: application/json" "$url" --data-binary "@$body_file" >/dev/null; then
      status=0
    else
      status=$?
    fi
    rm -f "$body_file" "$header_file"
  else
    if curl -fsS -X "$method" --header "@$header_file" "$url" >/dev/null; then
      status=0
    else
      status=$?
    fi
    rm -f "$header_file"
  fi
  return "$status"
}

lab_ha_wait_for_api() {
  local url="$1" i header_file
  header_file="$(mktemp "$(lab_ha_work_dir)/api-header.XXXXXX")"
  chmod 600 "$header_file" 2>/dev/null || true
  printf 'X-API-Key: %s\n' "$LAB_HA_POWERDNS_API_KEY" >"$header_file"
  for i in $(seq 1 60); do
    if curl -fsS --header "@$header_file" "$url/api/v1/servers/localhost" >/dev/null 2>&1; then
      rm -f "$header_file"
      return 0
    fi
    sleep 1
  done
  rm -f "$header_file"
  lab_ha_fail "PowerDNS API did not become ready at $url"
}

lab_ha_wait_for_secondary_control() {
  local service i ready
  for service in pdns-auth-ha-secondary pdns-auth-ha-secondary-2; do
    ready=false
    for i in $(seq 1 60); do
      if lab_ha_compose exec -T "$service" pdns_control version >/dev/null 2>&1; then
        ready=true
        break
      fi
      sleep 1
    done
    if [ "$ready" != "true" ]; then
      lab_ha_fail "PowerDNS secondary control socket did not become ready for $service"
    fi
  done
}

lab_ha_configure_secondary_tsig() {
  local db_service="$1" db_name="$2" zone_sql="$3" key_sql="$4" alg_sql="$5" secret_sql="$6"
  lab_ha_psql "$db_service" "$db_name" "
    INSERT INTO tsigkeys (name, algorithm, secret)
    VALUES ('$key_sql', '$alg_sql', '$secret_sql')
    ON CONFLICT (name, algorithm) DO UPDATE SET secret = EXCLUDED.secret;
    UPDATE domains SET type = 'SLAVE', master = '172.28.53.50' WHERE name = '$zone_sql';
    DELETE FROM domainmetadata
    WHERE domain_id IN (SELECT id FROM domains WHERE name = '$zone_sql')
      AND kind IN ('AXFR-MASTER-TSIG', 'IXFR');
    INSERT INTO domainmetadata (domain_id, kind, content)
    SELECT id, 'AXFR-MASTER-TSIG', '$key_sql' FROM domains WHERE name = '$zone_sql'
    ON CONFLICT DO NOTHING;
    INSERT INTO domainmetadata (domain_id, kind, content)
    SELECT id, 'IXFR', '1' FROM domains WHERE name = '$zone_sql'
    ON CONFLICT DO NOTHING;"
}

lab_ha_rediscover_secondaries() {
  lab_ha_compose exec -T pdns-auth-ha-secondary pdns_control rediscover >/dev/null
  lab_ha_compose exec -T pdns-auth-ha-secondary-2 pdns_control rediscover >/dev/null
}

lab_ha_configure_tsig() {
  local secret secret_sql key_sql alg_sql zone_sql
  secret="$(lab_ha_tsig_secret)"
  secret_sql="$(lab_ha_sql_quote "$secret")"
  key_sql="$(lab_ha_sql_quote "$LAB_HA_TSIG_KEY_NAME")"
  alg_sql="$(lab_ha_sql_quote "$LAB_HA_TSIG_ALGORITHM")"
  zone_sql="$(lab_ha_sql_quote "${LAB_HA_ZONE%.}")"

  lab_ha_psql pdns-ha-primary-db pdns_primary "
    INSERT INTO tsigkeys (name, algorithm, secret)
    VALUES ('$key_sql', '$alg_sql', '$secret_sql')
    ON CONFLICT (name, algorithm) DO UPDATE SET secret = EXCLUDED.secret;
    DELETE FROM domainmetadata
    WHERE domain_id IN (SELECT id FROM domains WHERE name = '$zone_sql')
      AND kind IN ('TSIG-ALLOW-AXFR', 'ALSO-NOTIFY');
    INSERT INTO domainmetadata (domain_id, kind, content)
    SELECT id, 'TSIG-ALLOW-AXFR', '$key_sql' FROM domains WHERE name = '$zone_sql'
    ON CONFLICT DO NOTHING;
    INSERT INTO domainmetadata (domain_id, kind, content)
    SELECT id, 'ALSO-NOTIFY', '172.28.53.51' FROM domains WHERE name = '$zone_sql'
    ON CONFLICT DO NOTHING;"
  lab_ha_psql pdns-ha-primary-db pdns_primary "
    INSERT INTO domainmetadata (domain_id, kind, content)
    SELECT id, 'ALSO-NOTIFY', '172.28.53.56' FROM domains WHERE name = '$zone_sql'
    ON CONFLICT DO NOTHING;"

  lab_ha_configure_secondary_tsig pdns-ha-secondary-db pdns_secondary "$zone_sql" "$key_sql" "$alg_sql" "$secret_sql"
  lab_ha_configure_secondary_tsig pdns-ha-secondary-2-db pdns_secondary "$zone_sql" "$key_sql" "$alg_sql" "$secret_sql"
}

lab_ha_trigger_transfer() {
  lab_ha_compose exec -T pdns-auth-ha-secondary pdns_control retrieve "$LAB_HA_ZONE" >/dev/null
  lab_ha_compose exec -T pdns-auth-ha-secondary-2 pdns_control retrieve "$LAB_HA_ZONE" >/dev/null
}

lab_ha_notify_primary() {
  lab_ha_api PUT "$LAB_HA_PRIMARY_API/api/v1/servers/localhost/zones/${LAB_HA_ZONE}/notify" || true
}

lab_ha_wait_for_secondary_record() {
  local name="$1" type="$2" expected="$3" i out
  for port in 1255 1355; do
    for i in $(seq 1 60); do
      out="$(dig @127.0.0.1 -p "$port" "$name" "$type" +time=2 +tries=1 +short || true)"
      if printf '%s\n' "$out" | grep -Fxq "$expected"; then
        printf '%s\n' "$out"
        break
      fi
      sleep 1
    done
    if ! printf '%s\n' "$out" | grep -Fxq "$expected"; then
      printf '%s\n' "$out" >&2
      lab_ha_fail "secondary on port $port did not receive $name $type $expected through AXFR"
    fi
  done
}

lab_ha_soa_serial() {
  local port="$1" out
  out="$(dig @127.0.0.1 -p "$port" "$LAB_HA_ZONE" SOA +time=2 +tries=1 +short)"
  [ -n "$out" ] || return 1
  printf '%s\n' "$out" | awk '{print $3}'
}

lab_ha_prepare_transfer() {
  lab_ha_require_tool docker
  lab_ha_require_tool curl
  lab_ha_require_tool dig
  lab_ha_require_tool python3
  lab_ha_info "starting HA authoritative services with isolated primary and secondary databases"
  lab_ha_compose --profile ha up -d pdns-ha-primary-db pdns-ha-secondary-db pdns-ha-secondary-2-db pdns-auth-ha-primary pdns-auth-ha-secondary pdns-auth-ha-secondary-2 >/dev/null
  lab_ha_wait_for_api "$LAB_HA_PRIMARY_API"
  lab_ha_wait_for_secondary_control
  lab_ha_configure_tsig
  lab_ha_rediscover_secondaries
  lab_ha_trigger_transfer
  lab_ha_wait_for_secondary_record repo.corp.internal. A 10.20.4.11 >/dev/null
}
