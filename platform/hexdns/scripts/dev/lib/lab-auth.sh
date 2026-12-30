#!/usr/bin/env bash

curl_json_bearer() {
  local bearer="$1"
  shift
  printf 'Authorization: Bearer %s\n' "$bearer" \
    | curl -fsS -H 'Content-Type: application/json' --header @- "$@"
}

lab_auth_json() {
  local kind="$1"
  local display_name="${2:-Lab Admin}"
  {
    printf '%s\0' "$LAB_ADMIN_USERNAME"
    printf '%s\0' "$LAB_ADMIN_PASSWORD"
  } | python3 -c '
import json
import sys

parts = sys.stdin.buffer.read().split(b"\0")
if len(parts) < 3:
    raise SystemExit("missing auth payload input")
username = parts[0].decode("utf-8")
password = parts[1].decode("utf-8")
kind = sys.argv[1]
display_name = sys.argv[2]
if kind == "bootstrap":
    payload = {"username": username, "password": password, "displayName": display_name}
elif kind == "login":
    payload = {"username": username, "password": password}
else:
    raise SystemExit("unknown auth payload kind")
json.dump(payload, sys.stdout, separators=(",", ":"))
' "$kind" "$display_name"
}
