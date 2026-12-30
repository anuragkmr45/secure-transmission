#!/usr/bin/env bash
set -euo pipefail

kubectl_bin="${KUBECTL_BIN:-kubectl}"
command -v "${kubectl_bin}" >/dev/null 2>&1 || {
  echo "kubectl must already be installed" >&2
  exit 69
}

server_minor="$("${kubectl_bin}" version -o jsonpath='{.serverVersion.major}.{.serverVersion.minor}')"
case "${server_minor}" in
  1.36|1.36+) ;;
  *) echo "validated Kubernetes server v1.36.x required, found ${server_minor}" >&2; exit 65 ;;
esac

count_nodes() {
  local selector="$1"
  "${kubectl_bin}" get nodes -l "${selector}" -o name | sed '/^$/d' | wc -l | tr -d ' '
}

control_planes="$(count_nodes 'node-role.kubernetes.io/control-plane')"
control_workers="$(count_nodes 'secure-transmission.io/node-role=control-workload')"
gateway_workers="$(count_nodes 'secure-transmission.io/node-role=gateway-firewall')"
test "${control_planes}" -ge 3 || { echo "need at least 3 control-plane nodes" >&2; exit 65; }
test "${control_workers}" -ge 3 || { echo "need at least 3 control-workload workers" >&2; exit 65; }
test "${gateway_workers}" -ge 4 || { echo "need at least 4 gateway/firewall workers" >&2; exit 65; }

assert_three_zones() {
  local selector="$1"
  local label="$2"
  local zones
  zones="$("${kubectl_bin}" get nodes -l "${selector}" \
    -o jsonpath='{range .items[*]}{.metadata.labels.topology\.kubernetes\.io/zone}{"\n"}{end}' \
    | sed '/^$/d' | sort -u | wc -l | tr -d ' ')"
  test "${zones}" -ge 3 || {
    echo "${label} must span at least 3 topology.kubernetes.io/zone values" >&2
    exit 65
  }
}
assert_three_zones 'node-role.kubernetes.io/control-plane' control-plane
assert_three_zones 'secure-transmission.io/node-role=control-workload' control-workload
assert_three_zones 'secure-transmission.io/node-role=gateway-firewall' gateway/firewall

assert_remaining_after_largest_zone_loss() {
  local selector="$1"
  local label="$2"
  local minimum_remaining="$3"
  local total
  local largest_zone_count
  local remaining
  total="$(count_nodes "${selector}")"
  largest_zone_count="$("${kubectl_bin}" get nodes -l "${selector}" \
    -o jsonpath='{range .items[*]}{.metadata.labels.topology\.kubernetes\.io/zone}{"\n"}{end}' \
    | sed '/^$/d' \
    | sort \
    | uniq -c \
    | awk 'max < $1 {max = $1} END {print max + 0}')"
  remaining="$((total - largest_zone_count))"
  test "${remaining}" -ge "${minimum_remaining}" || {
    echo "${label} has only ${remaining} nodes after the largest single-zone loss; need at least ${minimum_remaining}" >&2
    exit 65
  }
}
assert_remaining_after_largest_zone_loss 'secure-transmission.io/node-role=gateway-firewall' gateway/firewall 2

assert_taint() {
  local selector="$1"
  local taint_key="$2"
  local node
  while IFS= read -r node; do
    test -n "${node}" || continue
    taints="$("${kubectl_bin}" get "${node}" \
      -o jsonpath='{range .spec.taints[*]}{.key}={.value}:{.effect}{"\n"}{end}')"
    printf '%s\n' "${taints}" | grep -Fx "${taint_key}=true:NoSchedule" >/dev/null || {
      echo "${node} lacks required ${taint_key}=true:NoSchedule taint" >&2
      exit 65
    }
  done < <("${kubectl_bin}" get nodes -l "${selector}" -o name)
}
assert_taint 'secure-transmission.io/node-role=control-workload' 'secure-transmission.io/control-workload'
assert_taint 'secure-transmission.io/node-role=gateway-firewall' 'secure-transmission.io/gateway-firewall'

overlap="$("${kubectl_bin}" get nodes \
  -l 'node-role.kubernetes.io/control-plane,secure-transmission.io/node-role' \
  -o name)"
test -z "${overlap}" || { echo "control-plane and workload roles overlap: ${overlap}" >&2; exit 65; }

control_gateway_overlap="$("${kubectl_bin}" get nodes \
  -l 'secure-transmission.io/node-role=control-workload,secure-transmission.io/gateway-firewall' \
  -o name)"
test -z "${control_gateway_overlap}" || { echo "control-workload and gateway/firewall roles overlap: ${control_gateway_overlap}" >&2; exit 65; }

not_ready="$("${kubectl_bin}" get nodes \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{range .status.conditions[?(@.type=="Ready")]}{.status}{end}{"\n"}{end}' \
  | awk '$2 != "True" {print $1}')"
test -z "${not_ready}" || { echo "nodes not Ready: ${not_ready}" >&2; exit 65; }

for namespace in secure-transmission-control secure-transmission-dataplane; do
  "${kubectl_bin}" get namespace "${namespace}" >/dev/null
  "${kubectl_bin}" get networkpolicy default-deny -n "${namespace}" >/dev/null
done
test "$("${kubectl_bin}" get namespace secure-transmission-control \
  -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" = restricted
test "$("${kubectl_bin}" get namespace secure-transmission-dataplane \
  -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" = privileged

echo "cluster layout has 3 control planes, 3 control workers, 4 gateway workers, three failure domains, gateway capacity after largest zone loss, Ready nodes, and isolated default-deny namespaces"
