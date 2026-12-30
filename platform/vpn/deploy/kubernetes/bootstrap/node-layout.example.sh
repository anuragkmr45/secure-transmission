#!/usr/bin/env bash
set -euo pipefail

# Replace names with the commissioned inventory. This layout deliberately uses
# three failure domains. Control-plane nodes are not application workers.
kubectl label node CHANGE_ME_CP_1 topology.kubernetes.io/zone=zone-a --overwrite
kubectl label node CHANGE_ME_CP_2 topology.kubernetes.io/zone=zone-b --overwrite
kubectl label node CHANGE_ME_CP_3 topology.kubernetes.io/zone=zone-c --overwrite

# At least three workers for the API/web/admin/DNS control workloads.
kubectl label node CHANGE_ME_CONTROL_WORKER_1 secure-transmission.io/node-role=control-workload topology.kubernetes.io/zone=zone-a --overwrite
kubectl label node CHANGE_ME_CONTROL_WORKER_2 secure-transmission.io/node-role=control-workload topology.kubernetes.io/zone=zone-b --overwrite
kubectl label node CHANGE_ME_CONTROL_WORKER_3 secure-transmission.io/node-role=control-workload topology.kubernetes.io/zone=zone-c --overwrite
kubectl taint node CHANGE_ME_CONTROL_WORKER_1 secure-transmission.io/control-workload=true:NoSchedule --overwrite
kubectl taint node CHANGE_ME_CONTROL_WORKER_2 secure-transmission.io/control-workload=true:NoSchedule --overwrite
kubectl taint node CHANGE_ME_CONTROL_WORKER_3 secure-transmission.io/control-workload=true:NoSchedule --overwrite

# Four dedicated gateway/firewall workers provide 300 sessions after one
# 100-session node is lost. Never co-locate ordinary workloads on these nodes.
kubectl label node CHANGE_ME_GATEWAY_1 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a --overwrite
kubectl label node CHANGE_ME_GATEWAY_2 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-b --overwrite
kubectl label node CHANGE_ME_GATEWAY_3 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-c --overwrite
kubectl label node CHANGE_ME_GATEWAY_4 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a --overwrite
kubectl taint node CHANGE_ME_GATEWAY_1 secure-transmission.io/gateway-firewall=true:NoSchedule --overwrite
kubectl taint node CHANGE_ME_GATEWAY_2 secure-transmission.io/gateway-firewall=true:NoSchedule --overwrite
kubectl taint node CHANGE_ME_GATEWAY_3 secure-transmission.io/gateway-firewall=true:NoSchedule --overwrite
kubectl taint node CHANGE_ME_GATEWAY_4 secure-transmission.io/gateway-firewall=true:NoSchedule --overwrite
