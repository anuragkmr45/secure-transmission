# Local packaging validation evidence

Run on 2026-07-23 from the repository root.

## Verified tools

- Helm `v4.2.3`, commit
  `43e8b7feece8beb0fcba47059ec9b522fd929a64`, Kubernetes client `v1.36`.
- Helm Windows archive SHA-256:
  `5ca7de684c92d48b93d5c34a029fdda57b38e1eac04bc8541bdf1eb249388679`,
  matching the official v4.2.3 release.
- kubeadm `v1.36.3` Linux amd64 SHA-256:
  `bba1733c701bf70ec74ba1cc3fd5745404c1134a8a4b0a5f8560cc9832023421`,
  matching `dl.k8s.io`.
- kubeconform `v0.7.0` Windows amd64 SHA-256:
  `9cb75551d81c909c2241ab383ced2be68363b5bfb15fd989badcc5a63bea5d7e`,
  matching its release `CHECKSUMS`.
- The current `yannh/kubernetes-json-schema` master observed for the schema
  validation was commit
  `987aa4ee419358d6ae108f54f6c42f4e90f22b70`.

## Results

1. Strict Helm lint:

   ```text
   1 chart(s) linted, 0 chart(s) failed
   ```

   Command used Helm v4.2.3, `--strict`, `--kube-version 1.36.3`, the chart JSON
   schema, and `validation/ci-values.yaml`.

2. Helm rendering and strict Kubernetes JSON-schema validation:

   ```text
   Summary: 23 resources found in 10 files -
   Valid: 23, Invalid: 0, Errors: 0, Skipped: 0
   ```

   This render deliberately enabled both acceptance-only data-plane
   DaemonSets so their privileged fields and hostPath definitions were included
   in validation. The upstream schema registry had not published a versioned
   `v1.36.3` directory, so its pinned current `master-standalone-strict` schemas
   were used. Helm's Kubernetes capability remained `1.36.3`.

3. kubeadm native validation:

   ```text
   validating:/config/init.yaml
   ok
   validating:/config/join-cp.yaml
   ok
   validating:/config/join-worker.yaml
   ok
   ```

   The three templates were populated with syntactically valid non-secret test
   values and passed the checksum-verified kubeadm v1.36.3
   `config validate` command inside an isolated Linux container.

4. Static kubeadm HA bootstrap guard:

   ```powershell
   node .\scripts\assurance\run-kubeadm-ha-bootstrap-guard.mjs
   ```

   Current local rerun result:

   ```json
   {"kind":"secure-transmission.kubeadm-ha-bootstrap-guard-result.v1","result":"pass","check_count":29,"control_planes":3,"control_workers":3,"gateway_workers":4}
   ```

   The guard checks the kubeadm templates, example node layout, and
   `validate-cluster.sh` for an external API load-balancer endpoint, stacked
   local etcd, hardened API/kubelet settings, separated control-plane and
   worker joins, 3/3/4 node layout across three zones, required taints, and
   live-cluster validation requirements. It is static local evidence and does
   not replace native kubeadm validation or commissioned cluster failover.

5. On-prem dependency commissioning guard:

   ```powershell
   node .\scripts\assurance\run-onprem-dependencies-commissioning-guard.mjs
   ```

   Current local rerun result:

   ```json
   {"kind":"secure-transmission.onprem-dependencies-commissioning-guard-result.v1","result":"pass","check_count":21,"site_prerequisites":8,"postgres_ha_evidence_requirements":7,"ca_revocation_evidence_requirements":7,"idp_mfa_evidence_requirements":7,"dns_ntp_evidence_requirements":7,"offline_registry_evidence_requirements":6,"monitoring_audit_evidence_requirements":6,"network_no_bypass_evidence_requirements":7}
   ```

   The guard checks
   `deploy/kubernetes/commissioning/onprem-dependencies-commissioning.example.json`,
   the chart values/schema/helpers, Kubernetes runbook, root README,
   end-to-end guide, acceptance guide, and operations guide for the eight
   `sitePrerequisites` and retained evidence requirements covering external
   API load balancer readiness, CNI NetworkPolicy enforcement, HA PostgreSQL,
   CA/revocation, IdP/MFA, DNS/NTP, offline registry, monitoring/audit, and
   protected-network no-bypass routing. Use `--contract
   onprem-dependencies-commissioning.site.json --require-no-sentinels` for a
   completed site copy. It is static evidence and does not replace live
   failover, restore, CNI, load-balancer, packet, or physical no-bypass
   evidence.

6. External access/load-balancer/no-bypass contract guard:

   ```powershell
   node .\scripts\assurance\run-external-access-contract-guard.mjs
   ```

   Current local rerun result:

   ```json
   {"kind":"secure-transmission.external-access-contract-guard-result.v1","result":"pass","check_count":57,"api_control_plane_backends":3,"gateway_endpoints":4,"gateway_zones":3,"allowed_source_cidrs":1,"site_values_admin_source_cidrs":0,"denied_direct_network_classes":7,"direct_denial_matrix_entries":14,"portal_broker_mode":"l4-tcp-tls-passthrough","gateway_advertisement_mode":"per-gateway-endpoints"}
   ```

   The guard checks the source-controlled external access contract, Helm
   gateway Service, chart notes, Kubernetes runbook, and end-to-end guide for
   the three-backend API load balancer, portal/broker L4 TLS pass-through with
   SNI preservation, no TLS termination, canonical completed-site
   portal/broker source CIDRs bound to Kubernetes site values, four per-gateway UDP endpoints, no shared UDP
   VIP, local health withdrawal, and protected application
   VIP/backend no-bypass evidence requirements. Use `--contract
   external-access-commissioning.site.json --site-values site-values.yaml
   --require-no-sentinels` for a completed site copy. It does not replace commissioned load-balancer, BGP,
   router/switch ACL, CNI, packet, failover, or physical no-bypass evidence.

7. VPN HA traffic acceptance guard:

   ```powershell
   node .\scripts\assurance\run-vpn-ha-traffic-acceptance-guard.mjs
   ```

   Current local rerun result:

   ```json
   {"kind":"secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1","result":"pass","check_count":20,"gateway_firewall_workers":4,"failure_domains":3,"required_sessions_before_failure":300,"failed_gateway_workers":1,"required_sessions_after_failure":300,"acceptance_evidence_requirements":13,"retained_evidence_artifacts":15}
   ```

   The guard checks
   `deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json`,
   the end-to-end guide, implementation status, acceptance guide, Kubernetes
   runbook, and firewall operations guide for production-equivalent
   300-session traffic acceptance, one-gateway-loss N+1 proof, reconnect
   storm, timer rekey, policy removal, revocation, throughput, latency,
   packet-loss, resource-headroom, direct no-bypass, monitoring/audit, and
   24-72 hour soak evidence. Use `--contract
   vpn-ha-traffic-acceptance.site.json --require-no-sentinels` for a completed
   site copy. It is static evidence and does not replace live multi-host
   packet-path, strongSwan/IPsec XFRM, failure-injection, physical no-bypass, monitoring, or
   signed acceptance evidence.

8. Linux gateway/firewall target-host commissioning guard:

   ```powershell
   node .\scripts\assurance\run-linux-dataplane-commissioning-guard.mjs
   ```

   Current local rerun result:

   ```json
   {"kind":"secure-transmission.linux-dataplane-commissioning-guard-result.v1","result":"pass","check_count":29,"self_checks":8,"systemd_evidence_requirements":8,"firewall_kernel_evidence_requirements":9,"tunnel_gateway_evidence_requirements":8,"ha_no_bypass_evidence_requirements":9,"package_evidence_requirements":8}
   ```

   The guard checks
   `deploy/kubernetes/commissioning/linux-dataplane-target-commissioning.example.json`,
   the node-resident systemd units, Kubernetes runbook, firewall operations
   guide, and end-to-end guide for Linux gateway/firewall target-host
   commissioning requirements: fail-closed systemd ordering, default-drop
   before VPN accept, nftables/conntrack behavior, strongSwan/IPsec XFRM packet path,
   per-gateway endpoint withdrawal, N+1 HA/no-bypass evidence, package and
   permission evidence, unique ACK-key material, rollback/high-water
   preservation, and monitoring export. Use `--contract
   linux-dataplane-target-commissioning.site.json --require-no-sentinels` for
   a completed site copy. It is static evidence and does not replace live
   kernel, strongSwan/IPsec XFRM, load-balancer/BGP, physical ACL, failover, or soak evidence.

9. Kubernetes data-plane acceptance guard:

   ```powershell
   node .\scripts\assurance\run-kubernetes-dataplane-acceptance-guard.mjs
   ```

   Current local rerun result:

   ```json
   {"kind":"secure-transmission.kubernetes-dataplane-acceptance-guard-result.v1","result":"pass","check_count":21,"daemonsets":2,"host_network_pods":2,"service_account_automount_allowed":0,"maximum_unavailable_per_daemonset":1,"stale_firewall_readiness_limit_seconds":15,"production_kubernetes_managed_dataplane":"rejected"}
   ```

   The guard checks the acceptance-only paired firewall/gateway DaemonSet
   templates, chart values/schema, and production guard source for
   firewall-before-gateway default-drop readiness, stale marker rejection,
   gateway readiness withdrawal before termination, zero service-account token
   automount, `maxUnavailable=1`, exact host-network/capability intent, UDP
   hostPort binding, and production rejection of the experimental data-plane
   path. It is static packaging evidence and does not replace live CNI,
   kernel nftables, strongSwan/IPsec XFRM, node-failure, load-balancer, or physical
   no-bypass evidence.

10. Production-gate render:

   ```text
   production_resource_count=28
   production_hostNetwork_count=0
   production_daemonset_count=0
   experimental_production_exit=1
   pending_evidence_exit=1
   ```

   Systemd-managed production mode renders no host-network pod. A production
   render that retained the experimental DaemonSets was rejected as intended.
   Production with `PENDING_ACCEPTANCE` was also rejected as intended.

   Current local rerun result:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\deploy\kubernetes\validation\validate-production-guard.ps1 `
     -UseDockerHelm
   ```

   ```json
   {"kind":"secure-transmission.kubernetes-production-guard.validated.v1","production_resource_count":28,"production_hostNetwork_count":0,"production_daemonset_count":0,"experimental_production_exit":1,"pending_evidence_exit":1,"placeholder_manifest_hash_exit":1,"acceptance_evidence_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","proof_boundary":"Render-only production safety evidence; live cluster, node-resident systemd firewall, load balancer, no-bypass acceptance evidence, and signed manifest custody remain separate gates."}
   ```

11. HA topology render gate:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\deploy\kubernetes\validation\validate-ha-render.ps1 `
     -HelmBin C:\path\to\helm.exe `
     -ChartPath .\deploy\kubernetes\charts\secure-transmission `
     -ValuesPath .\deploy\kubernetes\validation\ci-values.yaml
   ```

   With an already loaded approved `alpine/helm:4.2.3` image, the same gate can
   run with Docker networking disabled:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\deploy\kubernetes\validation\validate-ha-render.ps1 -UseDockerHelm
   ```

   This command re-renders the chart and asserts the HA packaging shape:
   three API replicas, two web replicas, PDBs, hard host anti-affinity, zone
   topology spread, four commissioned gateway IDs/endpoints, paired firewall
   and gateway DaemonSets, default-drop firewall readiness before gateway
   readiness, and per-node `externalTrafficPolicy: Local` NodePort
   advertisement. It is render-only evidence and does not contact a cluster.

   Current local rerun result:

   ```json
   {"kind":"secure-transmission.kubernetes-ha-render.validated.v1","resources":29,"api_replicas":3,"web_replicas":2,"admin_node_port":32443,"access_node_port":32445,"access_container_port":8443,"broker_node_port":32444,"broker_container_port":8447,"edge_proxy_protocol":"v2","gateway_ids":4,"gateway_firewall_daemonsets":2,"sessions_per_gateway_node":100,"max_concurrent_authorizations_per_gateway":100,"n_plus_one_surviving_gateway_nodes":3,"n_plus_one_surviving_capacity":300,"capacity_model":"4 gateway/firewall workers at 100 sessions each preserves 300 sessions after one node loss","proof_boundary":"Render-only packaging evidence; live cluster, CNI, load balancer, strongSwan/IPsec XFRM, and physical failure evidence remain separate gates."}
   ```

12. Guarded two-host identity/enrollment render gate:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\deploy\kubernetes\validation\validate-acceptance-demo-render.ps1 `
     -UseDockerHelm
   ```

   This networkless render proves the complete disposable demo identity
   environment, conditional CA/HMAC Secret items, isolated access NodePort,
   and exact load-balancer NetworkPolicy path. It also requires rejection of
   production, missing-two-host, partial/latent CA, NodePort-collision,
   PostgreSQL TLS downgrade, and ambiguous database certificate-name cases.

   ```json
   {"kind":"secure-transmission.acceptance-demo-render.validated.v1","positive_two_host_demo":true,"demo_identity_env":14,"conditional_demo_secret_items":3,"client_release_claim":"st-windows-client-release","admin_node_port":32443,"broker_node_port":32444,"access_node_port":32445,"negative_cases":9,"helm_network":"none"}
   ```

## Evidence not available locally

No Kubernetes v1.36.3 cluster, commissioned CNI, external load balancer, HA
PostgreSQL, HA CA/IdP/DNS, four Linux strongSwan/IPsec gateway nodes, or protected
application network was present in this Windows workspace. Consequently these
remain mandatory site acceptance gates:

- authenticated `kubectl apply --dry-run=server`;
- Pod Security admission and CNI NetworkPolicy behavior;
- systemd/firewall/kernel/strongSwan IPsec XFRM interoperability;
- three-control-plane and failure-domain failover;
- 300-session N+1 load, rekey, soak, and bottleneck measurements;
- physical no-bypass tests;
- offline import and install using the site's completed lock manifest.

This file records packaging validation only and must not be used as production
acceptance evidence.
